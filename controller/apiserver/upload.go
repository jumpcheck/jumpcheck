package apiserver

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// UploadResult is the controller's answer to a log upload: the status, the reason code of a refusal, and the size
// it holds for the log (the new size on 200, the size to send from on 409 and 422).
type UploadResult struct {
	Status int
	Code   string
	Size   uint64
	Detail string
}

// Upload takes a batch of a node's log (SPEC-formats 8, J9), in the order of the spec: the topology in force, the
// member, the body and every leaf and key file, the checkpoint as the log signed it, then, for one upload per node at
// a time, the size held, the epochs, and the root over the held leaves and the batch. Nothing is locked before the
// log key's signature verifies; the files are written before the fleet lock is taken, and the lock only commits them.
func (f *Fleet) Upload(now, skew int64, node string, body []byte) UploadResult {
	st := f.heartbeatState(now, skew)
	man, err := st.Stored()
	topo, terr := st.StoredTopology()
	if err != nil || terr != nil || man == nil || topo == nil {
		return UploadResult{Status: http.StatusServiceUnavailable, Detail: "no manifest or topology in force; send again later"}
	}
	if topo.LogKey(node) == nil { // a member's log, or a bastion adapter's (J13)
		return UploadResult{Status: http.StatusNotFound, Code: reason.WrongNode, Detail: "the log is not a member's or a bastion adapter's in the topology in force"}
	}
	bad := func(d string) UploadResult {
		return UploadResult{Status: http.StatusBadRequest, Code: reason.FieldInvalid, Detail: d}
	}
	var in objects.UploadPost
	if len(body) > objects.UploadBodyCap || json.Unmarshal(body, &in) != nil {
		return bad("an upload is a JSON body of at most 4 MiB: from, leaves, key_files and checkpoint")
	}
	if len(in.Leaves) == 0 || len(in.Leaves) > objects.UploadMaxLeaves {
		return bad("leaves: 1 to 1024")
	}
	leaves := make([][]byte, len(in.Leaves))
	epochs := make([]int64, len(in.Leaves))
	opens := make([]bool, len(in.Leaves))
	var opened []int64   // the epochs the batch opens, in order
	var digests [][]byte // and the digests of their key files
	for i, s := range in.Leaves {
		b, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil {
			return bad("leaf " + strconv.Itoa(i) + ": not base64")
		}
		e, ekf, err := objects.CheckLeaf(b, f.ID, node, in.From+uint64(i))
		isEpoch := ekf != nil
		if err != nil {
			return bad("leaf " + strconv.Itoa(i) + ": not leaf " + strconv.FormatUint(in.From+uint64(i), 10) + " of this log (" + reason.Of(err) + ")")
		}
		if i > 0 && ((isEpoch && e <= epochs[i-1]) || (!isEpoch && e != epochs[i-1])) {
			return bad("leaf " + strconv.Itoa(i) + ": epochs open in increasing order and a leaf stays in its epoch")
		}
		if isEpoch {
			opened, digests = append(opened, e), append(digests, ekf)
		}
		leaves[i], epochs[i], opens[i] = b, e, isEpoch
	}
	if len(in.KeyFiles) != len(opened) {
		return bad("key_files: one for every epoch leaf of the batch, in order")
	}
	keyFiles := make([][]byte, len(opened))
	for i, s := range in.KeyFiles {
		b, err := base64.StdEncoding.Strict().DecodeString(s)
		if err != nil || objects.CheckKeyFile(b, objects.AuditKEMOf(man.V), f.ID, node, opened[i]) != nil || !objects.KeyFileMatches(b, digests[i]) {
			return bad("key file " + strconv.Itoa(i) + ": not the key file its epoch leaf names (ekf) for this log and epoch " + strconv.FormatInt(opened[i], 10))
		}
		keyFiles[i] = b
	}
	note := []byte(in.Checkpoint)
	logID, size, root, err := objects.CheckLogNote(st, note)
	switch {
	case err != nil:
		status := http.StatusForbidden
		if reason.Of(err) == reason.CheckpointFormat {
			status = http.StatusBadRequest
		}
		return UploadResult{Status: status, Code: reason.Of(err), Detail: "checkpoint: the form of section 11, this log's origin and one valid line by its log key only"}
	case logID != node:
		return UploadResult{Status: http.StatusForbidden, Code: reason.CheckpointOrigin, Detail: "checkpoint origin"}
	case size != in.From+uint64(len(leaves)):
		return UploadResult{Status: http.StatusBadRequest, Code: reason.CheckpointFormat, Detail: "checkpoint size is not from + the number of leaves"}
	}

	if _, busy := f.uploading.LoadOrStore(node, true); busy {
		return UploadResult{Status: http.StatusTooManyRequests, Detail: "an upload of this log is in progress; send again later"}
	}
	defer f.uploading.Delete(node)
	f.RLock()
	held, lastEpoch := uint64(0), int64(0)
	front := (&Log{}).front
	if l := f.Logs[node]; l != nil {
		held, front = uint64(len(l.Leaves)), l.front.Clone()
		if held > 0 {
			if v, err := jcss.Parse(l.Leaves[held-1], jcss.Options{MaxBytes: objects.LeafCap}); err == nil {
				lastEpoch = num(v, "epoch")
			}
		}
	}
	var seen objects.HeartbeatSeen
	if s := f.Seen[node]; s != nil {
		seen = *s
	}
	f.RUnlock()
	if in.From != held {
		return UploadResult{Status: http.StatusConflict, Code: reason.CheckpointInconsistent, Size: held,
			Detail: "send from the size the controller holds"}
	}
	attested := true // the root at the size the node's last heartbeat stated, when the batch reaches it (R9)
	for i, b := range leaves {
		front.Append(merkle.LeafHash(b))
		if seen.CheckpointSize == held+uint64(i)+1 && front.Root() != seen.CheckpointRoot {
			attested = false
		}
	}
	if !attested || front.Root() != root {
		f.incident(node, held, size, note)
		return UploadResult{Status: http.StatusUnprocessableEntity, Code: reason.CheckpointInconsistent, Size: held,
			Detail: "the node's log is not an extension of what it uploaded and attested before; kept as an incident"}
	}
	// Only now: a batch that does not extend the held log is an incident whatever its epochs say.
	if e0 := epochs[0]; (opens[0] && e0 <= lastEpoch) || (!opens[0] && (lastEpoch == 0 || e0 != lastEpoch)) {
		return bad("leaf 0: an epoch opens above the last one held (" + strconv.FormatInt(lastEpoch, 10) + ") and a leaf stays in its epoch")
	}
	for i, b := range keyFiles {
		if err := f.put(keyFilePath(node, opened[i]), b); err != nil {
			return UploadResult{Status: http.StatusInternalServerError, Detail: "storing a key file: " + err.Error()}
		}
	}
	for i, b := range leaves {
		if err := f.put(leafPath(node, held+uint64(i)), b); err != nil {
			return UploadResult{Status: http.StatusInternalServerError, Detail: "storing a leaf: " + err.Error()}
		}
	}
	if err := f.put(pendingPath(node, size), note); err != nil {
		return UploadResult{Status: http.StatusInternalServerError, Detail: "storing the checkpoint: " + err.Error()}
	}
	f.Lock()
	defer f.Unlock()
	for i, b := range keyFiles {
		f.commitKeyFile(node, opened[i], b)
	}
	for _, b := range leaves {
		f.commitLeaf(node, b)
	}
	f.setPending(node, note, size)
	return UploadResult{Status: http.StatusOK, Size: size}
}

// incident keeps a refused checkpoint, one per log and held size (the store never replaces a file, so a node
// cannot fill it), and says so in the controller's log: the alert of SPEC-formats 8 until an alert path exists.
func (f *Fleet) incident(node string, held, size uint64, note []byte) {
	p := "incidents/" + node + "-" + strconv.FormatUint(held, 10) + ".txt"
	err := f.put(p, note)
	log.Printf("ALERT fleet %s: node %s uploaded a log that does not extend the %d leaves held (checkpoint size %d); "+
		"upload refused, checkpoint kept at %s (store: %v). Look at the node: its log lost or changed leaves (O3).",
		f.ID, node, held, size, p, err)
}

func str(v *jcss.Value, name string) string {
	if m, ok := v.Get(name); ok && m.Kind == jcss.String {
		return m.Str
	}
	return ""
}

func num(v *jcss.Value, name string) int64 {
	if m, ok := v.Get(name); ok && m.Kind == jcss.Number {
		return int64(m.Num)
	}
	return -1
}

// postUpload is POST /node/v1/fleets/{fleet}/logs/{node}/leaves (J9). At most uploadSlots bodies are read at once.
func (s *Server) postUpload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	f := s.Fleets[r.PathValue("fleet")]
	if f == nil {
		problem(w, http.StatusNotFound, "fleet-unknown", "Fleet unknown", "This controller does not host the fleet.",
			"", "Check the fleet id in the node's -upload URL.", "fleet-operator")
		return
	}
	select {
	case uploadSlots <- struct{}{}:
		defer func() { <-uploadSlots }()
	default:
		s.uploadAnswer(w, UploadResult{Status: http.StatusTooManyRequests, Detail: "the controller is taking other uploads; send again later"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, objects.UploadBodyCap+1))
	if err != nil {
		body = nil
	}
	s.uploadAnswer(w, f.Upload(s.now(), s.Skew, r.PathValue("node"), body))
}

// uploadSlots bounds the upload bodies held in memory at once (4 MiB each).
var uploadSlots = make(chan struct{}, 8)

func (s *Server) uploadAnswer(w http.ResponseWriter, res UploadResult) {
	if res.Status == http.StatusOK {
		writeJSON(w, http.StatusOK, map[string]any{"size": res.Size})
		return
	}
	next := "Send again later."
	switch res.Status {
	case http.StatusConflict:
		next = "Send again from last_size."
	case http.StatusNotFound:
		next = "Send again later; a node that stays outside the topology in force is an alert for the fleet operator."
	case http.StatusBadRequest, http.StatusForbidden, http.StatusUnprocessableEntity:
		next = "The node stops uploading this log; this is an alert for the fleet operator."
	}
	out := map[string]any{"type": "https://jumpcheck.example/problems/upload-refused", "title": "Upload refused",
		"status": res.Status, "detail": res.Detail, "next_step": next, "actor": "fleet-operator"}
	if res.Code != "" {
		out["code"] = res.Code
	}
	if res.Status == http.StatusConflict || res.Status == http.StatusUnprocessableEntity {
		out["last_size"] = res.Size
	}
	if res.Status == http.StatusTooManyRequests || res.Status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "30")
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(res.Status)
	_ = json.NewEncoder(w).Encode(out)
}
