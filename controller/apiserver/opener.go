package apiserver

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// The controller's side of the opener interface (SPEC-opener.md): a queue of logged reads the fleet's opener pulls
// from, and the operations it calls. The controller relays; it checks the opener's signed requests, and the opener
// checks everything the controller gives it.

// JobJSON is a job as the opener receives it (SPEC-opener.md section 3).
type JobJSON struct {
	RequestID  string `json:"request_id"`
	Receipt    []byte `json:"receipt"`
	Query      []byte `json:"query"`
	CtlIdx     uint64 `json:"ctl_idx"`
	CtlLeaf    []byte `json:"ctl_leaf"`
	CtlLeafKey []byte `json:"ctl_leaf_key"`
	Holder     []byte `json:"holder"`
}

// Refusal is an opener's refusal of a job: a registry code and a sentence.
type Refusal struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Detail }

// Queue is the Answerer of a fleet with an opener: Answer queues the read and waits a while for the opener's
// result; the opener claims jobs and posts results through the opener interface.
type Queue struct {
	Wait  time.Duration // how long a receipt waits for the result; 0 means 20 s
	Lease int64         // seconds a claimed job stays with its opener; 0 means 120
	Keep  int64         // seconds a result stays for re-fetch; 0 means 300
	// Takeover is how long a job stays with the opener that claimed it first: until then a lapsed lease goes back to
	// that opener only, so two openers do not both open one read. 0 means 600 seconds.
	Takeover int64
	Now      func() int64 // nil means time.Now

	mu   sync.Mutex
	jobs map[string]*queued // request id -> job
	wake chan struct{}      // closed when a job arrives
}

type queued struct {
	fleet, principal string
	job              JobJSON
	created          int64
	owner            string // the opener that claimed it first
	leasedTo         string
	leaseUntil       int64
	done             chan struct{}
	export           bool
	lease, takeover  int64 // per job, when not the queue's (an export: 900 and 1800, SPEC-opener 4.1 step 5)
	sealed           []byte
	refused          *Refusal
	doneAt           int64
}

const queueMaxAge = 3600 // a job never answered is dropped after an hour

func (q *Queue) now() int64 {
	if q.Now != nil {
		return q.Now()
	}
	return time.Now().Unix()
}

func (q *Queue) init() {
	if q.jobs == nil {
		q.jobs, q.wake = map[string]*queued{}, make(chan struct{})
	}
}

// expire drops results past Keep and jobs past queueMaxAge. The caller holds q.mu.
func (q *Queue) expire(now int64) {
	keep := q.Keep
	if keep == 0 {
		keep = 300
	}
	for id, j := range q.jobs {
		if (j.doneAt != 0 && now >= j.doneAt+keep) || (j.doneAt == 0 && now >= j.created+queueMaxAge) {
			delete(q.jobs, id)
		}
	}
}

// Answer implements Answerer: it queues the job and waits up to Wait for the opener.
func (q *Queue) Answer(j *ReadJob) ([]byte, error) {
	id := j.Receipt.Offer.RequestID
	e := &queued{fleet: j.Fleet.ID, principal: j.Token.Principal, created: q.now(), done: make(chan struct{}),
		job: JobJSON{RequestID: id, Receipt: j.Envelope, Query: j.QueryBytes, CtlIdx: j.CtlIndex, CtlLeaf: j.CtlLeaf,
			CtlLeafKey: j.LeafKey, Holder: j.Holder}}
	if j.Export {
		e.export, e.lease, e.takeover = true, 900, 1800
	}
	q.mu.Lock()
	q.init()
	q.expire(e.created)
	q.jobs[id] = e
	close(q.wake)
	q.wake = make(chan struct{})
	q.mu.Unlock()
	wait := q.Wait
	if wait == 0 {
		wait = 20 * time.Second
	}
	select {
	case <-e.done:
	case <-time.After(wait):
		return nil, ErrPending
	}
	if e.refused != nil {
		return nil, e.refused
	}
	return e.sealed, nil
}

// Claim leases up to max waiting jobs of a fleet to an opener, waiting up to wait when there are none.
func (q *Queue) Claim(fleet, opener string, max int, wait time.Duration) []JobJSON {
	deadline := time.Now().Add(wait)
	for {
		q.mu.Lock()
		q.init()
		now := q.now()
		q.expire(now)
		lease, takeover := q.Lease, q.Takeover
		if lease == 0 {
			lease = 120
		}
		if takeover == 0 {
			takeover = 600
		}
		var out []JobJSON
		for _, j := range q.jobs {
			jl, jt := lease, takeover
			if j.lease != 0 {
				jl, jt = j.lease, j.takeover
			}
			free := j.leasedTo == "" || now >= j.leaseUntil
			mine := j.owner == "" || j.owner == opener || now >= j.created+jt
			if len(out) < max && j.fleet == fleet && j.doneAt == 0 && free && mine {
				if j.owner == "" {
					j.owner = opener
				}
				j.leasedTo, j.leaseUntil = opener, now+jl
				out = append(out, j.job)
			}
		}
		wake := q.wake
		q.mu.Unlock()
		left := time.Until(deadline)
		if len(out) > 0 || left <= 0 {
			return out
		}
		select {
		case <-wake:
		case <-time.After(left):
		}
	}
}

// errNotHeld is a result for a job that is not leased to this opener (any more).
var errNotHeld = errors.New("job not held by this opener")

// Result records an opener's result for a job it holds.
func (q *Queue) Result(fleet, opener, id string, sealed []byte, refused *Refusal) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	j := q.jobs[id]
	now := q.now()
	if j == nil || j.fleet != fleet || j.doneAt != 0 || j.leasedTo != opener || now >= j.leaseUntil {
		return errNotHeld
	}
	j.sealed, j.refused, j.doneAt = sealed, refused, now
	close(j.done)
	return nil
}

// IsExport reports whether a queued job is an export.
func (q *Queue) IsExport(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	j := q.jobs[id]
	return j != nil && j.export
}

// Holds reports whether an opener holds the lease on a job (an export job when export).
func (q *Queue) Holds(fleet, opener, id string, export bool) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	j := q.jobs[id]
	return j != nil && j.fleet == fleet && j.doneAt == 0 && j.leasedTo == opener && q.now() < j.leaseUntil &&
		j.export == export
}

// Fetch returns a reader's result: state is "unknown", "pending" or "done".
func (q *Queue) Fetch(fleet, id, principal string) (sealed []byte, refused *Refusal, state string) {
	sealed, refused, state, _ = q.FetchBy(fleet, id, principal)
	return sealed, refused, state
}

// FetchBy is Fetch, and the opener that sent the result.
func (q *Queue) FetchBy(fleet, id, principal string) (sealed []byte, refused *Refusal, state, opener string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	q.expire(q.now())
	j := q.jobs[id]
	switch {
	case j == nil || j.fleet != fleet || j.principal != principal:
		return nil, nil, "unknown", ""
	case j.doneAt == 0:
		return nil, nil, "pending", ""
	}
	return j.sealed, j.refused, "done", j.leasedTo
}

// Waiting returns, per fleet, how many jobs have waited longer than the lease without a result: the outage signal of
// SPEC-opener.md section 6.
func (q *Queue) Waiting() map[string]int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	now, out := q.now(), map[string]int{}
	for _, j := range q.jobs {
		if j.doneAt == 0 && now >= j.created+120 {
			out[j.fleet]++
		}
	}
	return out
}

// checkResult checks what the controller can of a result it cannot open: a sealed answer has the shape of section
// 10.6 (32-byte HPKE enc, a padded frame of a power of two from 1024 bytes, the 16-byte tag), a refusal a registry
// code and a short printable sentence. It returns the detail sentence of the first problem, or "".
func checkResult(sealed []byte, refused *Refusal) string {
	if refused != nil {
		if !slices.Contains(reason.All, refused.Code) {
			return "The refusal code is not a registry code (SPEC-formats section 16)."
		}
		if len(refused.Detail) == 0 || len(refused.Detail) > 512 || !utf8.ValidString(refused.Detail) ||
			strings.ContainsFunc(refused.Detail, unicode.IsControl) {
			return "The refusal detail is one printable sentence of 1 to 512 bytes."
		}
		return ""
	}
	frame := len(sealed) - 32 - 16
	if frame < 1024 || frame > 32<<20 || frame&(frame-1) != 0 {
		return "The sealed answer does not have the size of a padded frame (SPEC-formats 10.6)."
	}
	return ""
}

// openerState is the server's memory for the opener interface: the nonces seen, and per opener log the state the
// next append is checked against.
type openerState struct {
	nonces map[string]int64              // nonce -> when it can be forgotten
	logs   map[string]*objects.LeafState // "<fleet>/<opener>" -> its log as appended so far
}

func (s *Server) getAnswer(w http.ResponseWriter, r *http.Request, f *Fleet, tok Token) {
	q, _ := s.Answer.(*Queue)
	id := r.PathValue("request_id")
	state, sealed, refused := "unknown", []byte(nil), (*Refusal)(nil)
	if q != nil && reRequest.MatchString(id) {
		if q.IsExport(id) {
			// An export's answer leaves only with its export leaf logged (RT-3).
			problem(w, http.StatusConflict, "export-answer", "An export is fetched as an export",
				"This request is an export; its answer comes with the export leaf and the release.", "",
				"Fetch reads/{request_id}/export.", "caller")
			return
		}
		sealed, refused, state = q.Fetch(f.ID, id, tok.Principal)
	}
	switch {
	case state == "pending":
		writeJSON(w, http.StatusAccepted, map[string]any{"answer": nil})
	case state == "done" && refused != nil:
		problem(w, http.StatusUnprocessableEntity, "not-answerable", "The read is logged but was not answered",
			"The fleet's opener refused the read: "+refused.Detail, refused.Code,
			"Correct the query and start a new read; the logged read stays as evidence of the attempt.", "caller")
	case state == "done":
		writeJSON(w, http.StatusOK, map[string]any{"answer": sealed})
	default:
		problem(w, http.StatusNotFound, "answer-unknown", "No answer held",
			"There is no read of yours with this id waiting or answered; answers are held for 300 seconds.", "",
			"Start a new read.", "caller")
	}
}

const openerBodyCap = 48 << 20 // a result carries a sealed answer, a padded frame of up to 32 MiB, in base64

// A page of the log operation: at most LogPageLeaves leaves and LogPageBytes bytes of them (one leaf at least);
// more says the checkpoint covers leaves past the page (SPEC-opener.md section 3). Variables for tests only.
var (
	LogPageLeaves = 4096
	LogPageBytes  = 8 << 20
)

// openerCall serves POST /opener/v1/fleets/{fleet}/{op}: the signed request first, then the operation.
func (s *Server) openerCall(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q, _ := s.Answer.(*Queue)
	f := s.Fleets[r.PathValue("fleet")]
	if q == nil || f == nil {
		problem(w, http.StatusNotFound, "fleet-unknown", "No opener interface for this fleet",
			"This controller does not host the fleet, or hands its reads to no opener.", "", "Check the fleet id and the controller origin.", "fleet-operator")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, openerBodyCap+1))
	hdr, herr := base64.StdEncoding.Strict().DecodeString(r.Header.Get("Jumpcheck-Opener-Request"))
	if err != nil || len(body) > openerBodyCap || herr != nil {
		badRequest(w, "The call needs a JSON body of at most 48 MiB and a Jumpcheck-Opener-Request header "+
			"(SPEC-opener.md section 2).")
		return
	}
	man := f.manifest()
	if man == nil {
		problem(w, http.StatusServiceUnavailable, "no-manifest", "No manifest", "The fleet has no manifest yet.", "", "Load the fleet's manifest chain.", "fleet-operator")
		return
	}
	now := s.now()
	st := &objects.OpenerRequestState{Fleet: f.ID, Manifest: man, Aud: s.Origin, Now: now, Skew: s.Skew,
		Seen: func(n string) bool { return s.nonceSeen(n, now) }}
	req, err := objects.VerifyOpenerRequest(st, hdr, body)
	if err == nil && req.Op != r.PathValue("op") {
		err = reason.New(reason.RequestMismatch)
	}
	if err != nil {
		problem(w, http.StatusUnauthorized, "opener-request-refused", "Opener request refused",
			"The signed opener request did not pass SPEC-formats 10.8.", reason.Of(err),
			"Sign each call with the opener key the manifest names, a fresh nonce and the digest of the body.", "opener")
		return
	}
	if s.Started != 0 && req.Time < s.Started+s.Skew {
		problem(w, http.StatusUnauthorized, "opener-request-refused", "Opener request from before the restart",
			"The request is dated before the controller's last start plus skew_s; nonces seen before a restart are not kept.",
			reason.Expired, "Sign the call again with the current time; calls pass again within twice skew_s of the start.",
			"opener")
		return
	}
	if s.OpenerCert && (r.TLS == nil || len(r.TLS.PeerCertificates) == 0) {
		problem(w, http.StatusForbidden, "client-certificate", "Client certificate required",
			"This controller requires the opener's TLS client certificate on every call (RFC 8705).", "",
			"Connect directly with the self-signed certificate of the opener key, not through an inspecting proxy.", "opener")
		return
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		o := man.Opener(req.Opener)
		pk, ok := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || o == nil || !bytes.Equal(pk, o.Key.Raw) {
			problem(w, http.StatusForbidden, "client-certificate", "Client certificate is not this opener's",
				"The TLS client certificate's key is not the opener key the request names (RFC 8705).", "",
				"Present the self-signed certificate of the opener key.", "opener")
			return
		}
	}
	s.openerOp(w, f, man, req, q, body)
}

// nonceSeen records a nonce and reports whether it was already seen within its lifetime.
func (s *Server) nonceSeen(n string, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opener.nonces == nil {
		s.opener.nonces = map[string]int64{}
	}
	for k, until := range s.opener.nonces {
		if now >= until {
			delete(s.opener.nonces, k)
		}
	}
	if _, ok := s.opener.nonces[n]; ok {
		return true
	}
	s.opener.nonces[n] = now + objects.OpenerRequestMaxAge + 2*s.Skew
	return false
}

func decodeStrict(body []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && !dec.More()
}

func (s *Server) openerOp(w http.ResponseWriter, f *Fleet, man *objects.Manifest, req *objects.OpenerRequest, q *Queue, body []byte) {
	bad := func() { badRequest(w, "The body does not match operation "+req.Op+" (SPEC-opener.md section 3).") }
	switch req.Op {
	case "manifests", "topologies":
		var in struct {
			From int `json:"from"`
		}
		if !decodeStrict(body, &in) || in.From < 1 {
			bad()
			return
		}
		f.RLock()
		chain := f.Manifests
		if req.Op == "topologies" {
			chain = f.Topologies
		}
		out := [][]byte{}
		if in.From <= len(chain) {
			out = append(out, chain[in.From-1:]...)
		}
		f.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"envelopes": out})
	case "log":
		var in struct {
			Log  string `json:"log"`
			From uint64 `json:"from"`
		}
		if !decodeStrict(body, &in) {
			bad()
			return
		}
		f.RLock()
		l := f.Logs[in.Log]
		var note []byte
		leaves, more, n := [][]byte{}, false, 0
		if l != nil && len(l.Checkpoints) > 0 {
			cp := l.Checkpoints[len(l.Checkpoints)-1]
			note = cp.Note
			for i := in.From; i < cp.Size; i++ {
				if len(leaves) == LogPageLeaves || (n > 0 && n+len(l.Leaves[i]) > LogPageBytes) {
					more = true
					break
				}
				leaves, n = append(leaves, l.Leaves[i]), n+len(l.Leaves[i])
			}
		}
		f.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"leaves": leaves, "checkpoint": note, "more": more})
	case "key_file":
		var in struct {
			Log   string `json:"log"`
			Epoch int64  `json:"epoch"`
		}
		if !decodeStrict(body, &in) {
			bad()
			return
		}
		f.RLock()
		file := f.KeyFiles[in.Log+"/"+strconv.FormatInt(in.Epoch, 10)]
		f.RUnlock()
		if file == nil {
			problem(w, http.StatusNotFound, "key-file-gone", "No key file", "The controller holds no key file for this epoch (erased, or never received).", "",
				"Answer without that epoch's records.", "opener")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"file": file})
	case "checkpoint_of":
		// One published checkpoint of a log by size: an export cut at a size the opener never saw as newest
		// (SPEC-opener 4.1 step 6).
		var in struct {
			Log  string `json:"log"`
			Size uint64 `json:"size"`
		}
		if !decodeStrict(body, &in) {
			bad()
			return
		}
		for _, c := range f.CheckpointList(in.Log) {
			if c.Size == in.Size {
				writeJSON(w, http.StatusOK, map[string]any{"checkpoint": c.Note})
				return
			}
		}
		problem(w, http.StatusNotFound, "checkpoint-unknown", "No such checkpoint",
			"The controller published no checkpoint of this log at this size.", "", "Ask for a published size.", "opener")
	case "export_files":
		s.exportFilesOp(w, f, req.Opener, q, body)
	case "claim":
		var in struct {
			Max   int `json:"max"`
			WaitS int `json:"wait_s"`
		}
		if !decodeStrict(body, &in) || in.Max < 1 || in.Max > 16 || in.WaitS < 0 || in.WaitS > 30 {
			bad()
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"jobs": q.Claim(f.ID, req.Opener, in.Max, time.Duration(in.WaitS)*time.Second)})
	case "result":
		var in struct {
			RequestID string   `json:"request_id"`
			Sealed    []byte   `json:"sealed"`
			Refused   *Refusal `json:"refused"`
		}
		if !decodeStrict(body, &in) || (in.Sealed == nil) == (in.Refused == nil) || !reRequest.MatchString(in.RequestID) {
			bad()
			return
		}
		if detail := checkResult(in.Sealed, in.Refused); detail != "" {
			problem(w, http.StatusUnprocessableEntity, "result-invalid", "Result refused", detail, reason.FieldInvalid,
				"Send a sealed answer as SPEC-formats 10.6 frames it, or a refusal with a registry code.", "opener")
			return
		}
		if err := q.Result(f.ID, req.Opener, in.RequestID, in.Sealed, in.Refused); err != nil {
			problem(w, http.StatusConflict, "job-not-held", "Job not held", "This opener holds no lease on that job (expired, answered, or never claimed).", "",
				"Claim again; the opener's log keeps the opening either way.", "opener")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{})
	case "append":
		var in struct {
			Leaf []byte `json:"leaf"`
		}
		if !decodeStrict(body, &in) {
			bad()
			return
		}
		s.openerAppend(w, f, man, req.Opener, in.Leaf)
	case "checkpoint":
		var in struct {
			Note []byte `json:"note"`
		}
		if !decodeStrict(body, &in) {
			bad()
			return
		}
		if err := f.pendingCheckpoint(man, req.Opener, in.Note); err != nil {
			problem(w, http.StatusUnprocessableEntity, "checkpoint-refused", "Checkpoint refused", err.Error(), reason.Of(err),
				"Sign the head of the log as the controller stores it, with the opener's log key.", "opener")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{})
	}
}

// openerAppend takes the next leaf of an opener's own log: idempotent for a leaf it already holds, refused for any
// other index or a leaf that is not a well-formed opener leaf of this opener.
func (s *Server) openerAppend(w http.ResponseWriter, f *Fleet, man *objects.Manifest, opener string, leaf []byte) {
	var hdr struct {
		Log string `json:"log"`
		Idx uint64 `json:"idx"`
	}
	f.Lock()
	defer f.Unlock()
	l := f.Logs[opener]
	size := uint64(0)
	if l != nil {
		size = uint64(len(l.Leaves))
	}
	if json.Unmarshal(leaf, &hdr) != nil || hdr.Log != opener || hdr.Idx > size {
		problemSize(w, size)
		return
	}
	if hdr.Idx < size {
		if !bytes.Equal(l.Leaves[hdr.Idx], leaf) {
			problemSize(w, size)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"size": size})
		return
	}
	s.mu.Lock()
	if s.opener.logs == nil {
		s.opener.logs = map[string]*objects.LeafState{}
	}
	key := f.ID + "/" + opener
	st := s.opener.logs[key]
	held := uint64(0)
	if st != nil && st.Logs[opener] != nil {
		held = uint64(len(st.Logs[opener].Leaves))
	}
	if st == nil || held != size {
		st = &objects.LeafState{Fleet: f.ID, Manifest: man}
		if l != nil {
			for _, b := range l.Leaves {
				if _, err := st.Append(b); err != nil {
					s.mu.Unlock()
					problem(w, http.StatusInternalServerError, "opener-log-invalid", "Stored opener log does not verify", err.Error(), reason.Of(err),
						"Tell the fleet operator: the stored opener log is damaged.", "fleet-operator")
					return
				}
			}
		}
		s.opener.logs[key] = st
	}
	_, err := st.Append(leaf)
	s.mu.Unlock()
	if err != nil {
		problem(w, http.StatusUnprocessableEntity, "leaf-refused", "Leaf refused", "The leaf is not the next well-formed leaf of this opener's log.", reason.Of(err),
			"Send the opener log's next leaf as SPEC-formats 10.1 and 10.3 define it.", "opener")
		return
	}
	if _, err := f.addLeaf(opener, leaf); err != nil {
		s.mu.Lock()
		delete(s.opener.logs, key) // the verifier state took the leaf the store did not: rebuild it next time
		s.mu.Unlock()
		problem(w, http.StatusServiceUnavailable, "store-failed", "Leaf not stored",
			"The controller could not store the leaf.", "",
			"Send it again; tell the fleet operator if this persists.", "fleet-operator")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"size": size + 1})
}

// problemSize is the 409 of an append at the wrong index, with the size the controller holds.
func problemSize(w http.ResponseWriter, size uint64) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "https://jumpcheck.example/problems/append-index", "title": "Not the next index",
		"status": http.StatusConflict, "detail": "The controller holds this opener log at the given size; send the leaf at that index.",
		"next_step": "Resend from index size.", "actor": "opener", "size": size})
}

// manifest returns the newest manifest the fleet serves, or nil.
func (f *Fleet) manifest() *objects.Manifest {
	f.RLock()
	defer f.RUnlock()
	if len(f.Manifests) == 0 {
		return nil
	}
	env, err := envelope.Parse(f.Manifests[len(f.Manifests)-1], objects.ManifestCap)
	if err != nil {
		return nil
	}
	m, err := objects.ParseManifest(env.Payload)
	if err != nil {
		return nil
	}
	return m
}

// pendingCheckpoint keeps an opener's own checkpoint for the witnesses: its origin, its size and root against the
// stored log, and the signature of the opener's log key.
func (f *Fleet) pendingCheckpoint(man *objects.Manifest, opener string, note []byte) error {
	o := man.Opener(opener)
	text, sigs, ok := bytes.Cut(note, []byte("\n\n"))
	lines := strings.Split(string(text), "\n")
	if o == nil || o.Log == nil || !ok || len(lines) != 3 || lines[0] != man.Origin+"/"+opener {
		return reason.New(reason.CheckpointOrigin)
	}
	size, err := strconv.ParseUint(lines[1], 10, 63)
	if err != nil {
		return reason.New(reason.CheckpointFormat)
	}
	root, _, ok := f.Head(opener, size)
	if !ok || base64.StdEncoding.EncodeToString(root[:]) != lines[2] {
		return reason.New(reason.CheckpointInconsistent)
	}
	signed := false
	for _, l := range strings.Split(strings.TrimSuffix(string(sigs), "\n"), "\n") {
		rest, ok := strings.CutPrefix(l, "\xe2\x80\x94 "+o.Log.Name+" ")
		raw, err := base64.StdEncoding.DecodeString(rest)
		if ok && err == nil && len(raw) == 68 && ed25519.Verify(o.Log.Raw, append(text, '\n'), raw[4:]) {
			signed = true
		}
	}
	if !signed {
		return reason.New(reason.SigInvalid)
	}
	f.Lock()
	defer f.Unlock()
	if f.Pending == nil {
		f.Pending = map[string][]byte{}
	}
	f.Pending[opener] = note
	return nil
}
