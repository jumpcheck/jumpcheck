package apiserver

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// An export through an opener (SPEC-opener 4.1, SPEC-formats 10.7.2): the reader asks with an export request, signs
// a receipt over it with a read approval, the opener seals the export files, and the controller logs the export,
// waits for a cosigned ctl checkpoint over it and hands the reader its part and release/.

// exportJob is a receipted export, from the receipt until the reader has fetched its release. mu serialises the
// fetches of one export, so concurrent fetches write one export leaf.
type exportJob struct {
	mu               sync.Mutex
	fleet, principal string
	req              *objects.ExportRequest
	receipt          []byte // the receipt envelope: release/receipt.json
	sealed           []byte // the opener's sealed answer, once it came
	opener           string // the opener whose result it is: only its log names the digest
	exportIdx        int64  // the ctl index of the export leaf; -1 until written
	readIdx          uint64 // the ctl index of this export's evidence_read leaf
	created          int64
	release          map[string][]byte // the controller's part, frozen at the first checkpoint over the export leaf
	servedAt         int64             // when the release was first handed out; 0 until then
}

// exportKeep is how long a served release stays for a re-fetch (the 300 seconds of an answer, SPEC-opener 4).
const exportKeep = 300

// staticPrefixes are the files of the controller's part that a fleet keeps as loaded (10.7.2).
var staticPrefixes = []string{"manifests/", "topologies/", "bundles/", "readers/"}

func isStatic(p string) bool {
	for _, s := range staticPrefixes {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

// openExport is POST reads/exports: an export request, offered for a receipt like a read (surface export, tier t2).
func (s *Server) openExport(w http.ResponseWriter, r *http.Request, f *Fleet, tok Token) {
	if !tok.Has("read:t2") {
		scopeProblem(w, "read:t2")
		return
	}
	if _, ok := s.Answer.(*Queue); !ok {
		problem(w, http.StatusNotImplemented, "no-opener", "No opener", "This controller hands reads to no opener, "+
			"and only an opener makes an auditor bundle of node logs.", "", "Ask the fleet operator for an opener.",
			"fleet-operator")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, queryCap+1))
	var in struct {
		Request string `json:"request"`
		Reason  string `json:"reason"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err != nil || len(body) > queryCap || dec.Decode(&in) != nil {
		badRequest(w, "The body is {\"request\": <base64 of the export request>, \"reason\": <base64>}.")
		return
	}
	reqB, err1 := base64.StdEncoding.Strict().DecodeString(in.Request)
	why, err2 := base64.StdEncoding.Strict().DecodeString(in.Reason)
	if err1 != nil || err2 != nil {
		badRequest(w, "request and reason are canonical base64.")
		return
	}
	if len(why) == 0 || len(why) > 256 {
		problem(w, http.StatusUnprocessableEntity, "read-reason-missing", "An export needs a reason",
			"An auditor bundle re-identifies people, so it needs a stated reason (at most 256 bytes).",
			reason.ReadReasonMissing, "Add a reason.", "caller")
		return
	}
	req, err := objects.ParseExportRequest(reqB)
	if err != nil {
		badRequest(w, "request is not an export request in its canonical form (SPEC-formats 10.7 step 1), or it "+
			"spans more than 32768 leaves.")
		return
	}
	if d := s.checkExport(f, req); d != "" {
		badRequest(w, d)
		return
	}
	if !rePrincipal.MatchString(tok.Principal) {
		problem(w, http.StatusForbidden, "no-reader", "Token names no reader", "A read is signed by an enrolled reader; this token names none.",
			"", "Use a token issued to an enrolled reader.", "reader-admin")
		return
	}
	now := s.now()
	if s.openFor(f.ID, tok.Principal, now) {
		problem(w, http.StatusTooManyRequests, "too-many-offers", "Too many open requests",
			"This reader has the most open read requests allowed; each lasts 300 seconds.", "",
			"Sign the receipts of open requests or let them expire, then ask again.", "caller")
		return
	}
	var logs []string
	top := uint64(0)
	for _, l := range req.Logs {
		logs, top = append(logs, l.Log), max(top, l.Size)
	}
	off := &objects.Offer{RequestID: newRequestID(), Reader: tok.Principal, Tier: "t2", Surface: "export",
		Query: digest(reqB), ExportID: req.ExportID, Logs: logs, FromIdx: 0, ToIdx: int64(top) - 1, Reason: why}
	h := &held{fleet: f.ID, principal: tok.Principal, offer: off, body: reqB, export: req, expires: now + offerTTL + s.Skew}
	s.mu.Lock()
	if s.offers == nil {
		s.offers = map[string]*held{}
	}
	if s.full(f.ID, tok.Principal) {
		s.mu.Unlock()
		problem(w, http.StatusTooManyRequests, "too-many-offers", "Too many open offers",
			"This reader has the most open offers allowed; each lasts 300 seconds.", "",
			"Receipt or let the open offers expire, then ask again.", "caller")
		return
	}
	s.offers[off.RequestID] = h
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"request_id": off.RequestID, "query": off.Query, "expires": h.expires})
}

// checkExport checks an export request against the fleet: ctl and at least one node or opener log, every log the
// fleet's, every size a cosigned checkpoint's (a bundle is never cut at an uncovered size). It returns a detail
// sentence, or "".
func (s *Server) checkExport(f *Fleet, req *objects.ExportRequest) string {
	s.mu.Lock()
	dup := s.exportIDs[f.ID+"/"+req.ExportID]
	s.mu.Unlock()
	if dup {
		return "export_id " + req.ExportID + " is already logged in this fleet; choose another."
	}
	f.RLock()
	defer f.RUnlock()
	ctl := false
	est := 0 // the sealed answer's size, estimated from the stored leaves before anything is opened (RT-9)
	for _, l := range req.Logs {
		lg := f.Logs[l.Log]
		if lg == nil {
			return "logs names a log this fleet does not have: " + l.Log + "."
		}
		ctl = ctl || l.Log == "ctl"
		found := false
		for _, c := range lg.Checkpoints {
			found = found || c.Size == l.Size
		}
		if !found {
			return "log " + l.Log + " has no cosigned checkpoint of size " + strconv.FormatUint(l.Size, 10) +
				"; ask for the size of one (GET logs/" + l.Log + "/checkpoints)."
		}
		for _, b := range lg.Leaves[:min(l.Size, uint64(len(lg.Leaves)))] {
			est += (len(b)+2)/3*4 + 128 // base64 of the leaf, its path, its key
		}
	}
	if est > objects.AnswerMax {
		return "The bundle would be about " + strconv.Itoa(est>>20) + " MiB, over the 16 MiB answer cap; export " +
			"fewer logs or smaller sizes at once."
	}
	switch {
	case !ctl:
		return "An auditor bundle holds the ctl log: add it to logs."
	case len(req.Logs) == 1:
		return "A ctl-only bundle is not built yet; add the node logs to export."
	}
	return ""
}

// startExport records a receipted export so GET reads/{id}/export can finish it.
func (s *Server) startExport(f *Fleet, tok Token, h *held, env []byte, readIdx uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.exports == nil {
		s.exports = map[string]*exportJob{}
	}
	now := s.now()
	for id, e := range s.exports { // a release older than its window can no longer verify (F10)
		if now >= e.created+objects.ReleaseWindow {
			delete(s.exports, id)
		}
	}
	s.exports[h.offer.RequestID] = &exportJob{fleet: f.ID, principal: tok.Principal, req: h.export, receipt: env,
		exportIdx: -1, readIdx: readIdx, created: now}
	if s.exportIDs == nil {
		s.exportIDs = map[string]bool{}
	}
	s.exportIDs[f.ID+"/"+h.export.ExportID] = true // in memory: a restart forgets it (RT-8, v0.1)
}

// getExport is GET reads/{request_id}/export: the reader's bundle parts once the opener answered, the export leaf is
// logged and a cosigned ctl checkpoint covers it; 202 with the state until then.
func (s *Server) getExport(w http.ResponseWriter, r *http.Request, f *Fleet, tok Token) {
	if !tok.Has("read:t2") {
		scopeProblem(w, "read:t2")
		return
	}
	id := r.PathValue("request_id")
	s.mu.Lock()
	e := s.exports[id]
	s.mu.Unlock()
	if e == nil || e.fleet != f.ID || e.principal != tok.Principal {
		problem(w, http.StatusNotFound, "export-unknown", "No such export of yours",
			"There is no receipted export with this request id by this reader.", "", "Check the request id.", "caller")
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := s.now()
	if now >= e.created+objects.ReleaseWindow || (e.servedAt != 0 && now >= e.servedAt+exportKeep) {
		s.mu.Lock()
		delete(s.exports, id)
		s.mu.Unlock()
		problem(w, http.StatusGone, "export-lapsed", "The export lapsed", "A release is handed out for 300 seconds, "+
			"within a day of the export; this one is past that.", "", "Start the export again.", "caller")
		return
	}
	if e.release != nil {
		writeJSON(w, http.StatusOK, map[string]any{"answer": e.sealed, "files": e.release})
		return
	}
	q := s.Answer.(*Queue)
	if e.sealed == nil {
		sealed, refused, state, by := q.FetchBy(f.ID, id, tok.Principal)
		switch {
		case state == "pending":
			writeJSON(w, http.StatusAccepted, map[string]any{"state": "opening"})
			return
		case state == "unknown":
			problem(w, http.StatusGone, "export-lapsed", "The export lapsed", "The opener's answer is no longer held.",
				"", "Start the export again; the logged read stays as evidence.", "caller")
			return
		case refused != nil:
			problem(w, http.StatusUnprocessableEntity, "not-answerable", "The opener refused the export",
				refused.Detail, refused.Code, "Correct the request and start a new export.", "caller")
			return
		}
		e.sealed, e.opener = sealed, by
	}
	if e.exportIdx < 0 {
		dg, ok := openerAnswerDigest(f, e.opener, id)
		if !ok {
			writeJSON(w, http.StatusAccepted, map[string]any{"state": "waiting for the opener's answer leaf"})
			return
		}
		var logs []any
		var top, records uint64
		for _, l := range e.req.Logs {
			logs, top, records = append(logs, l.Log), max(top, l.Size), records+l.Size
		}
		rec, err := jcss.Encode(jcss.Obj{"v": 1, "kind": "export", "t": s.now(), "export_id": e.req.ExportID,
			"sink": "reader", "format": "auditor-bundle", "logs": logs, "from_idx": 0, "to_idx": int64(top) - 1,
			"records": int64(records), "digest": dg})
		if err != nil {
			problem(w, http.StatusInternalServerError, "export-leaf", "The export leaf could not be written", err.Error(), "", "Tell the fleet operator.", "fleet-operator")
			return
		}
		idx, err := s.Ledger.AppendCtl(f.ID, rec)
		if err != nil {
			problem(w, http.StatusServiceUnavailable, "ledger-unavailable", "The export could not be logged",
				"The controller could not write the export leaf, so it releases no bundle.", "",
				"Fetch again later; tell the fleet operator if it persists.", "fleet-operator")
			return
		}
		e.exportIdx = int64(idx)
	}
	// The first cosigned checkpoint over the export leaf, frozen: a later fetch never reaches further (RT-1).
	var cp *Checkpoint
	for _, c := range f.CheckpointList("ctl") {
		if c.Size > uint64(e.exportIdx) && (cp == nil || c.Size < cp.Size) {
			c := c
			cp = &c
		}
	}
	if cp == nil {
		writeJSON(w, http.StatusAccepted, map[string]any{"state": "waiting for a cosigned ctl checkpoint",
			"ctl_index": e.exportIdx})
		return
	}
	files, code, detail := s.releaseFiles(f, e, *cp)
	if code != "" {
		problem(w, http.StatusGone, code, "The release cannot be built", detail, "", "Start the export again.", "caller")
		return
	}
	e.release, e.servedAt = files, now
	writeJSON(w, http.StatusOK, map[string]any{"answer": e.sealed, "files": files})
}

// releaseFiles is the controller's part of the bundle (10.7.2): the static files and release/ without answer.json
// and release/SHA256SUMS, which the reader's tool adds once it opened the sealed answer.
func (s *Server) releaseFiles(f *Fleet, e *exportJob, cp Checkpoint) (map[string][]byte, string, string) {
	out := map[string][]byte{}
	f.RLock()
	for p, b := range f.Files {
		if isStatic(p) {
			out[p] = b
		}
	}
	f.RUnlock()
	var from uint64
	for _, l := range e.req.Logs {
		if l.Log == "ctl" {
			from = l.Size
		}
	}
	_, hs, ok := f.Head("ctl", cp.Size)
	if !ok {
		return nil, "release-unavailable", "The ctl log is shorter than its checkpoint."
	}
	rel := map[string][]byte{"release/receipt.json": e.receipt, "release/ctl/checkpoint.txt": cp.Note}
	for i := from; i < cp.Size; i++ {
		b, _, _ := f.Leaf("ctl", i)
		n := strconv.FormatUint(i, 10)
		rel["release/ctl/leaves/"+n+".json"] = b
		key := s.Ledger.LeafKey(f.ID, i)
		if i != e.readIdx && i != uint64(e.exportIdx) {
			// Only access approvals beside this read and export carry a key (operator decision 2026-12-12); another
			// reader's read stays sealed (RT-2). A leaf whose key is gone stays sealed too.
			if key == nil {
				continue
			}
			if r, err := objects.OpenLeaf(f.ID, b, key); err != nil || r == nil || r.Kind != "approval" {
				continue
			}
		}
		if key == nil {
			return nil, "leaf-key-gone", "The controller no longer holds the key of ctl leaf " +
				strconv.FormatUint(i, 10) + " (a restart or an erased epoch)."
		}
		rel["release/ctl/keys/"+n+".key"] = []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	}
	proof, err := merkle.ConsistencyProof(hs, from)
	if err != nil {
		return nil, "release-unavailable", "No consistency proof from the bundle's ctl size: " + err.Error()
	}
	var cb strings.Builder
	for _, h := range proof {
		cb.WriteString(base64.StdEncoding.EncodeToString(h[:]) + "\n")
	}
	rel["release/ctl/consistency.txt"] = []byte(cb.String())
	for p, b := range rel {
		out[p] = b
	}
	return out, "", ""
}

// openerAnswerDigest finds the answer leaf the answering opener wrote for a request (its log is in clear): the
// digest of the bundle's SHA256SUMS, which the export leaf names. Another opener's log is not looked at.
func openerAnswerDigest(f *Fleet, opener, requestID string) (string, bool) {
	f.RLock()
	defer f.RUnlock()
	type leaf struct {
		Rec struct {
			Kind      string `json:"kind"`
			RequestID string `json:"request_id"`
			Opening   int64  `json:"opening"`
			Answer    string `json:"answer"`
		} `json:"rec"`
	}
	if l := f.Logs[opener]; l != nil && objects.OpenerID(opener) {
		opening := int64(-1)
		for i, b := range l.Leaves {
			var x leaf
			if json.Unmarshal(b, &x) != nil {
				continue
			}
			switch {
			case x.Rec.Kind == "opening" && x.Rec.RequestID == requestID:
				opening = int64(i)
			case x.Rec.Kind == "answer" && opening >= 0 && x.Rec.Opening == opening:
				return x.Rec.Answer, true
			}
		}
	}
	return "", false
}

// exportFilesOp is the opener op export_files: the controller's static part, for an export job the opener holds.
func (s *Server) exportFilesOp(w http.ResponseWriter, f *Fleet, opener string, q *Queue, body []byte) {
	var in struct {
		RequestID string `json:"request_id"`
	}
	if !decodeStrict(body, &in) || !reRequest.MatchString(in.RequestID) {
		badRequest(w, "The body is {\"request_id\": <request id>} (SPEC-opener.md section 4.1).")
		return
	}
	if !q.Holds(f.ID, opener, in.RequestID, true) {
		problem(w, http.StatusConflict, "job-not-held", "Job not held", "This opener holds no lease on that export job.", "",
			"Claim the job first.", "opener")
		return
	}
	out := map[string][]byte{}
	f.RLock()
	for p, b := range f.Files {
		if isStatic(p) {
			out[p] = b
		}
	}
	f.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"files": out})
}
