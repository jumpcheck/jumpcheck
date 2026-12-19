package apiserver

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Query is a read query (ReadQuery in api/openapi.json). The digest in the receipt is over the request body bytes,
// not over this struct.
type Query struct {
	V        int      `json:"v"`
	Resource string   `json:"resource"`
	Tier     string   `json:"tier"`
	Logs     []string `json:"logs"`
	FromIdx  *uint64  `json:"from_idx"`
	ToIdx    *uint64  `json:"to_idx"`
	Filter   *Filter  `json:"filter,omitempty"`
	Reason   []byte   `json:"reason,omitempty"`
}

// Filter narrows a read.
type Filter struct {
	Node          string  `json:"node,omitempty"`
	Target        string  `json:"target,omitempty"`
	Ticket        string  `json:"ticket,omitempty"`
	Serial        *uint64 `json:"serial,omitempty"`
	State         string  `json:"state,omitempty"`
	BundleRequest string  `json:"bundle_request,omitempty"`
}

var resources = []string{"accesses", "sessions", "requests", "bundles", "readers", "bundle-requests", "bundle-download", "effective-access"}

// check validates a query against the fleet; it returns the detail sentence of the first problem, or "".
func (q *Query) check(f *Fleet) string {
	switch {
	case q.V != 1:
		return "v must be 1."
	case !slices.Contains(resources, q.Resource):
		return "resource is not one of the readable resources."
	case q.Tier != "t1" && q.Tier != "t2":
		return "tier must be t1 or t2."
	case len(q.Logs) < 1 || len(q.Logs) > 64:
		return "logs names 1 to 64 logs."
	case q.FromIdx == nil || q.ToIdx == nil || *q.FromIdx > *q.ToIdx || *q.ToIdx > 1<<53-1:
		return "from_idx and to_idx are required, with from_idx <= to_idx."
	case *q.ToIdx-*q.FromIdx >= objects.ReadRangeMax:
		return "from_idx to to_idx spans at most 65536 indices; split the read."
	case len(q.Reason) > 256:
		return "reason is at most 256 bytes."
	}
	seen := map[string]bool{}
	for _, l := range q.Logs {
		if seen[l] || f.Logs[l] == nil {
			return "logs must name distinct logs of this fleet."
		}
		seen[l] = true
	}
	if fl := q.Filter; fl != nil {
		if (fl.Node != "" && !reID.MatchString(fl.Node)) || (fl.Ticket != "" && !reRequest.MatchString(fl.Ticket)) ||
			(fl.BundleRequest != "" && !reRequest.MatchString(fl.BundleRequest)) || len(fl.Target) > 64 ||
			(fl.State != "" && !slices.Contains([]string{"pending", "decided", "open", "closed"}, fl.State)) ||
			(fl.Serial != nil && (*fl.Serial < 1 || *fl.Serial > 1<<53-1)) {
			return "filter has a member out of its range."
		}
	}
	return ""
}

func newRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Server) openRead(w http.ResponseWriter, r *http.Request, f *Fleet, tok Token) {
	body, err := io.ReadAll(io.LimitReader(r.Body, queryCap+1))
	if err != nil || len(body) > queryCap {
		badRequest(w, "The query is at most 8192 bytes.")
		return
	}
	var q Query
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil || dec.More() {
		badRequest(w, "The query is not a ReadQuery object.")
		return
	}
	f.RLock()
	d := q.check(f)
	f.RUnlock()
	if d != "" {
		badRequest(w, d)
		return
	}
	scope := "read:" + q.Tier
	if !tok.Has(scope) {
		scopeProblem(w, scope)
		return
	}
	if q.Tier == "t2" && len(q.Reason) == 0 {
		problem(w, http.StatusUnprocessableEntity, "read-reason-missing", "A T2 read needs a reason",
			"Re-identifying people needs a stated reason, which the receipt repeats and signs.", reason.ReadReasonMissing,
			"Add a reason (at most 256 bytes) to the query.", "caller")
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
	logs := slices.Clone(q.Logs)
	sort.Strings(logs) // the receipt's logs is a set in byte order
	off := &objects.Offer{RequestID: newRequestID(), Reader: tok.Principal, Tier: q.Tier, Surface: "api",
		Query: digest(body), Logs: logs, FromIdx: int64(*q.FromIdx), ToIdx: int64(*q.ToIdx), Reason: q.Reason}
	h := &held{fleet: f.ID, principal: tok.Principal, offer: off, query: &q, body: body, expires: now + offerTTL + s.Skew}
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
	writeJSON(w, http.StatusCreated, map[string]any{"request_id": off.RequestID, "query": off.Query,
		"expires": h.expires})
}

// openFor reports whether the reader is at its open-offer cap, after dropping expired offers.
func (s *Server) openFor(fleet, principal string, now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire(now)
	return s.full(fleet, principal)
}

// full reports whether the reader is at its cap. The caller holds s.mu.
func (s *Server) full(fleet, principal string) bool {
	max, open := s.MaxOpen, 0
	if max == 0 {
		max = 16
	}
	for _, h := range s.offers {
		if h.fleet == fleet && h.principal == principal {
			open++
		}
	}
	return open >= max
}

// expire drops requests past their time; nothing was opened for them (receipt first). The caller holds s.mu.
func (s *Server) expire(now int64) {
	for id, h := range s.offers {
		if now >= h.expires {
			delete(s.offers, id)
		}
	}
}

func (s *Server) submitReceipt(w http.ResponseWriter, r *http.Request, f *Fleet, tok Token) {
	if !tok.Has("read:t1") && !tok.Has("read:t2") {
		scopeProblem(w, "read:t1 or read:t2")
		return
	}
	id := r.PathValue("request_id")
	body, err := io.ReadAll(io.LimitReader(r.Body, receiptBody+1))
	var in struct {
		Envelope       string `json:"envelope"`
		Second         string `json:"second"`
		SecondApproval string `json:"second_approval"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err != nil || len(body) > receiptBody || dec.Decode(&in) != nil || in.Envelope == "" {
		badRequest(w, "The body is {\"envelope\": <base64 of the receipt envelope>}.")
		return
	}
	env, err := base64.StdEncoding.Strict().DecodeString(in.Envelope)
	if err != nil {
		badRequest(w, "envelope is not canonical base64.")
		return
	}
	var second *ReadSecond
	if in.Second != "" || in.SecondApproval != "" {
		ab, err := base64.StdEncoding.Strict().DecodeString(in.SecondApproval)
		if err != nil || in.Second == "" || len(ab) == 0 {
			badRequest(w, "second and second_approval come together; second_approval is canonical base64.")
			return
		}
		second = &ReadSecond{ID: in.Second, Approval: ab}
	}
	now := s.now()
	s.mu.Lock()
	s.expire(now)
	h := s.offers[id]
	if h != nil && (h.fleet != f.ID || h.principal != tok.Principal) {
		h = nil // another reader's offer is not shown to exist
	}
	if h != nil {
		delete(s.offers, id) // one receipt attempt per offer; a refused receipt needs a new read
	}
	s.mu.Unlock()
	if h == nil || !reRequest.MatchString(id) {
		problem(w, http.StatusNotFound, "offer-unknown", "No open request", "There is no open read request with this id for this reader; requests last 300 seconds and take one receipt.",
			"", "Start the read again with POST reads.", "caller")
		return
	}
	st := &objects.ReceiptState{Fleet: f.ID, Now: now, Skew: s.Skew, Readers: s.Ledger.Readers(f.ID),
		Offers: map[string]*objects.Offer{id: h.offer}, Receipts: map[string]bool{id: s.Ledger.Receipted(f.ID, id)}}
	rc, err := objects.VerifyReceipt(st, env)
	if err != nil {
		code := reason.Of(err)
		problem(w, http.StatusUnprocessableEntity, "receipt-refused", "Receipt refused",
			"The read receipt did not pass the controller's checks (SPEC-formats 10.6); no answer was released.", code,
			"Start the read again and sign a receipt over the new request with your enrolled reader key.", "caller")
		return
	}
	if code, detail := checkSecond(f, rc, second, s.Skew); code != "" {
		problem(w, http.StatusUnprocessableEntity, "read-second-approver", "Names need a second person", detail, code,
			"Ask a read approver of this fleet to approve this request, then sign again.", "caller")
		return
	}
	idx, key, err := s.Ledger.AppendRead(f.ID, tok, rc, env, second)
	if err != nil {
		problem(w, http.StatusServiceUnavailable, "ledger-unavailable", "The read could not be logged",
			"The controller could not write the evidence_read leaf, so it releases no answer.", "",
			"Try the read again later; tell the fleet operator if it persists.", "fleet-operator")
		return
	}
	job := &ReadJob{Fleet: f, Query: h.query, QueryBytes: h.body, Token: tok, Receipt: rc, Envelope: env, CtlIndex: idx,
		LeafKey: key, Export: h.export != nil}
	job.CtlLeaf, _, _ = f.Leaf("ctl", idx)
	for _, rd := range s.Ledger.Readers(f.ID) {
		if rd.Principal == tok.Principal && rd.Kind == "reader" {
			job.Holder = rd.Envelope
		}
	}
	if job.Export {
		s.startExport(f, tok, h, env, idx)
	}
	sealed, err := s.Answer.Answer(job)
	if job.Export && (err == nil || errors.Is(err, ErrPending)) {
		// The bundle needs its export leaf and a cosigned ctl checkpoint first: GET reads/{id}/export hands it out.
		writeJSON(w, http.StatusAccepted, map[string]any{"ctl_index": idx, "leaf_key": key, "answer": nil})
		return
	}
	if errors.Is(err, ErrPending) {
		writeJSON(w, http.StatusAccepted, map[string]any{"ctl_index": idx, "leaf_key": key, "answer": nil})
		return
	}
	if err != nil {
		code := reason.Of(err)
		var rf *Refusal
		if errors.As(err, &rf) {
			code = rf.Code
		}
		problem(w, http.StatusUnprocessableEntity, "not-answerable", "The read is logged but could not be answered",
			"The receipt is logged at ctl index "+strconv.FormatUint(idx, 10)+"; building or sealing the answer failed: "+err.Error(), code,
			"Correct the query and start a new read; the logged read stays as evidence of the attempt.", "caller")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ctl_index": idx, "leaf_key": key, "answer": sealed})
}

func (s *Server) getEvidence(w http.ResponseWriter, r *http.Request, f *Fleet, tok Token) {
	if !tok.Has("read:t1") && !tok.Has("read:t2") {
		scopeProblem(w, "read:t1 or read:t2")
		return
	}
	id := r.PathValue("request_id")
	ev, ok := Evidence{}, false
	if reRequest.MatchString(id) {
		var p *Evidence
		if p, ok = s.Ledger.Evidence(f.ID, id, tok.Principal); ok {
			ev = *p
		}
	}
	if ok && ev.LeafKey == nil {
		problem(w, http.StatusGone, "leaf-key-gone", "Leaf key no longer held",
			"The controller no longer holds the key of this read's epoch (it restarted, or the epoch was erased); it never stores leaf keys.",
			"", "Use the leaf key from the read's release; the leaf and its inclusion proof are still served at T0.", "caller")
		return
	}
	if !ok {
		problem(w, http.StatusNotFound, "read-unknown", "No such read of yours", "There is no logged read with this request id by this reader.",
			"", "Check the request id from the read's answer.", "caller")
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

// checkSecond checks the read approval of a receipt (SPEC-formats 10.6.1) before anything is logged: a T2 read
// carries one, and it verifies under the fleet's newest manifest for this request, query and reader. It returns the
// reason code and a detail sentence, or "".
func checkSecond(f *Fleet, rc *objects.Receipt, second *ReadSecond, skew int64) (string, string) {
	o := rc.Offer
	if second == nil {
		if m := f.manifest(); o.Tier == "t2" && (m == nil || !m.ReadApprovalWaived()) {
			return reason.ReadSecondApprover, "A T2 read names people, so a read approver of this fleet must approve it first."
		}
		return "", ""
	}
	man := f.manifest()
	if man == nil {
		return reason.ReadSecondApprover, "The controller holds no manifest to check the approval against."
	}
	t, _ := rc.V.Get("time")
	err := objects.VerifyReadApproval(man, second.Approval, objects.ReadRef{Fleet: f.ID, RequestID: o.RequestID,
		Query: o.Query, Reader: o.Reader, Second: second.ID, ReceiptTime: int64(t.Num), Skew: skew})
	if err != nil {
		return reason.Of(err), "The read approval did not verify for this request, query and reader: " + err.Error() + "."
	}
	return "", ""
}
