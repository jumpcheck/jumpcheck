package apiserver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// Token is what an access token grants: one fleet, one principal, a set of scopes (ADR-0012, ADR-0018 R5).
type Token struct {
	Fleet     string
	Principal string
	Scopes    []string
	Issuer    string // the identity provider's iss, as the token states it
	Subject   string // the token's sub
	JKT       string // cnf.jkt: thumbprint of the DPoP key the token is bound to (RFC 9449)
	X5T       string // cnf.x5t#S256: thumbprint of the TLS client certificate it is bound to (RFC 8705)
}

// Has reports whether the token carries scope s.
func (t Token) Has(s string) bool { return slices.Contains(t.Scopes, s) }

// Auth turns a request's access token into a Token. A real deployment validates an OIDC access token; tests and the
// development server use StaticAuth.
type Auth interface {
	Authorize(token string) (Token, bool)
}

// StaticAuth maps bearer strings to tokens.
type StaticAuth map[string]Token

// Authorize implements Auth.
func (a StaticAuth) Authorize(token string) (Token, bool) { t, ok := a[token]; return t, ok }

// ReadJob is a read whose receipt is verified and logged: everything an answerer, or the opener it hands the read to,
// needs (SPEC-opener.md section 3).
type ReadJob struct {
	Fleet      *Fleet
	Query      *Query
	QueryBytes []byte // the query exactly as the reader sent it
	Token      Token
	Receipt    *objects.Receipt
	Envelope   []byte // the receipt envelope bytes
	CtlIndex   uint64 // the evidence_read leaf
	CtlLeaf    []byte
	LeafKey    []byte
	Holder     []byte // the reader's holder envelope, when the ledger keeps it
	Export     bool   // an export: the opener holds it 900 s and it goes to another only after 1800 s
}

// ErrPending is an answerer's way to say the read is queued and its answer will come later (GET reads/{id}/answer).
var ErrPending = errors.New("apiserver: answer pending")

// Answerer opens records and returns the sealed answer of a read (SPEC-formats 10.6): the answer statement and the
// ReadAnswer bytes, framed, padded and sealed to the receipt's answer key. It runs only after the receipt is verified
// and the evidence_read leaf is written (receipt first, ADR-0019 OP0). Queue hands the read to the fleet's opener;
// Sealing is the in-process form.
type Answerer interface {
	Answer(j *ReadJob) ([]byte, error)
}

// Sealing builds the answer in process and seals it to the receipt's answer key, with no answer statement: the form
// of a ctl-only read (section 10.6), and of every read until the opener is built. A reader refuses it for a read
// over node logs (answer_invalid), which is the honest state until then.
type Sealing func(f *Fleet, q *Query, tok Token) ([]byte, error)

// Answer implements Answerer.
func (b Sealing) Answer(j *ReadJob) ([]byte, error) {
	j.Fleet.RLock()
	a, err := b(j.Fleet, j.Query, j.Token)
	j.Fleet.RUnlock()
	if err != nil {
		return nil, err
	}
	return objects.SealAnswer(j.Receipt.AnswerKey(), j.Fleet.ID, j.Receipt.Offer.RequestID, nil, a)
}

// Ledger is the controller's side of the ctl log for reads: the reader holders in force, whether a request id is
// already receipted, and the append of the evidence_read leaf that must happen before an answer leaves.
type Ledger interface {
	Readers(fleet string) []*objects.Holder
	Receipted(fleet, requestID string) bool
	// AppendRead writes the evidence_read leaf carrying the receipt envelope bytes and returns its ctl index and
	// leaf key, which the reader keeps (the controller does not). An error means nothing was written and no answer
	// is released.
	// second is the read approval (SPEC-formats 10.6.1), verified by the caller; nil for a read without one.
	AppendRead(fleet string, tok Token, r *objects.Receipt, envelope []byte, second *ReadSecond) (uint64, []byte, error)
	// Evidence returns the caller's own evidence_read leaf, its key and, once covered, the inclusion proof and
	// checkpoint. ok is false when the request id is unknown or belongs to another reader. LeafKey is nil when the
	// epoch key is no longer held (a restart, or erasure); the reader has the key from the release.
	Evidence(fleet, requestID, principal string) (ev *Evidence, ok bool)
	// AppendCtl writes a ctl record (an export leaf) and returns its index.
	AppendCtl(fleet string, record []byte) (uint64, error)
	// LeafKey is the leaf key of a ctl leaf whose epoch key the ledger still holds, else nil.
	LeafKey(fleet string, idx uint64) []byte
}

// ReadSecond is the second person of a read: the read approver id and its signed approval envelope.
type ReadSecond struct {
	ID       string
	Approval []byte
}

// Evidence is the answer of GET reads/{id}/evidence.
type Evidence struct {
	Leaf       StoredLeaf      `json:"leaf"`
	LeafKey    []byte          `json:"leaf_key"`
	Inclusion  *Inclusion      `json:"inclusion"`
	Checkpoint *CheckpointJSON `json:"checkpoint"`
}

// Server serves api/v1.
type Server struct {
	Fleets      map[string]*Fleet
	Auth        Auth
	Answer      Answerer
	Ledger      Ledger
	Now         func() int64 // controller clock, seconds; nil means time.Now
	Skew        int64        // the fleet's skew_s
	MaxOpen     int          // open offers per principal; 0 means 16
	Origin      string       // the public origin clients address, e.g. https://controller.example; DPoP htu is Origin + path
	AllowBearer bool         // accept unbound bearer tokens: development and tests only (ADR-0018 R6)
	// Started is the controller clock when this process started serving, or 0. Opener requests and DPoP proofs dated
	// before Started + Skew are refused: the nonce and proof caches live in memory, and this fence keeps anything
	// seen before a restart from being replayed after it, without a store on disk.
	Started int64
	// OpenerCert requires the opener's TLS client certificate on every opener call: for a controller that terminates
	// the openers' TLS itself, with no inspecting proxy on the way (SPEC-opener.md section 2).
	OpenerCert bool

	mu        sync.Mutex
	offers    map[string]*held      // request id -> the reader's request, until its receipt
	exports   map[string]*exportJob // request id -> a receipted export, until its release is fetched
	exportIDs map[string]bool       // fleet/export_id of every receipted export (RT-8)
	replay    replayCache
	opener    openerState
}

type held struct {
	fleet, principal string
	offer            *objects.Offer
	query            *Query
	body             []byte                 // the query bytes as sent
	export           *objects.ExportRequest // an export (surface export), else nil
	expires          int64
}

const (
	offerTTL     = 300
	queryCap     = 8192
	receiptBody  = 16384
	defaultLimit = 256
	maxLimit     = 1024
)

var reID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$`)
var reFleet = regexp.MustCompile(`^[0-9a-f]{32}$`)
var reRequest = regexp.MustCompile(`^[0-9a-f]{32}$`)
var rePrincipal = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func (s *Server) now() int64 {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().Unix()
}

// Handler returns the API's routes under /api/v1.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	t0 := func(h func(http.ResponseWriter, *http.Request, *Fleet)) http.HandlerFunc {
		return s.guard(func(w http.ResponseWriter, r *http.Request, f *Fleet, tok Token) {
			if !tok.Has("read:t0") {
				scopeProblem(w, "read:t0")
				return
			}
			f.RLock()
			defer f.RUnlock()
			h(w, r, f)
		})
	}
	p := "/api/v1/fleets/{fleet}"
	m.HandleFunc("GET "+p+"/logs", t0(s.listLogs))
	m.HandleFunc("GET "+p+"/logs/{log}/checkpoints", t0(s.listCheckpoints))
	m.HandleFunc("GET "+p+"/logs/{log}/consistency", t0(s.getConsistency))
	m.HandleFunc("GET "+p+"/logs/{log}/inclusion", t0(s.getInclusion))
	m.HandleFunc("GET "+p+"/logs/{log}/leaves", t0(s.listLeaves))
	m.HandleFunc("GET "+p+"/manifests", t0(func(w http.ResponseWriter, r *http.Request, f *Fleet) { s.envelopeChain(w, r, f.Manifests) }))
	m.HandleFunc("GET "+p+"/topologies", t0(func(w http.ResponseWriter, r *http.Request, f *Fleet) { s.envelopeChain(w, r, f.Topologies) }))
	m.HandleFunc("GET "+p+"/witnesses", t0(s.listWitnesses))
	m.HandleFunc("GET "+p+"/heartbeats", t0(s.listHeartbeats))
	m.HandleFunc("POST "+p+"/reads", s.guard(s.openRead))
	m.HandleFunc("POST "+p+"/reads/{request_id}/receipt", s.guard(s.submitReceipt))
	m.HandleFunc("GET "+p+"/reads/{request_id}/evidence", s.guard(s.getEvidence))
	m.HandleFunc("GET "+p+"/reads/{request_id}/answer", s.guard(s.getAnswer))
	m.HandleFunc("POST "+p+"/reads/exports", s.guard(s.openExport))
	m.HandleFunc("GET "+p+"/reads/{request_id}/export", s.guard(s.getExport))
	m.HandleFunc("POST /opener/v1/fleets/{fleet}/{op}", s.openerCall)
	m.HandleFunc("POST /node/v1/fleets/{fleet}/heartbeat", s.postHeartbeat)
	m.HandleFunc("POST /node/v1/fleets/{fleet}/logs/{node}/leaves", s.postUpload)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		problem(w, http.StatusNotFound, "not-found", "No such resource", "There is no API resource at this path.",
			"", "Check the path against api/openapi.json.", "caller")
	})
	return m
}

// guard authenticates, binds the token to the path's fleet and finds the fleet.
func (s *Server) guard(h func(http.ResponseWriter, *http.Request, *Fleet, Token)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		tok, good := Token{}, false
		if (scheme == "DPoP" || scheme == "Bearer") && token != "" && s.Auth != nil {
			tok, good = s.Auth.Authorize(token)
		}
		if !good {
			w.Header().Set("WWW-Authenticate", `DPoP algs="`+dpopAlgs+`"`)
			problem(w, http.StatusUnauthorized, "token-missing", "No valid access token",
				"The request carries no access token, or one this controller does not accept.", "",
				"Get a DPoP-bound access token for this fleet from the identity provider and send it with a DPoP proof.", "caller")
			return
		}
		if typ, detail := s.bind(r, scheme, token, tok); typ != "" {
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof", algs="`+dpopAlgs+`"`)
			problem(w, http.StatusUnauthorized, typ, "Token not proven", detail, "",
				"Send the token with a fresh DPoP proof from the key it is bound to, or over the bound TLS client certificate.", "caller")
			return
		}
		fleet := r.PathValue("fleet")
		if !reFleet.MatchString(fleet) || tok.Fleet != fleet {
			problem(w, http.StatusForbidden, "wrong-fleet", "Token is for another fleet",
				"A token is issued for one fleet and refused on every other.", "",
				"Use a token issued for this fleet.", "caller")
			return
		}
		f := s.Fleets[fleet]
		if f == nil {
			problem(w, http.StatusNotFound, "fleet-unknown", "Fleet not hosted here",
				"This controller does not host the fleet in the path.", "", "Check the fleet id.", "caller")
			return
		}
		h(w, r, f, tok)
	}
}

// problem writes an RFC 9457 problem. code is a registry code or empty.
func problem(w http.ResponseWriter, status int, typ, title, detail, code, next, actor string) {
	body := map[string]any{"type": "https://jumpcheck.example/problems/" + typ, "title": title, "status": status,
		"detail": detail, "next_step": next, "actor": actor}
	if code != "" {
		body["code"] = code
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func scopeProblem(w http.ResponseWriter, scope string) {
	problem(w, http.StatusForbidden, "scope-missing", "Token lacks a scope",
		"This operation needs the scope "+scope+".", "", "Ask the fleet operator for a token with "+scope+".", "fleet-operator")
}

func badRequest(w http.ResponseWriter, detail string) {
	problem(w, http.StatusBadRequest, "bad-request", "Request not understood", detail, "",
		"Correct the request against api/openapi.json.", "caller")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func digest(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }
