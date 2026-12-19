package apiserver

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

const now = vecgen.DemoCreated + 600

// memLedger is a test ledger: it records receipts and can be told to fail.
type memLedger struct {
	readers []*objects.Holder
	logged  map[string]*objects.Receipt
	fail    bool
}

func (l *memLedger) Readers(string) []*objects.Holder { return l.readers }
func (l *memLedger) Receipted(_, id string) bool      { return l.logged[id] != nil }
func (l *memLedger) AppendCtl(string, []byte) (uint64, error) {
	return 0, errors.New("memLedger: no ctl")
}
func (l *memLedger) LeafKey(string, uint64) []byte { return nil }

func (l *memLedger) AppendRead(_ string, _ Token, r *objects.Receipt, _ []byte, _ *ReadSecond) (uint64, []byte, error) {
	if l.fail {
		return 0, nil, errors.New("disk full")
	}
	l.logged[r.Offer.RequestID] = r
	return uint64(100 + len(l.logged)), make([]byte, 32), nil
}
func (l *memLedger) Evidence(_, id, principal string) (*Evidence, bool) {
	r := l.logged[id]
	if r == nil || r.Offer.Reader != principal {
		return nil, false
	}
	return &Evidence{Leaf: StoredLeaf{Log: "ctl", Index: 101, Bytes: []byte("leaf")}, LeafKey: make([]byte, 32)}, true
}

// answerKey is the reader's per-read key in these tests; the kit puts its public half in every receipt.
var answerKey = func() hpke.PrivateKey {
	k, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		panic(err)
	}
	return k
}()

func fixedAnswer(a string) Sealing {
	return func(*Fleet, *Query, Token) ([]byte, error) { return []byte(a), nil }
}

type kit struct {
	t      *testing.T
	srv    *Server
	h      http.Handler
	fleet  string
	ledger *memLedger
	priv   ed25519.PrivateKey // the reader key erin is enrolled with
	dpop   ed25519.PrivateKey // the client's DPoP key; every kit token but "plain" is bound to it
}

func newKit(t *testing.T) *kit {
	t.Helper()
	files := vecgen.DemoBundle()
	f, err := LoadAuditorBundle(files)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	led := &memLedger{logged: map[string]*objects.Receipt{}, readers: []*objects.Holder{{Fleet: f.ID, Principal: "erin",
		KeyFP: objects.Fingerprint(sp.Marshal()), Kind: "reader", Enrolled: now - 86400, NotAfter: now + 86400}}}
	other := strings.Repeat("0", 32)
	_, dk, _ := ed25519.GenerateKey(rand.Reader)
	jkt := okpJWK(dk.Public().(ed25519.PublicKey)).thumbprint()
	s := &Server{Fleets: map[string]*Fleet{f.ID: f}, Ledger: led, Answer: fixedAnswer(`{"v":1}`),
		Now: func() int64 { return now }, Skew: 60, Auth: StaticAuth{
			"t0":    {Fleet: f.ID, Principal: "witness-1", Scopes: []string{"read:t0"}, JKT: jkt},
			"erin":  {Fleet: f.ID, Principal: "erin", Scopes: []string{"read:t0", "read:t1"}, JKT: jkt},
			"erin2": {Fleet: f.ID, Principal: "erin", Scopes: []string{"read:t1", "read:t2"}, JKT: jkt},
			"frank": {Fleet: f.ID, Principal: "frank", Scopes: []string{"read:t1"}, JKT: jkt},
			"other": {Fleet: other, Principal: "erin", Scopes: []string{"read:t0", "read:t1"}, JKT: jkt},
			"plain": {Fleet: f.ID, Principal: "erin", Scopes: []string{"read:t0", "read:t1"}},
		}, Origin: "https://controller.example"}
	return &kit{t: t, srv: s, h: s.Handler(), fleet: f.ID, ledger: led, priv: priv, dpop: dk}
}

// do sends a request with the token under the DPoP scheme and a fresh proof from the kit's DPoP key.
func (k *kit) do(method, token, path string, body []byte) (int, map[string]any) {
	k.t.Helper()
	return k.send(method, path, body, func(r *http.Request) {
		if token != "" {
			r.Header.Set("Authorization", "DPoP "+token)
			r.Header.Set("DPoP", k.proof(r, token, nil))
		}
	})
}

// send sends a request prepared by prep and decodes the JSON answer.
func (k *kit) send(method, path string, body []byte, prep func(*http.Request)) (int, map[string]any) {
	k.t.Helper()
	r := httptest.NewRequest(method, "/api/v1/fleets/"+k.fleet+path, bytes.NewReader(body))
	prep(r)
	w := httptest.NewRecorder()
	k.h.ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		k.t.Fatalf("%s %s: body is not JSON: %q", method, path, w.Body.String())
	}
	return w.Code, out
}

func b64d(t *testing.T, v any) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(v.(string))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func noteRoot(t *testing.T, note []byte) (uint64, merkle.Hash) {
	t.Helper()
	lines := strings.SplitN(string(note), "\n", 4)
	size, _ := strconv.ParseUint(lines[1], 10, 64)
	var h merkle.Hash
	copy(h[:], b64d(t, lines[2]))
	return size, h
}

func hashList(t *testing.T, v any) []merkle.Hash {
	var out []merkle.Hash
	for _, x := range v.([]any) {
		var h merkle.Hash
		copy(h[:], b64d(t, x))
		out = append(out, h)
	}
	return out
}

// The T0 answers verify against the bundle's own cosigned checkpoints with the format code, as a client would.
func TestT0VerifiesAgainstCheckpoints(t *testing.T) {
	k := newKit(t)
	code, body := k.do("GET", "t0", "/logs", nil)
	if code != 200 {
		t.Fatalf("logs: %d %v", code, body)
	}
	logs := body["logs"].([]any)
	if len(logs) < 3 {
		t.Fatalf("want the demo's logs, got %d", len(logs))
	}
	for _, x := range logs {
		e := x.(map[string]any)
		log := e["log"].(string)
		size, root := noteRoot(t, b64d(t, e["checkpoint"].(map[string]any)["note"]))
		code, lv := k.do("GET", "t0", "/logs/"+log+"/leaves?from=0&limit=1024", nil)
		if code != 200 {
			t.Fatalf("%s leaves: %d", log, code)
		}
		var hs []merkle.Hash
		for _, l := range lv["leaves"].([]any) {
			hs = append(hs, merkle.LeafHash(b64d(t, l.(map[string]any)["bytes"])))
		}
		if uint64(len(hs)) < size || merkle.Root(hs[:size]) != root {
			t.Fatalf("%s: stored leaves do not give the checkpoint root", log)
		}
		last := size - 1
		code, inc := k.do("GET", "t0", "/logs/"+log+"/inclusion?index="+strconv.FormatUint(last, 10)+"&size="+strconv.FormatUint(size, 10), nil)
		if code != 200 || merkle.VerifyInclusion(last, size, hs[last], hashList(t, inc["path"]), root) != nil {
			t.Fatalf("%s: inclusion proof does not verify (%d)", log, code)
		}
		code, cps := k.do("GET", "t0", "/logs/"+log+"/checkpoints", nil)
		if code != 200 {
			t.Fatalf("%s checkpoints: %d", log, code)
		}
		notes := cps["checkpoints"].([]any)
		for i := 1; i < len(notes); i++ {
			s1, r1 := noteRoot(t, b64d(t, notes[i-1].(map[string]any)["note"]))
			s2, r2 := noteRoot(t, b64d(t, notes[i].(map[string]any)["note"]))
			_, cons := k.do("GET", "t0", "/logs/"+log+"/consistency?from="+strconv.FormatUint(s1, 10)+"&to="+strconv.FormatUint(s2, 10), nil)
			if merkle.VerifyConsistency(s1, s2, r1, r2, hashList(t, cons["path"])) != nil {
				t.Fatalf("%s: consistency %d-%d does not verify", log, s1, s2)
			}
		}
	}
}

func TestChainsAreExactEnvelopes(t *testing.T) {
	k := newKit(t)
	files := vecgen.DemoBundle()
	_, body := k.do("GET", "t0", "/manifests", nil)
	envs := body["envelopes"].([]any)
	if len(envs) != 2 {
		t.Fatalf("want 2 manifests, got %d", len(envs))
	}
	for i, e := range envs {
		env, err := envelope.Parse(b64d(t, e), 1<<16)
		if err != nil {
			t.Fatalf("manifest %d: %v", i+1, err)
		}
		if !bytes.Equal(env.Payload, files["manifests/000"+strconv.Itoa(i+1)+".json"]) || len(env.Entries) != 2 {
			t.Fatalf("manifest %d: payload or signatures differ from the stored files", i+1)
		}
	}
	_, page := k.do("GET", "t0", "/manifests?limit=1", nil)
	if n := page["next_from_serial"]; n != 2.0 {
		t.Fatalf("paging: next_from_serial %v, want 2", n)
	}
}

func TestAuthAndScopes(t *testing.T) {
	k := newKit(t)
	for _, c := range []struct {
		token, method, path string
		want                int
	}{
		{"", "GET", "/logs", 401},
		{"nope", "GET", "/logs", 401},
		{"other", "GET", "/logs", 403},
		{"erin2", "GET", "/logs", 403}, // no read:t0
		{"t0", "POST", "/reads", 403},  // no read:t1
		{"t0", "GET", "/logs/no-such/leaves?from=0", 404},
		{"t0", "GET", "/logs/ctl/inclusion?index=5&size=5", 400},
		{"t0", "GET", "/logs/ctl/leaves?from=01", 400},
		{"t0", "GET", "/nothing", 404},
	} {
		body := []byte(nil)
		if c.method == "POST" {
			body = query("t1", "")
		}
		code, p := k.do(c.method, c.token, c.path, body)
		if code != c.want {
			t.Errorf("%s %s as %q: %d, want %d (%v)", c.method, c.path, c.token, code, c.want, p["title"])
		}
		if code >= 400 && (p["next_step"] == "" || p["actor"] == "") {
			t.Errorf("%s %s: a problem without next step or actor", c.method, c.path)
		}
	}
}

func query(tier, why string) []byte {
	q := `{"v":1,"resource":"accesses","tier":"` + tier + `","logs":["node-1","ctl"],"from_idx":0,"to_idx":9`
	if why != "" {
		q += `,"reason":"` + base64.StdEncoding.EncodeToString([]byte(why)) + `"`
	}
	return []byte(q + "}")
}

// receipt signs a read receipt over an offer as reader principal with the kit's key, then lets mutate change it.
func (k *kit) receipt(offer map[string]any, principal string, mutate func(vecgen.Obj)) []byte {
	p := vecgen.Obj{"v": 1, "typ": objects.NSReceipt, "fleet": k.fleet, "request_id": offer["request_id"],
		"reader": principal, "tier": "t1", "surface": "api", "query": offer["query"],
		"answer_key": vecgen.B64(answerKey.PublicKey().Bytes()), "logs": []any{"ctl", "node-1"}, "from_idx": 0, "to_idx": 9, "nonce": vecgen.B64(make([]byte, 16)), "time": now - 5}
	if mutate != nil {
		mutate(p)
	}
	payload := vecgen.Enc(p)
	sig, err := sshsig.Sign(k.priv, objects.NSReceipt, payload)
	if err != nil {
		k.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{"envelope": vecgen.B64(envelope.Encode(payload, sig))})
	return b
}

func TestReadHandshake(t *testing.T) {
	k := newKit(t)
	code, offer := k.do("POST", "erin", "/reads", query("t1", ""))
	if code != 201 {
		t.Fatalf("open: %d %v", code, offer)
	}
	if offer["query"] != digest(query("t1", "")) || offer["result"] != nil || offer["size"] != nil {
		t.Fatalf("the request must name the query digest and nothing about an answer (none is built yet): %v", offer)
	}
	id := offer["request_id"].(string)
	code, rel := k.do("POST", "erin", "/reads/"+id+"/receipt", k.receipt(offer, "erin", nil))
	if code != 200 {
		t.Fatalf("receipt: %d %v", code, rel)
	}
	stmt, got, err := objects.OpenAnswer(answerKey, k.fleet, id, b64d(t, rel["answer"]))
	if err != nil || len(stmt) != 0 || string(got) != `{"v":1}` || rel["ctl_index"] != 101.0 || k.ledger.logged[id] == nil {
		t.Fatalf("release: %v %v", rel, err)
	}
	if code, _ := k.do("POST", "erin", "/reads/"+id+"/receipt", k.receipt(offer, "erin", nil)); code != 404 {
		t.Fatalf("a second receipt for one offer: %d, want 404", code)
	}
	if code, ev := k.do("GET", "erin", "/reads/"+id+"/evidence", nil); code != 200 || ev["leaf"] == nil {
		t.Fatalf("own evidence: %d", code)
	}
	if code, _ := k.do("GET", "frank", "/reads/"+id+"/evidence", nil); code != 404 {
		t.Fatalf("another reader's evidence: %d, want 404", code)
	}
}

func TestReceiptRefusals(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(vecgen.Obj)
		code   string
	}{
		{"query differs", func(p vecgen.Obj) { p["query"] = digest([]byte("other")) }, "receipt_mismatch"},
		{"no answer key", func(p vecgen.Obj) { delete(p, "answer_key") }, "field_missing"},
		{"range differs", func(p vecgen.Obj) { p["to_idx"] = 10 }, "receipt_mismatch"},
		{"old receipt", func(p vecgen.Obj) { p["time"] = now - 400 }, "expired"},
		{"future receipt", func(p vecgen.Obj) { p["time"] = now + 120 }, "not_yet_valid"},
		{"signed as another reader", func(p vecgen.Obj) { p["reader"] = "frank" }, "sig_key_binding"},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := newKit(t)
			_, offer := k.do("POST", "erin", "/reads", query("t1", ""))
			id := offer["request_id"].(string)
			code, p := k.do("POST", "erin", "/reads/"+id+"/receipt", k.receipt(offer, "erin", c.mutate))
			if code != 422 || p["code"] != c.code || p["answer"] != nil || len(k.ledger.logged) != 0 {
				t.Fatalf("got %d %v %v, want 422 %s and nothing logged", code, p["code"], p["detail"], c.code)
			}
		})
	}
}

func TestNoLogNoAnswer(t *testing.T) {
	k := newKit(t)
	k.ledger.fail = true
	_, offer := k.do("POST", "erin", "/reads", query("t1", ""))
	code, p := k.do("POST", "erin", "/reads/"+offer["request_id"].(string)+"/receipt", k.receipt(offer, "erin", nil))
	if code != 503 || p["answer"] != nil {
		t.Fatalf("ledger failure: %d %v; the answer must not leave", code, p)
	}
}

func TestOffersAreTheReadersOwn(t *testing.T) {
	k := newKit(t)
	_, offer := k.do("POST", "erin", "/reads", query("t1", ""))
	if code, _ := k.do("POST", "frank", "/reads/"+offer["request_id"].(string)+"/receipt", k.receipt(offer, "erin", nil)); code != 404 {
		t.Fatalf("another reader posting to erin's offer: %d, want 404", code)
	}
}

func TestT2NeedsScopeAndReason(t *testing.T) {
	k := newKit(t)
	if code, _ := k.do("POST", "erin", "/reads", query("t2", "INC-7")); code != 403 {
		t.Fatalf("t2 with a t1 token: %d, want 403", code)
	}
	if code, p := k.do("POST", "erin2", "/reads", query("t2", "")); code != 422 || p["code"] != "read_reason_missing" {
		t.Fatalf("t2 without reason: %d %v", code, p["code"])
	}
	if code, _ := k.do("POST", "erin2", "/reads", query("t2", "INC-7")); code != 201 {
		t.Fatalf("t2 with reason: %d", code)
	}
}

func TestQueryValidation(t *testing.T) {
	k := newKit(t)
	for _, q := range []string{
		`{"v":1,"resource":"accesses","tier":"t1","logs":["ctl"],"from_idx":5,"to_idx":4}`,
		`{"v":1,"resource":"heartbeats","tier":"t1","logs":["ctl"],"from_idx":0,"to_idx":4}`,
		`{"v":1,"resource":"accesses","tier":"t1","logs":["ctl","ctl"],"from_idx":0,"to_idx":4}`,
		`{"v":1,"resource":"accesses","tier":"t1","logs":["nope"],"from_idx":0,"to_idx":4}`,
		`{"v":1,"resource":"accesses","tier":"t1","logs":["ctl"],"from_idx":0,"to_idx":4,"extra":1}`,
		`{"v":1,"resource":"accesses","tier":"t1","logs":["ctl"],"from_idx":0}`,
		`{"v":1,"resource":"accesses","tier":"t1","logs":["ctl"],"from_idx":0,"to_idx":4} {}`,
		`{"v":1,"resource":"accesses","tier":"t1","logs":["ctl"],"from_idx":0,"to_idx":65536}`,
	} {
		if code, _ := k.do("POST", "erin", "/reads", []byte(q)); code != 400 {
			t.Errorf("%s: %d, want 400", q, code)
		}
	}
}

func TestOfferCap(t *testing.T) {
	k := newKit(t)
	k.srv.MaxOpen = 2
	for i := 0; i < 2; i++ {
		if code, _ := k.do("POST", "erin", "/reads", query("t1", "")); code != 201 {
			t.Fatalf("offer %d: %d", i, code)
		}
	}
	if code, _ := k.do("POST", "erin", "/reads", query("t1", "")); code != 429 {
		t.Fatalf("third offer: %d, want 429", code)
	}
	k.srv.Now = func() int64 { return now + offerTTL + 61 }
	if code, _ := k.do("POST", "erin", "/reads", query("t1", "")); code != 201 {
		t.Fatalf("after expiry: %d, want 201", code)
	}
}

// Receipt first (ADR-0019 OP0): a request opens nothing, so the answer is built only after the receipt is logged.
func TestNothingOpenedBeforeTheReceipt(t *testing.T) {
	k := newKit(t)
	built := 0
	k.srv.Answer = Sealing(func(*Fleet, *Query, Token) ([]byte, error) { built++; return []byte(`{"v":1}`), nil })
	_, offer := k.do("POST", "erin", "/reads", query("t1", ""))
	k.do("POST", "erin", "/reads/"+offer["request_id"].(string)+"/receipt",
		k.receipt(offer, "erin", func(p vecgen.Obj) { p["to_idx"] = 10 }))
	if built != 0 {
		t.Fatalf("the answer was built %d times for a request whose receipt was refused", built)
	}
	k.ledger.fail = true
	_, offer = k.do("POST", "erin", "/reads", query("t1", ""))
	k.do("POST", "erin", "/reads/"+offer["request_id"].(string)+"/receipt", k.receipt(offer, "erin", nil))
	if built != 0 {
		t.Fatal("the answer was built although the evidence_read leaf could not be written")
	}
	k.ledger.fail = false
	_, offer = k.do("POST", "erin", "/reads", query("t1", ""))
	if code, _ := k.do("POST", "erin", "/reads/"+offer["request_id"].(string)+"/receipt", k.receipt(offer, "erin", nil)); code != 200 || built != 1 {
		t.Fatalf("a logged read: %d, built %d, want 200 and 1", code, built)
	}
}

func TestReleaseCarriesLeafKey(t *testing.T) {
	k := newKit(t)
	_, offer := k.do("POST", "erin", "/reads", query("t1", ""))
	_, rel := k.do("POST", "erin", "/reads/"+offer["request_id"].(string)+"/receipt", k.receipt(offer, "erin", nil))
	if len(b64d(t, rel["leaf_key"])) != 32 {
		t.Fatalf("release without a 32-byte leaf key: %v", rel["leaf_key"])
	}
}
