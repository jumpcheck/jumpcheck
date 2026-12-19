package ctllog

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

const now = vecgen.DemoCreated + 600

// The generator derives every test key from its name (internal/vecgen/keys.go), so the demo fleet's keys can be
// rebuilt here without exporting anything from it.
func edKey(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("jumpcheck-test-key-v1:" + name))
	return ed25519.NewKeyFromSeed(s[:])
}

func auditKey(t *testing.T) hpke.PrivateKey {
	s := sha256.Sum256([]byte("jumpcheck-test-x25519-v1:audit-a"))
	k, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type fixture struct {
	t      *testing.T
	files  map[string][]byte
	fleet  *apiserver.Fleet
	state  *objects.FleetState
	man    *objects.Manifest
	erin   *objects.Holder
	ledger *Ledger
	h      http.Handler
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	files := vecgen.DemoBundle()
	f, err := apiserver.LoadAuditorBundle(files)
	if err != nil {
		t.Fatal(err)
	}
	st := &objects.FleetState{Fleet: f.ID, Manifests: [][]byte{files["manifests/0001.json"], files["manifests/0002.json"]}, Skew: 60}
	man, err := objects.ParseManifest(files["manifests/0002.json"])
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.Parse(files["readers/erin.json"], 1<<14)
	if err != nil {
		t.Fatal(err)
	}
	var hp struct {
		Principal, KeyFP, Kind string
		Enrolled, NotAfter     int64
	}
	var raw map[string]any
	_ = json.Unmarshal(env.Payload, &raw)
	hp.Principal, hp.KeyFP, hp.Kind = raw["principal"].(string), raw["key_fp"].(string), raw["kind"].(string)
	hp.Enrolled, hp.NotAfter = int64(raw["enrolled"].(float64)), int64(raw["not_after"].(float64))
	erin := &objects.Holder{Payload: env.Payload, Fleet: f.ID, Principal: hp.Principal, KeyFP: hp.KeyFP, Kind: hp.Kind,
		Enrolled: hp.Enrolled, NotAfter: hp.NotAfter}
	fx := &fixture{t: t, files: files, fleet: f, state: st, man: man, erin: erin}
	fx.ledger = fx.newLedger()
	srv := &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Ledger: fx.ledger, AllowBearer: true,
		Answer: answer(`{"v":1}`), Now: func() int64 { return now }, Skew: 60,
		Auth: apiserver.StaticAuth{"erin": {Fleet: f.ID, Principal: "erin", Issuer: "https://idp.example", Subject: "erin",
			Scopes: []string{"read:t0", "read:t1"}}}}
	fx.h = srv.Handler()
	return fx
}

func (fx *fixture) newLedger() *Ledger {
	fx.t.Helper()
	l, err := New(Config{Fleet: fx.fleet, State: fx.state, LogKey: edKey("ctl-log-a"),
		Readers: []*objects.Holder{fx.erin}, Now: func() int64 { return now }})
	if err != nil {
		fx.t.Fatal(err)
	}
	return l
}

func answer(a string) apiserver.Sealing {
	return func(*apiserver.Fleet, *apiserver.Query, apiserver.Token) ([]byte, error) { return []byte(a), nil }
}

// testAnswerKey is a fixed X25519 public key for the receipts here; these tests do not open the answer.
var testAnswerKey = vecgen.B64(func() []byte {
	k, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}())

func (fx *fixture) call(method, path string, body []byte) map[string]any {
	fx.t.Helper()
	r := httptest.NewRequest(method, "/api/v1/fleets/"+fx.fleet.ID+path, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer erin")
	w := httptest.NewRecorder()
	fx.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code >= 300 {
		fx.t.Fatalf("%s %s: %d %v", method, path, w.Code, out)
	}
	return out
}

// read runs one T1 read as erin through the API and returns the request id and the ctl index it was logged at.
func (fx *fixture) read() (string, uint64) {
	fx.t.Helper()
	q := []byte(`{"v":1,"resource":"accesses","tier":"t1","logs":["node-1","ctl"],"from_idx":0,"to_idx":9}`)
	offer := fx.call("POST", "/reads", q)
	p := vecgen.Obj{"v": 1, "typ": objects.NSReceipt, "fleet": fx.fleet.ID, "request_id": offer["request_id"],
		"reader": "erin", "tier": "t1", "surface": "api", "query": offer["query"], "answer_key": testAnswerKey,
		"logs": []any{"ctl", "node-1"}, "from_idx": 0, "to_idx": 9, "nonce": vecgen.B64(make([]byte, 16)), "time": now - 5}
	payload := vecgen.Enc(p)
	sig, err := sshsig.Sign(edKey("reader-a-erin"), objects.NSReceipt, payload)
	if err != nil {
		fx.t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"envelope": vecgen.B64(envelope.Encode(payload, sig))})
	rel := fx.call("POST", "/reads/"+offer["request_id"].(string)+"/receipt", body)
	return offer["request_id"].(string), uint64(rel["ctl_index"].(float64))
}

// cosign adds the demo witness's cosignature/v1 line to a signed note.
func cosign(note []byte, at int64) []byte {
	text, _, _ := bytes.Cut(note, []byte("\n\n"))
	text = append(text, '\n')
	wk := edKey("witness-a1")
	name := "witness-a1.example"
	msg := append([]byte("cosignature/v1\ntime "+strconv.FormatInt(at, 10)+"\n"), text...)
	sig := binary.BigEndian.AppendUint64(nil, uint64(at))
	sig = append(sig, ed25519.Sign(wk, msg)...)
	h := sha256.Sum256(append([]byte(name+"\n\x04"), wk.Public().(ed25519.PublicKey)...))
	return AddCosignature(note, "\xe2\x80\x94 "+name+" "+base64.StdEncoding.EncodeToString(append(h[:4], sig...))+"\n")
}

func TestReadIsLoggedSealedAndVerifiable(t *testing.T) {
	fx := newFixture(t)
	before := fx.fleet.Size("ctl")
	id, idx := fx.read()
	if idx != before {
		t.Fatalf("evidence_read at %d, want %d (right after the epoch leaf)", idx, before)
	}

	// The checkpoint: without a cosignature it is refused; with the demo witness's it is published.
	note, err := fx.ledger.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.ledger.Publish(note); reason.Of(err) != reason.SigThreshold {
		t.Fatalf("publish without a cosignature: %v, want sig_threshold", err)
	}
	if err := fx.ledger.Publish(cosign(note, now-10)); err != nil {
		t.Fatalf("publish: %v", err)
	}

	// The reader's evidence: its leaf, its key, and an inclusion proof under the published checkpoint.
	ev := fx.call("GET", "/reads/"+id+"/evidence", nil)
	leaf := ev["leaf"].(map[string]any)
	stored, _ := base64.StdEncoding.DecodeString(leaf["bytes"].(string))
	key, _ := base64.StdEncoding.DecodeString(ev["leaf_key"].(string))
	inc := ev["inclusion"].(map[string]any)
	cpNote, _ := base64.StdEncoding.DecodeString(ev["checkpoint"].(map[string]any)["note"].(string))
	lines := strings.SplitN(string(cpNote), "\n", 4)
	var root merkle.Hash
	rb, _ := base64.StdEncoding.DecodeString(lines[2])
	copy(root[:], rb)
	var path []merkle.Hash
	for _, x := range inc["path"].([]any) {
		var h merkle.Hash
		b, _ := base64.StdEncoding.DecodeString(x.(string))
		copy(h[:], b)
		path = append(path, h)
	}
	size, _ := strconv.ParseUint(lines[1], 10, 64)
	if merkle.VerifyInclusion(idx, size, merkle.LeafHash(stored), path, root) != nil {
		t.Fatal("the reader's inclusion proof does not verify")
	}
	var sl map[string]any
	_ = json.Unmarshal(stored, &sl)
	if sl["kc"] != base64.StdEncoding.EncodeToString(objects.KeyCommitment(key)) {
		t.Fatal("the leaf key does not match the leaf's key commitment")
	}

	// The verifier, holding the audit key, takes the whole ctl log: the demo's leaves stay closed (no key files),
	// the new epoch opens through its sealed key file, and the evidence_read record is re-checked against erin's
	// holder at the record's time (SPEC-formats 10.6).
	fx.verifyCtl(map[uint64]string{idx: "evidence_read"})
}

// verifyCtl runs op append over every ctl leaf with the audit key and the ledger's key files, and checks that the
// leaves at the given indexes open to the given kinds.
func (fx *fixture) verifyCtl(want map[uint64]string) {
	fx.t.Helper()
	ls := &objects.LeafState{Fleet: fx.fleet.ID, Manifest: fx.man, Audit: auditKey(fx.t), KeyFiles: fx.ledger.KeyFiles(),
		Readers: []*objects.Holder{fx.erin}, LeafKeys: map[string][]byte{}, Nodes: map[string]*objects.FleetState{}}
	for i := uint64(0); i < fx.fleet.Size("ctl"); i++ {
		b, _, _ := fx.fleet.Leaf("ctl", i)
		rec, err := ls.Append(b)
		if err != nil {
			fx.t.Fatalf("verifier refuses ctl leaf %d: %v", i, err)
		}
		if k, ok := want[i]; ok && (rec == nil || rec.Kind != k) {
			fx.t.Fatalf("ctl leaf %d: opened to %v, want %s", i, rec, k)
		}
	}
}

func TestRestartStartsANewEpoch(t *testing.T) {
	fx := newFixture(t)
	_, first := fx.read()
	files := fx.ledger.KeyFiles()
	fx.ledger = fx.newLedger() // a controller restart: new epoch key, new epoch leaf
	for k, v := range fx.ledger.KeyFiles() {
		files[k] = v
	}
	if len(files) != 2 {
		t.Fatalf("key files %v, want two epochs", len(files))
	}
	ls := &objects.LeafState{Fleet: fx.fleet.ID, Manifest: fx.man, Audit: auditKey(t), KeyFiles: files,
		Readers: []*objects.Holder{fx.erin}, LeafKeys: map[string][]byte{}, Nodes: map[string]*objects.FleetState{}}
	var kinds []string
	for i := uint64(0); i < fx.fleet.Size("ctl"); i++ {
		b, _, _ := fx.fleet.Leaf("ctl", i)
		rec, err := ls.Append(b)
		if err != nil {
			t.Fatalf("ctl leaf %d after restart: %v", i, err)
		}
		if i >= first && rec != nil {
			kinds = append(kinds, rec.Kind)
		}
	}
	if len(kinds) != 1 || kinds[0] != "evidence_read" {
		t.Fatalf("opened records after the first read: %v", kinds)
	}
}

func TestWrongLogKeyRefused(t *testing.T) {
	fx := newFixture(t)
	if _, err := New(Config{Fleet: fx.fleet, State: fx.state, LogKey: edKey("not-the-ctl-key"), Now: func() int64 { return now }}); err == nil {
		t.Fatal("a ledger with a key that is not the manifest's ctl_log_vkey was accepted")
	}
}

func TestPublishRefusesForeignRoot(t *testing.T) {
	fx := newFixture(t)
	fx.read()
	note, _ := fx.ledger.Checkpoint()
	// A note for one more leaf than the log holds, signed properly: beyond the stored log.
	bad := bytes.Replace(note, []byte("\n"+strconv.FormatUint(fx.fleet.Size("ctl"), 10)+"\n"),
		[]byte("\n"+strconv.FormatUint(fx.fleet.Size("ctl")+1, 10)+"\n"), 1)
	if err := fx.ledger.Publish(cosign(bad, now-10)); err == nil {
		t.Fatal("a checkpoint beyond the stored log was published")
	}
}

// Negative controls: the verifier really opens and checks what the ledger wrote.
func TestVerifierCatchesWhatItShould(t *testing.T) {
	fx := newFixture(t)
	fx.read()
	run := func(readers []*objects.Holder, files map[string][]byte) error {
		ls := &objects.LeafState{Fleet: fx.fleet.ID, Manifest: fx.man, Audit: auditKey(t), KeyFiles: files,
			Readers: readers, LeafKeys: map[string][]byte{}, Nodes: map[string]*objects.FleetState{}}
		for i := uint64(0); i < fx.fleet.Size("ctl"); i++ {
			b, _, _ := fx.fleet.Leaf("ctl", i)
			if _, err := ls.Append(b); err != nil {
				return err
			}
		}
		return nil
	}
	stranger := *fx.erin
	stranger.KeyFP = "SHA256:" + strings.Repeat("A", 43)
	if err := run([]*objects.Holder{&stranger}, fx.ledger.KeyFiles()); err == nil {
		t.Fatal("the evidence_read passed with a reader holder for another key")
	}
	files := fx.ledger.KeyFiles()
	for k, v := range files {
		files[k] = bytes.Replace(v, []byte(`"epoch":`), []byte(`"epoch":9`), 1) // a key file of another epoch
	}
	if err := run([]*objects.Holder{fx.erin}, files); err == nil {
		t.Fatal("the ctl leaves passed with a key file of another epoch")
	}
}

// The ledger stores no leaf keys: the release hands the reader its key, and once the epoch key is gone the
// evidence endpoint says so instead of serving a kept copy.
func TestLeafKeyOnlyWhileEpochKeyHeld(t *testing.T) {
	fx := newFixture(t)
	q := []byte(`{"v":1,"resource":"accesses","tier":"t1","logs":["node-1","ctl"],"from_idx":0,"to_idx":9}`)
	offer := fx.call("POST", "/reads", q)
	p := vecgen.Obj{"v": 1, "typ": objects.NSReceipt, "fleet": fx.fleet.ID, "request_id": offer["request_id"],
		"reader": "erin", "tier": "t1", "surface": "api", "query": offer["query"], "answer_key": testAnswerKey,
		"logs": []any{"ctl", "node-1"}, "from_idx": 0, "to_idx": 9, "nonce": vecgen.B64(make([]byte, 16)), "time": now - 5}
	payload := vecgen.Enc(p)
	sig, _ := sshsig.Sign(edKey("reader-a-erin"), objects.NSReceipt, payload)
	body, _ := json.Marshal(map[string]string{"envelope": vecgen.B64(envelope.Encode(payload, sig))})
	id := offer["request_id"].(string)
	rel := fx.call("POST", "/reads/"+id+"/receipt", body)
	key, _ := base64.StdEncoding.DecodeString(rel["leaf_key"].(string))
	stored, _, _ := fx.fleet.Leaf("ctl", uint64(rel["ctl_index"].(float64)))
	var sl map[string]any
	_ = json.Unmarshal(stored, &sl)
	if sl["kc"] != base64.StdEncoding.EncodeToString(objects.KeyCommitment(key)) {
		t.Fatal("the released leaf key does not match the leaf's commitment")
	}
	fx.ledger.mu.Lock()
	fx.ledger.epochKey = nil // what a restart or erasure leaves behind
	fx.ledger.mu.Unlock()
	r := httptest.NewRequest("GET", "/api/v1/fleets/"+fx.fleet.ID+"/reads/"+id+"/evidence", nil)
	r.Header.Set("Authorization", "Bearer erin")
	w := httptest.NewRecorder()
	fx.h.ServeHTTP(w, r)
	if w.Code != http.StatusGone {
		t.Fatalf("evidence after the epoch key is gone: %d, want 410", w.Code)
	}
}
