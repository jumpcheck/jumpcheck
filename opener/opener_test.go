package opener

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/controller/ctllog"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

const now = vecgen.DemoCreated + 600

// The demo fleet's test keys, rebuilt from their labels (SPEC-formats 17.1) without exporting them from vecgen.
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

type rig struct {
	t      *testing.T
	fleet  *apiserver.Fleet
	man    *objects.Manifest
	ts     *httptest.Server
	dir    string
	answer hpke.PrivateKey
	client *http.Client // the reader's
	srv    *apiserver.Server
}

// newRig serves the demo fleet with a real ctl ledger and an opener queue, over HTTP.
func newRig(t *testing.T) *rig { return newRigWith(t, 15*time.Second, false) }

// newRigWith: wait is how long a receipt waits for the opener; tlsOn serves TLS asking for a client certificate.
func newRigWith(t *testing.T, wait time.Duration, tlsOn bool) *rig {
	return newRigDemo(t, wait, tlsOn, vecgen.DemoOpts{})
}

// newRigDemo is newRigWith over the demo fleet bent as o says.
func newRigDemo(t *testing.T, wait time.Duration, tlsOn bool, o vecgen.DemoOpts) *rig {
	t.Helper()
	files := vecgen.DemoBundleWith(o)
	f, err := apiserver.LoadAuditorBundle(files)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range vecgen.DemoKeyFilesWith(o) {
		log, ep, _ := strings.Cut(k, "/")
		n, _ := strconv.ParseInt(ep, 10, 64)
		if err := f.AddKeyFile(log, n, v); err != nil {
			t.Fatal(err)
		}
	}
	st := &objects.FleetState{Fleet: f.ID, Manifests: [][]byte{files["manifests/0001.json"], files["manifests/0002.json"]}, Skew: 60}
	man, _ := st.Stored()
	erin, err := objects.VerifyHolderKept(st, files["readers/erin.json"])
	if err != nil {
		t.Fatal(err)
	}
	clock := func() int64 { return now }
	led, err := ctllog.New(ctllog.Config{Fleet: f, State: st, LogKey: edKey("ctl-log-a"), Readers: []*objects.Holder{erin}, Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	srv := &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Ledger: led, AllowBearer: true,
		Answer: &apiserver.Queue{Wait: wait, Now: clock}, Now: clock, Skew: 60,
		Auth: apiserver.StaticAuth{"erin": {Fleet: f.ID, Principal: "erin", Issuer: "https://idp.example", Subject: "erin",
			Scopes: []string{"read:t0", "read:t1", "read:t2"}}}}
	ts := httptest.NewUnstartedServer(srv.Handler())
	if tlsOn {
		ts.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
		ts.StartTLS()
	} else {
		ts.Start()
	}
	t.Cleanup(ts.Close)
	srv.Origin = ts.URL
	ak, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, fleet: f, man: man, ts: ts, dir: t.TempDir(), answer: ak, client: http.DefaultClient, srv: srv}
	if tlsOn {
		r.client = ts.Client()
		r.client.Transport.(*http.Transport).TLSClientConfig.Certificates = ts.TLS.Certificates // any client certificate
	}
	return r
}

func (r *rig) opener() *Opener {
	r.t.Helper()
	o, err := New(Config{Controller: r.ts.URL, Fleet: r.fleet.ID, Genesis: vecgen.DemoGenesis(), ID: "opn",
		Key: edKey("opener-a"), LogKey: edKey("opn-log-a"), Audit: auditKey(r.t), StateDir: r.dir,
		Now: func() int64 { return now }, WaitS: 10})
	if err != nil {
		r.t.Fatal(err)
	}
	return o
}

func (r *rig) post(path string, body []byte) (int, map[string]any) {
	r.t.Helper()
	req, _ := http.NewRequest("POST", r.ts.URL+"/api/v1/fleets/"+r.fleet.ID+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer erin")
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// read opens a read as erin and signs its receipt; it returns the request id, the receipt envelope and the
// release (status and body), which waits for the opener.
func (r *rig) read(tier string) (string, []byte, int, map[string]any) {
	r.t.Helper()
	q := `{"v":1,"resource":"sessions","tier":"` + tier + `","logs":["node-1"],"from_idx":0,"to_idx":9`
	if tier == "t2" {
		q += `,"reason":"` + base64.StdEncoding.EncodeToString([]byte("incident 7")) + `"`
	}
	code, offer := r.post("/reads", []byte(q+"}"))
	if code != 201 {
		r.t.Fatalf("open: %d %v", code, offer)
	}
	p := vecgen.Obj{"v": 1, "typ": objects.NSReceipt, "fleet": r.fleet.ID, "request_id": offer["request_id"],
		"reader": "erin", "tier": tier, "surface": "api", "query": offer["query"],
		"answer_key": vecgen.B64(r.answer.PublicKey().Bytes()), "logs": []any{"node-1"}, "from_idx": 0, "to_idx": 9,
		"nonce": vecgen.B64(make([]byte, 16)), "time": now - 5}
	if tier == "t2" {
		p["reason"] = base64.StdEncoding.EncodeToString([]byte("incident 7"))
	}
	payload := vecgen.Enc(p)
	sig, err := sshsig.Sign(edKey("reader-a-erin"), objects.NSReceipt, payload)
	if err != nil {
		r.t.Fatal(err)
	}
	env := envelope.Encode(payload, sig)
	b, _ := json.Marshal(map[string]string{"envelope": vecgen.B64(env)})
	code, rel := r.post("/reads/"+offer["request_id"].(string)+"/receipt", b)
	return offer["request_id"].(string), env, code, rel
}

// readWithOpener runs one read while the opener takes one step.
func (r *rig) readWithOpener(o *Opener, tier string) (string, []byte, map[string]any) {
	r.t.Helper()
	var wg sync.WaitGroup
	var n int
	var serr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		n, serr = o.Step(context.Background())
	}()
	id, env, code, rel := r.read(tier)
	wg.Wait()
	if serr != nil || n != 1 {
		r.t.Fatalf("opener step: %d jobs, %v", n, serr)
	}
	if code != 200 {
		r.t.Fatalf("release: %d %v", code, rel)
	}
	return id, env, rel
}

func b64d(t *testing.T, v any) []byte {
	t.Helper()
	s, _ := v.(string)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReadThroughTheOpener(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	id, env, rel := r.readWithOpener(o, "t1")

	stmt, ans, err := objects.OpenAnswer(r.answer, r.fleet.ID, id, b64d(t, rel["answer"]))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := objects.VerifyAnswer(r.man, now, 60, objects.AnswerRead{Fleet: r.fleet.ID, RequestID: id, Receipt: env}, stmt, ans); err != nil {
		t.Fatalf("answer statement: %v", err)
	}
	var a Answer
	if err := json.Unmarshal(ans, &a); err != nil {
		t.Fatal(err)
	}
	if a.Content != "opener-statement" || a.Resource != "sessions" || len(a.Rows) != 1 || a.NextFromIdx == nil || *a.NextFromIdx != 5 {
		t.Fatalf("answer: %s", ans)
	}
	row := a.Rows[0]
	if p, _ := row.Fields["principal"].(string); !strings.HasPrefix(p, "pn1:") || len(p) != 36 {
		t.Fatalf("a T1 principal must be a pseudonym: %v", row.Fields)
	}
	if row.Fields["closed"] != true || len(row.Refs) != 3 || row.Leaves != nil {
		t.Fatalf("row: %+v", row)
	}
	// Every ref is proven against the checkpoint the answer was built from.
	_, cpRoot := noteHead(t, a.Proofs.Checkpoints[0].Checkpoint.Note)
	leaves := map[int64][]byte{}
	for i := 0; i < 5; i++ {
		b, _, _ := r.fleet.Leaf("node-1", uint64(i))
		leaves[int64(i)] = b
	}
	for _, in := range a.Proofs.Inclusions {
		if err := merkle.VerifyInclusion(in.Proof.Index, in.Proof.Size, merkle.LeafHash(leaves[int64(in.Proof.Index)]), in.Proof.Path, cpRoot); err != nil {
			t.Fatalf("inclusion %d: %v", in.Proof.Index, err)
		}
	}
	// The opener's log, opening then answer, is at the controller with a checkpoint signed by its log key.
	if n := r.fleet.Size("opn"); n != 2 || r.fleet.Pending["opn"] == nil {
		t.Fatalf("opener log at the controller: %d leaves, checkpoint %q", n, r.fleet.Pending["opn"])
	}

	// A restarted opener reads its log back and refuses the same request again.
	o2 := r.opener()
	if err := o2.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctlIdx := uint64(rel["ctl_index"].(float64))
	leaf, _, _ := r.fleet.Leaf("ctl", ctlIdx)
	_, rf, err := o2.Handle(context.Background(), Job{RequestID: id, Receipt: env, CtlIdx: int64(ctlIdx), CtlLeaf: leaf,
		CtlLeafKey: b64d(t, rel["leaf_key"])})
	if err != nil || rf == nil || rf.Code != reason.ReceiptReplay || len(o2.own) != 2 {
		t.Fatalf("replay after restart: %v %v", rf, err)
	}
}

// T2 is refused before the opening until tier rules and the second approver are built (ADR-0019, decision
// 2026-12-07 R1); the reader is told why.
// A T2 read without a read approval is refused by the controller before anything is logged or opened.
func TestT2ReadNeedsReadApproval(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _, _ = o.Step(context.Background()) }()
	_, _, code, rel := r.read("t2")
	wg.Wait()
	if code != 422 || rel["code"] != reason.ReadSecondApprover || len(o.own) != 0 {
		t.Fatalf("T2: %d %v, %d own leaves", code, rel, len(o.own))
	}
}

// The T2 projection (rows with their leaves and leaf keys) stays built for when tier rules land.
func TestT2RowsCarryLeafKeys(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	r.readWithOpener(o, "t1")
	from, to := int64(0), int64(9)
	recs, err := o.openRange(context.Background(), "node-1", from, to)
	if err != nil {
		t.Fatal(err)
	}
	ans, _, err := o.build(readQuery{Resource: "sessions", Tier: "t2", FromIdx: &from, ToIdx: &to}, []string{"node-1"},
		"erin", map[string]map[int64]opened{"node-1": recs})
	if err != nil {
		t.Fatal(err)
	}
	var a Answer
	_ = json.Unmarshal(ans, &a)
	if a.Content != "verified" || len(a.Rows) != 1 || a.Rows[0].Fields["principal"] != "alice" || len(a.Rows[0].Leaves) != 3 {
		t.Fatalf("t2 answer: %s", ans)
	}
	for _, l := range a.Rows[0].Leaves {
		if _, _, rec, err := objects.OpenRead(r.fleet.ID, nil, nil, l.Leaf.Bytes, l.LeafKey); err != nil || rec == nil {
			t.Fatalf("leaf %d does not open with its key: %v", l.Leaf.Index, err)
		}
	}
}

func TestRefusedBeforeOpening(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	if err := o.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A job whose ctl leaf does not open with the key it names: refused, and nothing is in the opener's log.
	leaf, _, _ := r.fleet.Leaf("ctl", r.fleet.Size("ctl")-1)
	_, rf, err := o.Handle(context.Background(), Job{RequestID: strings.Repeat("ab", 16), CtlIdx: int64(r.fleet.Size("ctl") - 1),
		CtlLeaf: leaf, CtlLeafKey: make([]byte, 32), Holder: []byte("not a holder")})
	if err != nil || rf == nil || len(o.own) != 0 {
		t.Fatalf("want a refusal and an empty log: %v %v, %d leaves", rf, err, len(o.own))
	}
}

func TestOpenerRequestsAreChecked(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	o.cfg.Key = edKey("not-an-opener") // not the manifest's opener key
	err := o.call(context.Background(), "manifests", map[string]int{"from": 1}, nil)
	var f *Fault
	if !errors.As(err, &f) || f.Status != 401 || f.Code != reason.SigKeyUnknown {
		t.Fatalf("a request signed by another key: %v", err)
	}
	o = r.opener()
	o.cfg.Controller = "https://elsewhere.example" // the right key, addressed to another controller, sent here
	if err := o.callTo(context.Background(), r.ts.URL, "manifests", map[string]int{"from": 1}, nil); !errors.As(err, &f) || f.Code != reason.RequestMismatch {
		t.Fatalf("a request for another controller: %v", err)
	}
}

func noteHead(t *testing.T, note []byte) (uint64, merkle.Hash) {
	t.Helper()
	lines := strings.SplitN(string(note), "\n", 4)
	n, _ := strconv.ParseUint(lines[1], 10, 64)
	var h merkle.Hash
	copy(h[:], b64d(t, lines[2]))
	return n, h
}

func (r *rig) get(path string) (int, map[string]any) {
	r.t.Helper()
	req, _ := http.NewRequest("GET", r.ts.URL+"/api/v1/fleets/"+r.fleet.ID+path, nil)
	req.Header.Set("Authorization", "Bearer erin")
	resp, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAnswerFetchedLater(t *testing.T) {
	r := newRigWith(t, 10*time.Millisecond, false)
	id, env, code, rel := r.read("t1")
	if code != 202 || rel["answer"] != nil || rel["leaf_key"] == nil {
		t.Fatalf("with no opener running the receipt is logged and queued: %d %v", code, rel)
	}
	if code, _ := r.get("/reads/" + id + "/answer"); code != 202 {
		t.Fatalf("before the opener: %d, want 202", code)
	}
	o := r.opener()
	o.cfg.WaitS = 0
	if n, err := o.Step(context.Background()); err != nil || n != 1 {
		t.Fatalf("opener: %d %v", n, err)
	}
	code, got := r.get("/reads/" + id + "/answer")
	if code != 200 {
		t.Fatalf("after the opener: %d %v", code, got)
	}
	stmt, ans, err := objects.OpenAnswer(r.answer, r.fleet.ID, id, b64d(t, got["answer"]))
	if err == nil {
		_, err = objects.VerifyAnswer(r.man, now, 60, objects.AnswerRead{Fleet: r.fleet.ID, RequestID: id, Receipt: env}, stmt, ans)
	}
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := r.get("/reads/" + strings.Repeat("0", 32) + "/answer"); code != 404 {
		t.Fatalf("an unknown read: %d, want 404", code)
	}
}

func TestClientCertificateIsTheOpenerKey(t *testing.T) {
	r := newRigWith(t, 10*time.Millisecond, true)
	pool := x509.NewCertPool()
	pool.AddCert(r.ts.Certificate())
	for _, c := range []struct {
		cert ed25519.PrivateKey
		want int
	}{{edKey("not-an-opener"), 403}, {edKey("opener-a"), 0}} {
		cl, err := Client(c.cert, pool)
		if err != nil {
			t.Fatal(err)
		}
		o := r.opener()
		o.cfg.Client = cl
		err = o.call(context.Background(), "manifests", map[string]int{"from": 1}, nil)
		var f *Fault
		if c.want == 0 && err != nil || c.want != 0 && (!errors.As(err, &f) || f.Status != c.want) {
			t.Fatalf("client certificate %v: %v", c.cert.Public(), err)
		}
	}
}

func TestControllerTakesOnlyTheNextOwnLeaf(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	if err := o.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	leaf := func(idx int, rec map[string]any) []byte {
		b, _ := json.Marshal(map[string]any{"v": 1, "typ": objects.TypLeaf, "fleet": r.fleet.ID, "log": "opn", "idx": idx, "rec": rec})
		return b
	}
	detect := map[string]any{"v": 1, "kind": "opening", "t": now, "purpose": "detect", "logs": []string{"node-1"}, "from_idx": 0, "to_idx": 1}
	var f *Fault
	// A malformed record is refused; the next, well-formed leaf at the same index is then taken.
	if err := o.call(ctx, "append", map[string][]byte{"leaf": leaf(0, map[string]any{"v": 1, "kind": "answer"})}, nil); !errors.As(err, &f) || f.Status != 422 {
		t.Fatalf("a malformed opener leaf: %v", err)
	}
	if err := o.call(ctx, "append", map[string][]byte{"leaf": leaf(0, detect)}, nil); err != nil {
		t.Fatalf("the next leaf after a refused one: %v", err)
	}
	if err := o.call(ctx, "append", map[string][]byte{"leaf": leaf(0, detect)}, nil); err != nil {
		t.Fatalf("the same leaf again is idempotent: %v", err)
	}
	if err := o.call(ctx, "append", map[string][]byte{"leaf": leaf(2, detect)}, nil); !errors.As(err, &f) || f.Status != 409 {
		t.Fatalf("a leaf past the next index: %v", err)
	}
}
