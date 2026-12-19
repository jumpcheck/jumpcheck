package upload

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/controller/ctllog"
	"github.com/jumpcheck/jumpcheck/controller/store"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
	"github.com/jumpcheck/jumpcheck/witness"
)

const now = vecgen.DemoCreated + 600

// The generator derives every test key from its name (internal/vecgen/keys.go).
func edKey(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("jumpcheck-test-key-v1:" + name))
	return ed25519.NewKeyFromSeed(s[:])
}

// memSink keeps what the controller stores.
type memSink struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (m *memSink) Put(p string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[p] = append([]byte(nil), b...)
	return nil
}

func (m *memSink) with(prefix string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for p := range m.files {
		if strings.HasPrefix(p, prefix) {
			out = append(out, p)
		}
	}
	return out
}

// controller is the demo fleet's controller over HTTP, with its ctl ledger.
type controller struct {
	fleet  *apiserver.Fleet
	ledger *ctllog.Ledger
	sink   *memSink
	ts     *httptest.Server
	st     *objects.FleetState
}

func newController(t *testing.T) *controller {
	t.Helper()
	f, err := apiserver.LoadAuditorBundle(vecgen.DemoBundle())
	if err != nil {
		t.Fatal(err)
	}
	st := &objects.FleetState{Fleet: f.ID, Skew: 60}
	for _, e := range f.Manifests {
		env, _ := envelope.Parse(e, objects.ManifestCap)
		st.Manifests = append(st.Manifests, env.Payload)
	}
	for _, e := range f.Topologies {
		env, _ := envelope.Parse(e, objects.TopologyCap)
		st.Topologies = append(st.Topologies, env.Payload)
	}
	sink := &memSink{files: map[string][]byte{}}
	f.Sink = sink
	led, err := ctllog.New(ctllog.Config{Fleet: f, State: st, LogKey: edKey("ctl-log-a"), Now: func() int64 { return now }})
	if err != nil {
		t.Fatal(err)
	}
	srv := &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Ledger: led, Now: func() int64 { return now },
		Skew: 60, Auth: apiserver.StaticAuth{}}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &controller{fleet: f, ledger: led, sink: sink, ts: ts, st: st}
}

func (c *controller) url() string {
	return c.ts.URL + "/node/v1/fleets/" + c.fleet.ID + "/logs/node-2/leaves"
}

func (c *controller) member(t *testing.T, node string) *objects.Member {
	topo, err := c.st.StoredTopology()
	if err != nil {
		t.Fatal(err)
	}
	for i := range topo.Members {
		if topo.Members[i].Node == node {
			return &topo.Members[i]
		}
	}
	t.Fatalf("no member %s", node)
	return nil
}

func (c *controller) origin(t *testing.T) string {
	man, err := c.st.Stored()
	if err != nil {
		t.Fatal(err)
	}
	return man.Origin
}

// nodeLog opens node-2's log in dir with the demo fleet's keys.
func nodeLog(t *testing.T, c *controller, dir string) *nodelog.Log {
	t.Helper()
	return nodeLogKeyed(t, c, dir, edKey("log-a-node-2"))
}

func nodeLogKeyed(t *testing.T, c *controller, dir string, key ed25519.PrivateKey) *nodelog.Log {
	t.Helper()
	s := sha256.Sum256([]byte("jumpcheck-test-x25519-v1:audit-a"))
	ak, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(s[:])
	if err != nil {
		t.Fatal(err)
	}
	st := nodelog.State{BundleSerial: 1, BundleDigest: objects.Digest([]byte("bundle 1")), ManifestSerial: 2, TopologySerial: 1}
	l, err := nodelog.Open(nodelog.Config{Dir: dir, Fleet: c.fleet.ID, Node: "node-2", Origin: c.origin(t) + "/node-2",
		LogKey: key, Audit: ak.PublicKey(), State: func() nodelog.State { return st }})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func appendEvents(t *testing.T, l *nodelog.Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		rec, _ := jcss.Encode(jcss.Obj{"v": 1, "kind": "node_event", "t": int64(now + i), "event": "start",
			"detail": jcss.Obj{"n": int64(i)}})
		if _, err := l.Append(rec, nodelog.For("node_event")); err != nil {
			t.Fatal(err)
		}
	}
}

func sameLog(t *testing.T, c *controller, l *nodelog.Log) {
	t.Helper()
	size, root := l.Head()
	got, _, ok := c.fleet.Head("node-2", size)
	if !ok || c.fleet.Size("node-2") != size || got != root {
		t.Fatalf("controller holds %d leaves, node %d; roots equal: %v", c.fleet.Size("node-2"), size, got == root)
	}
}

func demoWitness(t *testing.T, c *controller, dir string) (*witness.Collector, *witness.Witness, func()) {
	t.Helper()
	w, err := witness.New(witness.Config{Name: "witness-a1.example", Key: edKey("witness-a1"),
		Logs: []*objects.Vkey{c.member(t, "node-2").LogKey}, Dir: dir, Now: func() time.Time { return time.Unix(now-10, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(w.Handler())
	col, err := witness.NewCollector([]witness.Endpoint{{URL: ts.URL + "/add-checkpoint", Vkey: w.Vkey()}})
	if err != nil {
		t.Fatal(err)
	}
	return col, w, ts.Close
}

// L1 in miniature: batches, an outage, a node restart; the upload resumes from the controller's size with no gap
// and no duplicate, and the node's log is published once the witness cosigns it.
func TestUploadResumesAndIsWitnessed(t *testing.T) {
	c := newController(t)
	dir := t.TempDir()
	l := nodeLog(t, c, dir)
	appendEvents(t, l, 2500)
	u := &Uploader{URL: c.url(), Log: l, MaxLeaves: 1000}
	n, err := u.Once(context.Background())
	if err != nil || n != 2501 || u.Acked() != 2501 {
		t.Fatalf("first upload: %d sent, acked %d: %v", n, u.Acked(), err)
	}
	sameLog(t, c, l)
	if kf := c.sink.with("epochs/node-2/"); len(kf) != 1 {
		t.Fatalf("key files stored: %v", kf)
	}
	if from, bytes := u.Spool(); from != 2501 || bytes != 0 {
		t.Fatalf("spool after upload: %d, %d", from, bytes)
	}

	// Outage: the controller is unreachable while the node logs on.
	down := &Uploader{URL: "http://127.0.0.1:1/node/v1/fleets/x/logs/node-2/leaves", Log: l}
	down.acked.Store(u.Acked())
	appendEvents(t, l, 300)
	if _, err := down.Once(context.Background()); err == nil || !strings.Contains(err.Error(), "not reached") {
		t.Fatalf("outage: %v", err)
	}
	if from, bytes := down.Spool(); from != 2501 || bytes == 0 {
		t.Fatalf("spool during the outage: %d, %d", from, bytes)
	}

	// The node restarts (a new epoch) and knows nothing of the controller: it sends from 0, learns 2501 from the
	// 409, and sends only what is above.
	l.Close()
	l = nodeLog(t, c, dir)
	defer l.Close()
	u = &Uploader{URL: c.url(), Log: l}
	n, err = u.Once(context.Background())
	if err != nil || n != 301 {
		t.Fatalf("after restart: %d sent (want 300 and the new epoch leaf): %v", n, err)
	}
	sameLog(t, c, l)
	if kf := c.sink.with("epochs/node-2/"); len(kf) != 2 {
		t.Fatalf("key files stored: %v", kf)
	}
	if n, err := u.Once(context.Background()); n != 0 || err != nil {
		t.Fatalf("nothing new: %d %v", n, err)
	}

	// The witness round publishes node-2's log.
	col, _, stop := demoWitness(t, c, t.TempDir())
	defer stop()
	var pub bool
	for _, r := range c.ledger.Witness(context.Background(), col) {
		if r.Log == "node-2" {
			pub = r.Published && r.Size == l.Size()
			if !pub {
				t.Fatalf("node-2 not published: %+v", r)
			}
		}
	}
	if !pub || len(c.fleet.CheckpointList("node-2")) != 1 {
		t.Fatal("node-2's checkpoint was not taken to the witness")
	}
}

// truncate drops the last n leaves of the node's log and its checkpoints, as someone with the disk would.
func truncate(t *testing.T, dir string, n int) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "leaves.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n"))
	lines = lines[:len(lines)-n]
	if err := os.WriteFile(filepath.Join(dir, "leaves.jsonl"), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(dir, "checkpoints"))
	os.Remove(filepath.Join(dir, "leaves.hash"))
}

// O3: the last leaves of the node's log are deleted and the node restarted. The controller refuses what the node
// uploads next and keeps it as an incident; and a controller that lost its copy (or sides with the node) cannot get
// the witness, which is not the controller, to cosign it: the witness refuses and records it.
func TestTruncatedNodeLogIsCaught(t *testing.T) {
	c := newController(t)
	dir := t.TempDir()
	l := nodeLog(t, c, dir)
	appendEvents(t, l, 20)
	u := &Uploader{URL: c.url(), Log: l}
	if _, err := u.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	wdir := t.TempDir()
	col, w, stop := demoWitness(t, c, wdir)
	for _, r := range c.ledger.Witness(context.Background(), col) {
		if r.Log == "node-2" && !r.Published {
			t.Fatalf("first round: %+v", r)
		}
	}
	stop()
	cosigned := l.Size() // 21
	l.Close()

	truncate(t, dir, 5)
	l = nodeLog(t, c, dir) // opens: the checkpoints went with the leaves
	defer l.Close()
	// Smaller than what the controller holds: the node sees it is behind and stops.
	u = &Uploader{URL: c.url(), Log: l}
	if _, err := u.Once(context.Background()); !errors.Is(err, ErrBehind) {
		t.Fatalf("behind: %v", err)
	}
	// It logs on past the old size: the controller refuses the batch as not extending what it holds.
	appendEvents(t, l, 10)
	u = &Uploader{URL: c.url(), Log: l}
	if _, err := u.Once(context.Background()); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "checkpoint_inconsistent") {
		t.Fatalf("diverged: %v", err)
	}
	if inc := c.sink.with("incidents/node-2-"); len(inc) != 1 {
		t.Fatalf("controller incidents: %v", inc)
	}
	if c.fleet.Size("node-2") != cosigned {
		t.Fatalf("the controller changed its copy: %d", c.fleet.Size("node-2"))
	}

	// A second controller that holds nothing of node-2 takes the rewritten log whole; the witness will not cosign.
	c2 := newController(t)
	u = &Uploader{URL: c2.url(), Log: l}
	if _, err := u.Once(context.Background()); err != nil {
		t.Fatalf("fresh controller: %v", err)
	}
	col2, _, stop2 := demoWitness(t, c2, wdir) // the same witness, its state kept
	defer stop2()
	for _, r := range c2.ledger.Witness(context.Background(), col2) {
		if r.Log == "node-2" && (r.Published || r.Outcomes[0].OK) {
			t.Fatalf("the witness cosigned a rewritten log: %+v", r)
		}
	}
	in, err := w.Incidents()
	if err != nil || len(in) != 1 || in[0].Kind != "inconsistent" || in[0].Cosigned != cosigned || in[0].Origin != c.origin(t)+"/node-2" {
		t.Fatalf("witness incidents: %+v %v", in, err)
	}
}

// Each refusal of SPEC-formats 8 (J9), in its order, on batches bent one way each.
func TestUploadRefusals(t *testing.T) {
	c := newController(t)
	l := nodeLog(t, c, t.TempDir())
	defer l.Close()
	appendEvents(t, l, 3)
	leaves, keyFiles, note, err := l.Batch(0, 10, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	good := func() *objects.UploadPost {
		in := &objects.UploadPost{From: 0, Checkpoint: string(note)}
		for _, b := range leaves {
			in.Leaves = append(in.Leaves, b64(b))
		}
		for _, b := range keyFiles {
			in.KeyFiles = append(in.KeyFiles, b64(b))
		}
		return in
	}
	other := nodeLogKeyed(t, c, t.TempDir(), edKey("not-the-log-key"))
	defer other.Close()
	appendEvents(t, other, 3)
	_, otherKeyFiles, foreign, _ := other.Batch(0, 10, 1<<20)
	for _, tc := range []struct {
		name   string
		node   string
		bend   func(*objects.UploadPost)
		status int
		code   string
	}{
		{"not a member", "node-9", func(*objects.UploadPost) {}, 404, "wrong_node"},
		{"leaf out of order", "node-2", func(in *objects.UploadPost) { in.Leaves[1], in.Leaves[2] = in.Leaves[2], in.Leaves[1] }, 400, "field_invalid"},
		{"key file missing", "node-2", func(in *objects.UploadPost) { in.KeyFiles = nil }, 400, "field_invalid"},
		{"another node's leaves", "node-3", func(*objects.UploadPost) {}, 400, "field_invalid"},
		{"from ahead", "node-2", func(in *objects.UploadPost) { in.From = 5 }, 400, "field_invalid"},
		{"signed by another key", "node-2", func(in *objects.UploadPost) { in.Checkpoint = string(foreign) }, 403, "sig_invalid"},
		{"size not the batch's", "node-2", func(in *objects.UploadPost) { in.Leaves = in.Leaves[:3] }, 400, "checkpoint_format"},
		// Red team 2026-12-12: R1 (an epoch the store cannot load), R7 (a key file of the wrong shape), R8 (a note the
		// witnesses would refuse).
		{"epoch 0", "node-2", func(in *objects.UploadPost) {
			in.Leaves[0] = b64(bytes.Replace(leaves[0], []byte(`"epoch":1`), []byte(`"epoch":0`), 1))
			in.KeyFiles[0] = b64(bytes.Replace(keyFiles[0], []byte(`"epoch":1`), []byte(`"epoch":0`), 1))
		}, 400, "field_invalid"},
		{"key file of the wrong shape", "node-2", func(in *objects.UploadPost) {
			var m map[string]any
			_ = json.Unmarshal(keyFiles[0], &m)
			m["ct"] = b64(make([]byte, 16))
			b, _ := json.Marshal(m)
			in.KeyFiles[0] = b64(b)
		}, 400, "field_invalid"},
		// R7 (J10): a well-formed key file for this log and epoch that is not the one the signed epoch leaf names.
		{"key file not the one the leaf names", "node-2", func(in *objects.UploadPost) { in.KeyFiles[0] = b64(otherKeyFiles[0]) }, 400, "field_invalid"},
		{"a line besides the log key's", "node-2", func(in *objects.UploadPost) {
			in.Checkpoint += "\u2014 witness.example " + b64(make([]byte, 68)) + "\n"
		}, 400, "checkpoint_format"},
		{"a line that is not a signature", "node-2", func(in *objects.UploadPost) { in.Checkpoint += "junk line\n" }, 400, "checkpoint_format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := good()
			tc.bend(in)
			r := c.post(tc.node, in)
			if r.Status != tc.status || r.Code != tc.code {
				t.Fatalf("got %d %s (%s), want %d %s", r.Status, r.Code, r.Detail, tc.status, tc.code)
			}
		})
	}
	if c.fleet.Size("node-2") != 0 {
		t.Fatal("a refused batch left leaves behind")
	}
	if r := c.post("node-2", good()); r.Status != 200 || r.Size != 4 {
		t.Fatalf("the unbent batch: %+v", r)
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// signNote is a checkpoint signed by a log key alone.
func signNote(origin string, size uint64, root merkle.Hash, key ed25519.PrivateKey) string {
	text := origin + "\n" + strconv.FormatUint(size, 10) + "\n" + base64.StdEncoding.EncodeToString(root[:]) + "\n"
	pub := key.Public().(ed25519.PublicKey)
	h := sha256.Sum256(append([]byte(origin+"\n\x01"), pub...))
	sig := append(h[:4:4], ed25519.Sign(key, []byte(text))...)
	return text + "\n\u2014 " + origin + " " + base64.StdEncoding.EncodeToString(sig) + "\n"
}

func (c *controller) post(node string, in *objects.UploadPost) apiserver.UploadResult {
	body, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	return c.fleet.Upload(now, 60, node, body)
}

// R1: an epoch is never opened twice, and a leaf stays in the epoch its log is in.
func TestUploadEpochs(t *testing.T) {
	c := newController(t)
	dir := t.TempDir()
	l := nodeLog(t, c, dir)
	appendEvents(t, l, 3)
	u := &Uploader{URL: c.url(), Log: l}
	if _, err := u.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.Close()
	l = nodeLog(t, c, dir) // epoch 2
	defer l.Close()
	appendEvents(t, l, 2)
	// The node's log key signs leaves that open epoch 1 again (a compromised node): the root is right, the epoch is not.
	all, keyFiles, _, err := l.Batch(0, 100, 1<<20)
	if err != nil || len(keyFiles) != 2 {
		t.Fatalf("batch: %d key files, %v", len(keyFiles), err)
	}
	var hs []merkle.Hash
	in := &objects.UploadPost{From: 4}
	for i, b := range all {
		if i >= 4 {
			b = bytes.Replace(b, []byte(`"epoch":2`), []byte(`"epoch":1`), 1)
			in.Leaves = append(in.Leaves, b64(b))
		}
		hs = append(hs, merkle.LeafHash(b))
	}
	in.KeyFiles = []string{b64(bytes.Replace(keyFiles[1], []byte(`"epoch":2`), []byte(`"epoch":1`), 1))}
	in.Checkpoint = signNote(c.origin(t)+"/node-2", uint64(len(hs)), merkle.Root(hs), edKey("log-a-node-2"))
	if r := c.post("node-2", in); r.Status != 400 || r.Code != "field_invalid" {
		t.Fatalf("epoch 1 opened again: %+v", r)
	}
	u = &Uploader{URL: c.url(), Log: l}
	if _, err := u.Once(context.Background()); err != nil || c.fleet.Size("node-2") != 7 {
		t.Fatalf("the real batch: %v, size %d", err, c.fleet.Size("node-2"))
	}
}

// R9: a batch whose leaves do not give the root the node's last heartbeat stated is refused.
func TestUploadAgainstHeartbeat(t *testing.T) {
	c := newController(t)
	l := nodeLog(t, c, t.TempDir())
	defer l.Close()
	appendEvents(t, l, 5)
	c.fleet.Lock()
	c.fleet.Seen = map[string]*objects.HeartbeatSeen{"node-2": {CheckpointSize: 3, CheckpointRoot: merkle.LeafHash([]byte("other"))}}
	c.fleet.Unlock()
	u := &Uploader{URL: c.url(), Log: l}
	if _, err := u.Once(context.Background()); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "422") {
		t.Fatalf("against the heartbeat: %v", err)
	}
	if len(c.sink.with("incidents/node-2-0")) != 1 {
		t.Fatal("no incident kept")
	}
}

// R3: a backlog of large leaves is sent in batches whose body stays under the cap.
func TestUploadLargeLeaves(t *testing.T) {
	c := newController(t)
	l := nodeLog(t, c, t.TempDir())
	defer l.Close()
	pad := strings.Repeat("x", 3200)
	for i := 0; i < 960; i++ {
		rec, _ := jcss.Encode(jcss.Obj{"v": 1, "kind": "node_event", "t": int64(now + i), "event": "start",
			"detail": jcss.Obj{"n": int64(i), "pad": pad}})
		if _, err := l.Append(rec, nodelog.For("node_event")); err != nil {
			t.Fatal(err)
		}
	}
	u := &Uploader{URL: c.url(), Log: l, MaxBytes: 4 << 20} // a raw cap the body cannot meet: batch shrinks
	n, err := u.Once(context.Background())
	if err != nil || n != 961 {
		t.Fatalf("%d sent: %v", n, err)
	}
	sameLog(t, c, l)
}

// R2: only a refusal stops the upload; an unavailable controller, a busy one, a proxy error and an unknown node
// (a topology change) are retried.
func TestUploadRetriesWhatMayPass(t *testing.T) {
	c := newController(t)
	l := nodeLog(t, c, t.TempDir())
	defer l.Close()
	appendEvents(t, l, 2)
	for _, status := range []int{404, 429, 500, 502, 503} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		_, err := (&Uploader{URL: ts.URL, Log: l}).Once(context.Background())
		ts.Close()
		if err == nil || errors.Is(err, ErrRefused) || errors.Is(err, ErrBehind) {
			t.Fatalf("%d: %v", status, err)
		}
	}
	counted := map[string]int{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(422)
		_, _ = w.Write([]byte(`{"code":"checkpoint_inconsistent","last_size":0}`))
	}))
	defer ts.Close()
	u := &Uploader{URL: ts.URL, Log: l, Count: func(n string) { counted[n]++ }}
	if err := u.Run(context.Background(), 10*time.Millisecond, func(error) {}); !errors.Is(err, ErrRefused) || counted["upload_refused"] != 1 {
		t.Fatalf("422: %v, counted %v", err, counted)
	}
}

// R10: plain HTTP only to a loopback address, read as a URL, not as a prefix.
func TestCheckURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://ctl.example/node/v1/fleets/f/logs/n/leaves": true,
		"http://127.0.0.1:8443/x":                            true,
		"http://[::1]:8443/x":                                true,
		"http://localhost:8443/x":                            true,
		"http://localhost.evil.example/x":                    false,
		"http://127.0.0.1.nip.io/x":                          false,
		"http://127.0.0.1@evil.example/x":                    false,
		"https://user@ctl.example/x":                         false,
		"ftp://ctl.example/x":                                false,
	} {
		if (CheckURL(u) == nil) != ok {
			t.Errorf("%s: want ok %v", u, ok)
		}
	}
}

// R11: a node checkpoint the controller took survives a controller restart until the witnesses cosign it.
func TestPendingSurvivesRestart(t *testing.T) {
	c := newController(t)
	l := nodeLog(t, c, t.TempDir())
	defer l.Close()
	appendEvents(t, l, 3)
	if _, err := (&Uploader{URL: c.url(), Log: l}).Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	restart := func() *apiserver.Fleet {
		files := vecgen.DemoBundle()
		c.sink.mu.Lock()
		for p, b := range c.sink.files {
			files[p] = b
		}
		c.sink.mu.Unlock()
		f, err := store.Load(files)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := restart()
	if f.Size("node-2") != 4 || !bytes.Equal(f.Pending["node-2"], c.fleet.Pending["node-2"]) {
		t.Fatalf("after a restart: size %d, pending %q", f.Size("node-2"), f.Pending["node-2"])
	}
	col, _, stop := demoWitness(t, c, t.TempDir())
	defer stop()
	c.ledger.Witness(context.Background(), col)
	if f := restart(); f.Pending["node-2"] != nil {
		t.Fatal("a published checkpoint is pending again after a restart")
	}
}
