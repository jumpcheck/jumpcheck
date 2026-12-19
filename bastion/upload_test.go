package bastion

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/controller/ctllog"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
	"github.com/jumpcheck/jumpcheck/node/upload"
	"github.com/jumpcheck/jumpcheck/witness"
)

const upNow = vecgen.DemoCreated + 600

// The generator derives every test key from its name (internal/vecgen/keys.go).
func testKey(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("jumpcheck-test-key-v1:" + name))
	return ed25519.NewKeyFromSeed(s[:])
}

type sink struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (s *sink) Put(p string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[p] = append([]byte(nil), b...)
	return nil
}

func (s *sink) with(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for p := range s.files {
		if strings.HasPrefix(p, prefix) {
			n++
		}
	}
	return n
}

// V5 end to end, without a box: the adapter seals a bastion's lines into its bst- log, the node's uploader sends it
// to the controller (J9), which takes it against the topology's bastions entry, and a witness cosigns its checkpoint,
// which the controller publishes. A controller restarted on the same store accepts that checkpoint again.
func TestBastionLogIsUploadedAndWitnessed(t *testing.T) {
	f, err := apiserver.LoadAuditorBundle(vecgen.DemoBundleWith(vecgen.DemoOpts{Bastion: true}))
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
	topo, _ := st.StoredTopology()
	man, _ := st.Stored()
	lk := testKey("log-a-bst-ovh")
	if pk := topo.LogKey("bst-ovh"); pk == nil || string(pk.Raw) != string(lk.Public().(ed25519.PublicKey)) {
		t.Fatal("the demo topology does not pin bst-ovh's log key")
	}
	sk := &sink{files: map[string][]byte{}}
	f.Sink = sk
	clock := func() int64 { return upNow }
	led, err := ctllog.New(ctllog.Config{Fleet: f, State: st, LogKey: testKey("ctl-log-a"), Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	srv := &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Ledger: led, Now: clock, Skew: 60,
		Auth: apiserver.StaticAuth{}}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// The adapter's log, with the demo fleet's audit key, fed with the spike's real sshd lines.
	s := sha256.Sum256([]byte("jumpcheck-test-x25519-v1:audit-a"))
	ak, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(s[:])
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	l, err := nodelog.Open(nodelog.Config{Dir: filepath.Join(dir, "log"), Fleet: f.ID, Node: "bst-ovh",
		Origin: man.Origin + "/bst-ovh", LogKey: lk, Audit: ak.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a := &Adapter{Log: l, Host: &fakeHost{level: "DEBUG1"}, Daemon: map[string]bool{sshd: true},
		Journald: map[string]bool{jd: true}, Unit: "ssh.service", State: filepath.Join(dir, "state.json"),
		Every: time.Hour, Now: clock}
	if err := a.Run(context.Background(), &fakeSource{spikeEntries(t)}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	if _, err := l.Checkpoint(); err != nil {
		t.Fatal(err)
	}

	u := &upload.Uploader{URL: ts.URL + "/node/v1/fleets/" + f.ID + "/logs/bst-ovh/leaves", Log: l}
	n, err := u.Once(context.Background())
	if err != nil || n != int(l.Size()) {
		t.Fatalf("upload: %d of %d sent: %v", n, l.Size(), err)
	}
	size, root := l.Head()
	if got, _, ok := f.Head("bst-ovh", size); !ok || got != root {
		t.Fatal("the controller does not hold the bastion log the adapter wrote")
	}
	if sk.with("epochs/bst-ovh/") != 1 {
		t.Fatal("the bastion log's epoch key file was not stored")
	}

	// The witness round: the bastion log's checkpoint is cosigned and published.
	w, err := witness.New(witness.Config{Name: "witness-a1.example", Key: testKey("witness-a1"),
		Logs: []*objects.Vkey{topo.LogKey("bst-ovh")}, Dir: t.TempDir(),
		Now: func() time.Time { return time.Unix(upNow-10, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	wts := httptest.NewServer(w.Handler())
	defer wts.Close()
	col, err := witness.NewCollector([]witness.Endpoint{{URL: wts.URL + "/add-checkpoint", Vkey: w.Vkey()}})
	if err != nil {
		t.Fatal(err)
	}
	published := false
	for _, r := range led.Witness(context.Background(), col) {
		if r.Log == "bst-ovh" {
			if !r.Published || r.Size != size {
				t.Fatalf("bst-ovh not published: %+v", r)
			}
			published = true
		}
	}
	if !published || len(f.CheckpointList("bst-ovh")) != 1 {
		t.Fatal("the bastion log's checkpoint was not taken to the witness")
	}

	// A controller restarted on the same fleet accepts the published bastion checkpoint again (ledger start).
	if _, err := ctllog.New(ctllog.Config{Fleet: f, State: st, LogKey: testKey("ctl-log-a"), Now: clock}); err != nil {
		t.Fatalf("restart: %v", err)
	}
	// ... and checks it: a stored bastion checkpoint changed on disk stops the restart.
	cps := f.Logs["bst-ovh"].Checkpoints
	note := append([]byte(nil), cps[0].Note...)
	cps[0].Note[len(cps[0].Note)-5] ^= 0x01 // inside the last signature line
	if _, err := ctllog.New(ctllog.Config{Fleet: f, State: st, LogKey: testKey("ctl-log-a"), Now: clock}); err == nil {
		t.Fatal("a restart took a bastion checkpoint whose signature no longer verifies")
	}
	cps[0].Note = note

	// A log the topology does not list is refused.
	bad := &upload.Uploader{URL: ts.URL + "/node/v1/fleets/" + f.ID + "/logs/bst-other/leaves", Log: l}
	if _, err := bad.Once(context.Background()); err == nil {
		t.Fatal("an upload for a bastion the topology does not list was taken")
	}
}
