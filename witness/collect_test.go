package witness

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// mixedFleet is the vector context checkpoint-a-mixed-k2-of-3: a manifest whose quorum is 2 of 3 witnesses, two
// Ed25519 and one ML-DSA-44. The generator derives every test key from its name, so the keys are rebuilt here.
type mixedFleet struct {
	st     *objects.FleetState
	origin string
	log    ed25519.PrivateKey
	keys   []crypto.Signer
	names  []string
}

func loadMixedFleet(t *testing.T) *mixedFleet {
	b, err := os.ReadFile("../spec/vectors/context/checkpoint-a-mixed-k2-of-3.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Fleet, Genesis        string
		Now                   int64
		Skew                  int64 `json:"skew_s"`
		Manifests, Topologies []string
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	st := &objects.FleetState{Fleet: c.Fleet, Genesis: c.Genesis, Now: c.Now, Skew: c.Skew}
	for _, m := range c.Manifests {
		raw, _ := base64.StdEncoding.DecodeString(m)
		st.Manifests = append(st.Manifests, raw)
	}
	for _, m := range c.Topologies {
		raw, _ := base64.StdEncoding.DecodeString(m)
		st.Topologies = append(st.Topologies, raw)
	}
	var man struct {
		LogOrigin string `json:"log_origin"`
	}
	json.Unmarshal(st.Manifests[0], &man)
	ed := func(name string) ed25519.PrivateKey {
		s := sha256.Sum256([]byte("jumpcheck-test-key-v1:" + name))
		return ed25519.NewKeyFromSeed(s[:])
	}
	ms := sha256.Sum256([]byte("jumpcheck vecgen mldsa witness-a-pq1"))
	mk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), ms[:])
	if err != nil {
		t.Fatal(err)
	}
	return &mixedFleet{st: st, origin: man.LogOrigin + "/node-1", log: ed("log-a-node-1"),
		keys:  []crypto.Signer{ed("witness-a1"), ed("witness-a2"), mk},
		names: []string{"witness-a1.example", "witness-a2.example", "witness-a-pq1.example"}}
}

// H5: with one witness of a 2-of-3 set down, the checkpoint still reaches 2 cosignatures; with two down it does not.
func TestCollectorQuorumWithOneWitnessDown(t *testing.T) {
	fx := loadMixedFleet(t)
	l := newLog(t, fx.origin, 9)
	l.key = fx.log
	var eps []Endpoint
	var srvs []*httptest.Server
	for i, k := range fx.keys {
		w, err := New(Config{Name: fx.names[i], Key: k, Logs: []*objects.Vkey{l.vkey()}, Dir: t.TempDir(),
			Now: func() time.Time { return time.Unix(fx.st.Now-60, 0) }})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(w.Handler())
		defer srv.Close()
		srvs = append(srvs, srv)
		eps = append(eps, Endpoint{URL: srv.URL + "/add-checkpoint", Vkey: w.Vkey()})
	}
	c, err := NewCollector(eps)
	if err != nil {
		t.Fatal(err)
	}
	c.Timeout = 2 * time.Second
	proof := func(from uint64) ([]merkle.Hash, error) { return l.proof(int(from), len(l.leaves)), nil }

	// Round 1: all three up, size 9.
	note, out := c.Collect(context.Background(), l.note(9), proof)
	if n := oks(out); n != 3 {
		t.Fatalf("round 1: %d cosignatures: %+v", n, out)
	}
	heads := objects.Heads{}
	cp, warn, err := objects.VerifyCheckpoint(fx.st, heads, note, nil)
	if err != nil || len(warn) != 0 {
		t.Fatalf("round 1 verify: %v %v", err, warn)
	}
	heads.Accept(cp)

	// Round 2: witness-a2 down; the log grew to 12. The two others cosign from 9 with a proof: quorum reached.
	srvs[1].Close()
	l.grow(3)
	note, out = c.Collect(context.Background(), l.note(12), proof)
	if n := oks(out); n != 2 || out[1].OK || out[1].Status != 0 || !strings.Contains(out[1].Err, "not reached") {
		t.Fatalf("round 2: %+v", out)
	}
	cp, _, err = objects.VerifyCheckpoint(fx.st, heads, note, l.proof(9, 12))
	if err != nil {
		t.Fatalf("round 2 verify, one witness down: %v", err)
	}
	heads.Accept(cp)

	// Round 3: the ML-DSA-44 witness down too: one cosignature, below the quorum.
	srvs[2].Close()
	l.grow(1)
	note, out = c.Collect(context.Background(), l.note(13), proof)
	if n := oks(out); n != 1 {
		t.Fatalf("round 3: %+v", out)
	}
	if _, _, err := objects.VerifyCheckpoint(fx.st, heads, note, l.proof(12, 13)); reason.Of(err) != reason.SigThreshold {
		t.Fatalf("round 3: %v, want sig_threshold", err)
	}
}

// A collector that forgot what it sent (a controller restart) learns each witness's size from its 409 and goes on.
func TestCollectorRecoversFromConflict(t *testing.T) {
	l := newLog(t, origin, 6)
	w := newWitness(t, t.TempDir(), mldsaKey(t), l)
	srv := httptest.NewServer(w.Handler())
	defer srv.Close()
	ep := []Endpoint{{URL: srv.URL + "/add-checkpoint", Vkey: w.Vkey()}}
	proof := func(from uint64) ([]merkle.Hash, error) { return l.proof(int(from), len(l.leaves)), nil }
	c1, _ := NewCollector(ep)
	if _, out := c1.Collect(context.Background(), l.note(6), proof); !out[0].OK {
		t.Fatalf("first: %+v", out)
	}
	l.grow(4)
	c2, _ := NewCollector(ep) // knows nothing: sends old 0, gets 409 with 6, retries with the proof from 6
	note, out := c2.Collect(context.Background(), l.note(10), proof)
	if !out[0].OK || !strings.HasSuffix(string(note), "\n") || strings.Count(string(note), "\u2014 ") != 2 {
		t.Fatalf("after 409: %+v", out)
	}
}

// A collector does not keep an answer that is not a valid cosignature by the witness it asked.
func TestCollectorDropsBadAnswers(t *testing.T) {
	l := newLog(t, origin, 3)
	w := newWitness(t, t.TempDir(), mldsaKey(t), l)
	other := newWitness(t, t.TempDir(), edKey(), l) // answers with a valid line, but by another key
	srv := httptest.NewServer(other.Handler())
	defer srv.Close()
	c, _ := NewCollector([]Endpoint{{URL: srv.URL + "/add-checkpoint", Vkey: w.Vkey()}})
	note, out := c.Collect(context.Background(), l.note(3), func(uint64) ([]merkle.Hash, error) { return nil, nil })
	if out[0].OK || string(note) != string(l.note(3)) {
		t.Fatalf("kept a line by another key: %+v", out)
	}
	if _, err := NewCollector([]Endpoint{{URL: "http://witness.example/add-checkpoint", Vkey: w.Vkey()}}); err == nil {
		t.Fatal("plain http to a remote witness accepted")
	}
}

func oks(out []Outcome) int {
	n := 0
	for _, o := range out {
		if o.OK {
			n++
		}
	}
	return n
}
