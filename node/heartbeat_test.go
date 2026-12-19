package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"errors"
	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/controller/store"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
	"os"
)

// memLog is a growing log for heartbeat tests.
type memLog struct {
	mu     sync.Mutex
	leaves []merkle.Hash
}

// demoNode1 is the leaves the demo bundle's controller already holds for node-1. A node's heartbeat attests the log
// it uploads (R9), so memLog starts with them; leaves beyond are the one-byte index.
var demoNode1 = sync.OnceValue(func() []merkle.Hash {
	f, err := apiserver.LoadAuditorBundle(vecgen.DemoBundle())
	if err != nil {
		panic(err)
	}
	var hs []merkle.Hash
	for i := uint64(0); i < f.Size("node-1"); i++ {
		b, _, _ := f.Leaf("node-1", i)
		hs = append(hs, merkle.LeafHash(b))
	}
	return hs
})

func (m *memLog) grow(n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	held := demoNode1()
	for range n {
		if i := len(m.leaves); i < len(held) {
			m.leaves = append(m.leaves, held[i])
		} else {
			m.leaves = append(m.leaves, merkle.LeafHash([]byte{byte(i)}))
		}
	}
}

func (m *memLog) Head() (uint64, merkle.Hash) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return uint64(len(m.leaves)), merkle.Root(m.leaves)
}

func (m *memLog) Consistency(from, to uint64) ([]merkle.Hash, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if to > uint64(len(m.leaves)) {
		return nil, fmt.Errorf("consistency to %d beyond the log size %d", to, len(m.leaves))
	}
	if from == 0 || from >= to {
		return nil, nil
	}
	return merkle.ConsistencyProof(m.leaves[:to], from)
}

// waitCounter waits until counter k of n reaches want.
func waitCounter(t *testing.T, n *Node, k string, want int64) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if n.Count(k) >= want {
			return
		}
	}
	t.Fatalf("%s: %d, want %d", k, n.Count(k), want)
}

// O5: the node dials out with its signed heartbeat; the controller verifies it (SPEC-formats 8) and keeps the
// newest one per node. The log grows between heartbeats and each carries the consistency proof; a replayed
// heartbeat is refused; a restarted node, which no longer knows the size the controller holds, is told it and sends
// the proof from there.
func TestHeartbeatsReachTheController(t *testing.T) {
	f, err := apiserver.LoadAuditorBundle(vecgen.DemoBundle())
	if err != nil {
		t.Fatal(err)
	}
	srv := &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Now: func() int64 { return time.Now().Unix() },
		Skew: 60}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	url := ts.URL + "/node/v1/fleets/" + f.ID + "/heartbeat"
	state := filepath.Join(t.TempDir(), "state.json")
	now := time.Now().Unix()
	lab := func() *lab {
		return newLab(t, now, func(id string, c *Config) {
			if id == "node-1" {
				c.StatePath = state
			}
		})
	}
	l := lab()
	n1 := l.nodes["node-1"]
	if _, err := l.reach("other-holder"); err == nil { // bob with alice's ticket: refused at node-1
		t.Fatal("another holder's ticket reached a target")
	}
	log := &memLog{}
	log.grow(3)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = n1.Heartbeats(ctx, url, 30*time.Millisecond, log, objects.Digest([]byte("test binary")))
		close(done)
	}()
	waitCounter(t, n1, "heartbeat:accepted", 1)
	log.grow(4)
	waitCounter(t, n1, "heartbeat:accepted", 3)
	cancel()
	<-done
	f.RLock()
	got := f.Heartbeats["node-1"]
	seen := *f.Seen["node-1"]
	f.RUnlock()
	if seen.CheckpointSize != 7 || seen.Boot != 1 {
		t.Fatalf("controller holds size %d, boot %d", seen.CheckpointSize, seen.Boot)
	}
	hb, err := objects.VerifyHeartbeat(&objects.FleetState{Fleet: f.ID, Topologies: l.states["node-1"].Topologies,
		Manifests: l.states["node-1"].Manifests, Now: now, Skew: 60}, nil, got.Envelope, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hb.Counter["refused_ticket_holder"] != 1 {
		t.Errorf("refused_ticket_holder %d, want the one refused login: %v", hb.Counter["refused_ticket_holder"], hb.Counter)
	}
	// The same heartbeat again: replay.
	body, _ := json.Marshal(objects.HeartbeatPost{Envelope: base64.StdEncoding.EncodeToString(got.Envelope),
		ProofFrom: 7, Proof: []string{}})
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var rep map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&rep)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict || rep["code"] != "heartbeat_replay" {
		t.Fatalf("replay: %d %v", resp.StatusCode, rep)
	}
	// A restart: boot_count rises, seq goes on from the state file, and the node learns the size the controller holds.
	l = lab()
	n1 = l.nodes["node-1"]
	log.grow(2)
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() {
		_ = n1.Heartbeats(ctx, url, 30*time.Millisecond, log, objects.Digest([]byte("test binary")))
		close(done)
	}()
	waitCounter(t, n1, "heartbeat:accepted", 2)
	cancel()
	<-done
	if n := n1.Count("heartbeat:refused:checkpoint_inconsistent"); n != 0 {
		t.Errorf("%d heartbeats refused as inconsistent: the retry with the controller's size did not happen", n)
	}
	f.RLock()
	seen = *f.Seen["node-1"]
	f.RUnlock()
	if seen.Boot != 2 || seen.CheckpointSize != 9 {
		t.Fatalf("after the restart: boot %d, size %d", seen.Boot, seen.CheckpointSize)
	}
}

// busyLog grows by one leaf every time a proof is asked for: an auth_ok written between building a heartbeat and
// sending it (review 2026-12-12, finding 1).
type busyLog struct{ *memLog }

func (b busyLog) Consistency(from, to uint64) ([]merkle.Hash, error) {
	b.grow(1)
	return b.memLog.Consistency(from, to)
}

// O5 under load: the proof runs to the heartbeat's own checkpoint size, so leaves written in between never turn an
// honest heartbeat into checkpoint_inconsistent.
func TestHeartbeatProofStopsAtItsCheckpoint(t *testing.T) {
	f, err := apiserver.LoadAuditorBundle(vecgen.DemoBundle())
	if err != nil {
		t.Fatal(err)
	}
	srv := &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Now: func() int64 { return time.Now().Unix() },
		Skew: 60}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	url := ts.URL + "/node/v1/fleets/" + f.ID + "/heartbeat"
	state := filepath.Join(t.TempDir(), "state.json")
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-1" {
			c.StatePath = state
		}
	})
	n1 := l.nodes["node-1"]
	log := busyLog{&memLog{}}
	log.grow(3)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = n1.Heartbeats(ctx, url, 30*time.Millisecond, log, objects.Digest([]byte("test binary")))
		close(done)
	}()
	waitCounter(t, n1, "heartbeat:accepted", 4)
	cancel()
	<-done
	if c := n1.Count("heartbeat:refused:" + "checkpoint_inconsistent"); c != 0 {
		t.Fatalf("%d honest heartbeats refused as inconsistent", c)
	}
	if _, err := log.memLog.Consistency(2, 99); err == nil {
		t.Fatal(fmt.Sprint("a proof beyond the log size was given"))
	}
}

// Red team R9, heartbeat side: a heartbeat whose log head contradicts the leaves the controller holds for the node is
// refused with 422 and not taken as seen; one that agrees is accepted, at the size held and below it.
func TestHeartbeatHeadAgainstUploadedLeaves(t *testing.T) {
	run := func(held [][]byte, grow int) (*apiserver.Fleet, *Node) {
		f, err := apiserver.LoadAuditorBundle(vecgen.DemoBundle())
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range held {
			if _, err := f.AddLeaf("node-1", b); err != nil {
				t.Fatal(err)
			}
		}
		srv := &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Now: func() int64 { return time.Now().Unix() },
			Skew: 60}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		state := filepath.Join(t.TempDir(), "state.json") // a node without a state file sends no heartbeat
		n1 := newLab(t, time.Now().Unix(), func(id string, c *Config) {
			if id == "node-1" {
				c.StatePath = state
			}
		}).nodes["node-1"]
		log := &memLog{}
		log.grow(grow)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			_ = n1.Heartbeats(ctx, ts.URL+"/node/v1/fleets/"+f.ID+"/heartbeat", 30*time.Millisecond, log,
				objects.Digest([]byte("test binary")))
			close(done)
		}()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if n1.Count("heartbeat:accepted")+n1.Count("heartbeat:refused:checkpoint_inconsistent") >= 2 {
				break
			}
		}
		cancel()
		<-done
		return f, n1
	}
	held := len(demoNode1()) // the demo controller holds node-1's first leaves; memLog starts with the same
	if held < 2 {
		t.Fatalf("the demo bundle holds %d leaves of node-1", held)
	}
	if _, n := run(nil, held); n.Count("heartbeat:accepted") < 2 {
		t.Fatalf("head at the size held: accepted %d; refused %d, send_failed %d", n.Count("heartbeat:accepted"), n.Count("heartbeat:refused:checkpoint_inconsistent"), n.Count("heartbeat:send_failed"))
	}
	if _, n := run(nil, held-1); n.Count("heartbeat:accepted") < 2 {
		t.Fatalf("head below the size held: accepted %d", n.Count("heartbeat:accepted"))
	}
	f, n := run([][]byte{{9}}, held+1) // the controller holds another leaf at index held than the node logged
	if n.Count("heartbeat:accepted") != 0 || n.Count("heartbeat:refused:checkpoint_inconsistent") < 2 {
		t.Fatalf("a contradicting head: accepted %d, refused %d", n.Count("heartbeat:accepted"),
			n.Count("heartbeat:refused:checkpoint_inconsistent"))
	}
	f.RLock()
	defer f.RUnlock()
	if f.Seen["node-1"] != nil {
		t.Fatal("a refused heartbeat was taken as seen")
	}
}

// S5: a node's state file restored to an older copy is seen across a controller restart. The controller persists
// the last accepted heartbeat state per node (seen/<node>.json, at once when the boot count changes) and loads it at
// start; the restored node's heartbeats are refused and kept as an incident.
func TestRestoredStateIsSeenAcrossAControllerRestart(t *testing.T) {
	files := vecgen.DemoBundle()
	// The controller's real store, so its write rules apply: a fake that replaced any file hid that seen/ could be
	// written only once (box day 1, 2026-12-14).
	dir := t.TempDir()
	serve := func() (*apiserver.Fleet, string) {
		d, stored, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		all := map[string][]byte{}
		for p, b := range files {
			all[p] = b
		}
		for p, b := range stored {
			all[p] = b
		}
		f, err := store.Load(all)
		if err != nil {
			t.Fatal(err)
		}
		f.Sink = d
		srv := &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Now: func() int64 { return time.Now().Unix() },
			Skew: 60}
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)
		return f, ts.URL + "/node/v1/fleets/" + f.ID + "/heartbeat"
	}
	state := filepath.Join(t.TempDir(), "state.json")
	log := &memLog{}
	log.grow(len(demoNode1()))
	// One node file for every boot, as on a real disk: a lab issued anew at each boot gave each bundle another
	// approval time, and a boot whose bundle looked older than the one applied was refused (approval_stale).
	issued := time.Now().Unix()
	run := func(url, counter string, want int64) *Node {
		n1 := newLab(t, issued, func(id string, c *Config) {
			if id == "node-1" {
				c.StatePath = state
			}
		}).nodes["node-1"]
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			_ = n1.Heartbeats(ctx, url, 30*time.Millisecond, log, objects.Digest([]byte("test binary")))
			close(done)
		}()
		waitCounter(t, n1, counter, want)
		cancel()
		<-done
		return n1
	}
	_, url := serve()
	run(url, "heartbeat:accepted", 2) // boot 1
	snapshot, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	run(url, "heartbeat:accepted", 2) // boot 2
	run(url, "heartbeat:accepted", 2) // boot 3, persisted at once
	f2, url2 := serve()               // the controller restarts and loads seen/node-1.json
	f2.RLock()
	held := f2.Seen["node-1"]
	f2.RUnlock()
	if held == nil || held.Boot != 3 {
		t.Fatalf("after the controller restart: %+v", held)
	}
	if err := os.WriteFile(state, snapshot, 0o600); err != nil { // the node's disk restored to the older copy
		t.Fatal(err)
	}
	n := run(url2, "heartbeat:refused:heartbeat_replay", 2) // boot 2 again, seq far below the one held
	if n.Count("heartbeat:accepted") != 0 {
		t.Fatal("a heartbeat from the restored state was accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "incidents", "node-1-rollback-3.heartbeat")); err != nil {
		t.Fatal("no rollback incident kept")
	}
}

// L2, by the operator's reading of 2026-12-12: the node keeps no debug or metrics spool. Metrics are counters that
// travel only in the signed heartbeat (O5), debug output is stderr kept by the service manager, and evidence is the
// capped log, which refuses access rather than drop a record (O1). So when evidence cannot be written the heartbeat
// still goes out with its counters, the spool reports the unacknowledged evidence, and gaps stays 0.
func TestFullEvidenceKeepsMetricsWithoutGaps(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-1" {
			c.StatePath = state
			c.Record = func(jcss.Obj) error { return errors.New("nodelog: the log is full") }
			c.Spool = func() (uint64, uint64) { return 7, 4096 }
		}
	})
	n1 := l.nodes["node-1"]
	if _, err := l.reach("ok"); err == nil {
		t.Fatal("a login passed while evidence cannot be written")
	}
	log := &memLog{}
	log.grow(len(demoNode1()))
	blob, _, err := n1.Heartbeat(log, objects.Digest([]byte("test binary")))
	if err != nil {
		t.Fatalf("no heartbeat while the evidence log is full: %v", err)
	}
	env, err := envelope.Parse(blob, objects.HeartbeatCap)
	if err != nil {
		t.Fatal(err)
	}
	v, err := jcss.Parse(env.Payload, jcss.Options{MaxBytes: objects.HeartbeatCap})
	if err != nil {
		t.Fatal(err)
	}
	sp, ok := v.Get("spool")
	if !ok {
		t.Fatal("no spool in the heartbeat")
	}
	got := map[string]uint64{}
	for _, m := range sp.Obj {
		got[m.Name] = m.Val.Num
	}
	if got["evidence_from"] != 7 || got["bytes"] != 4096 || got["gaps"] != 0 {
		t.Fatalf("spool %v", got)
	}
	c, ok := v.Get("counters")
	if !ok || len(c.Obj) == 0 {
		t.Fatal("the heartbeat lost its counters")
	}
}
