package node

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/node/ipc"
)

// SR-13, J12: channels open when the node stopped are declared closed by a node_event unclosed, written first after
// the next start, with their count; the count is then cleared.
func TestUnclosedAfterRestart(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	issued := time.Now().Unix() // one kit for both starts
	mk := func() *lab {
		return newLab(t, issued, func(id string, c *Config) {
			if id == "node-1" {
				c.StatePath = state
			}
		})
	}
	l := mk()
	conn, err := l.reach("ok") // node-1 holds one open channel: the hop to node-3
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if p, err := loadState(state); err != nil || p.Live != 1 {
		t.Fatalf("live channels in the state file: %v %v, want 1", p, err)
	}
	l2 := mk() // a restart while the channel is still open: the first node "stopped" without its close
	l2.mu.Lock()
	rs := append([]jcss.Obj(nil), l2.records["node-1"]...)
	l2.mu.Unlock()
	if len(rs) == 0 || rs[0]["kind"] != "node_event" || rs[0]["event"] != "unclosed" {
		t.Fatalf("first record after the restart: %v, want node_event unclosed", rs)
	}
	if d := rs[0]["detail"].(jcss.Obj); d["count"] != int64(1) {
		t.Fatalf("unclosed count %v, want 1", d["count"])
	}
	if p, err := loadState(state); err != nil || p.Live != 0 {
		t.Fatalf("live count after the unclosed record: %v %v, want 0", p, err)
	}
}

// J12: through the split, auth_ok names the members the worker reported, and a close whose reason the worker gave
// says so; in one process neither appears.
func TestWorkerReportedMembers(t *testing.T) {
	split := os.Getenv("JC_TEST_SPLIT") != ""
	l := newLab(t, time.Now().Unix(), func(string, *Config) {})
	conn, err := l.reach("ok")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, conn)
	conn.Close()
	var cl jcss.Obj
	if !eventually(func() bool { cl = l.last("node-3", "close"); return cl != nil }) {
		t.Fatal("no close record at node-3")
	}
	auth := l.last("node-3", "auth_ok")
	rep, hasRep := auth["worker_reported"]
	_, closeRep := cl["worker_reported"]
	if !split {
		if hasRep || closeRep {
			t.Fatalf("one process: worker_reported in auth_ok %v or close %v", auth, cl)
		}
		return
	}
	got := map[any]bool{}
	for _, k := range rep.([]any) {
		got[k] = true
	}
	if !got["kex"] || !got["client_version"] || len(got) != 2 {
		t.Fatalf("auth_ok worker_reported %v, want client_version and kex", rep)
	}
	if (cl["reason"] != "client" && cl["reason"] != "target") || cl["worker_reported"] != true {
		t.Fatalf("close %v, want reason client or target, reported by the worker", cl)
	}
}

// SPEC-node-split 3 step 9: when a worker goes away, every channel it held closes with worker_exit, and the
// abnormal exit is counted.
func TestWorkerExitClosesItsChannels(t *testing.T) {
	var mu sync.Mutex
	var links []ipc.Link
	inner := InProcess()
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-3" {
			c.Split = &Split{Start: func(client net.Conn) (ipc.Link, func() error, error) {
				link, wait, err := inner.Start(client)
				mu.Lock()
				links = append(links, link)
				mu.Unlock()
				return link, wait, err
			}}
		}
	})
	conn, err := l.reach("ok")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echoes(t, conn)
	mu.Lock()
	for _, k := range links { // the worker's IPC ends: as if it died
		k.Close()
	}
	mu.Unlock()
	if !eventually(func() bool { cl := l.last("node-3", "close"); return cl != nil && cl["reason"] == "worker_exit" }) {
		t.Fatalf("close at node-3: %v, want worker_exit", l.last("node-3", "close"))
	}
	if cl := l.last("node-3", "close"); cl["worker_reported"] != nil {
		t.Fatalf("worker_exit is the monitor's reason, not the worker's: %v", cl)
	}
	if !eventually(func() bool { return l.nodes["node-3"].Count("worker_exit") >= 1 }) {
		t.Fatal("the worker's exit was not counted")
	}
}

// eventually polls cond for up to five seconds.
func eventually(cond func() bool) bool {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}
