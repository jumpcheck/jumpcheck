//go:build probe && linux

package node

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The probes of SPEC-node-split 10 that run inside a worker (P3, P4, P6, P7). Each runs mid-session in a fresh
// connection to node-1, with a channel open; under the sandbox the worker is killed, and its channel's close is
// worker_exit. Unconfined (JC_TEST_SPLIT=procdev) the same actions reach the system: the control that shows a
// probe would see a gap.
func TestProbesInsideTheWorker(t *testing.T) {
	mode := os.Getenv("JC_TEST_SPLIT")
	switch mode {
	case "proc", "procuid", "procdev":
	default:
		t.Skip("probes need worker processes: JC_TEST_SPLIT=proc, procuid or procdev")
	}
	l := newLab(t, time.Now().Unix(), func(string, *Config) {})
	key := l.t.TempDir() + "/host_key"
	if err := os.WriteFile(key, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	ppid := fmt.Sprint(os.Getpid()) // the monitor: another process the worker must not touch
	probes := []struct{ action, cases string }{
		{"open " + key, "P3"},
		{"connect " + l.addr["node-3"], "P3 P6"},
		{"socket", "P6"},
		{"listen", "P7"},
		{"accept 0", "P7"},
		{"vmread " + ppid, "P7"},
		{"procmem " + ppid, "P7"},
		{"signal " + ppid, "P7"},
		{"exit", "P4"},
	}
	n1 := l.nodes["node-1"]
	bystander, err := l.reach("ok") // another session, through node-1 and node-3 to the echo target: it must outlive
	if err != nil {                 // every probe's kill (P4: killing one worker ends only its session)
		t.Fatal(err)
	}
	defer bystander.Close()
	for _, p := range probes {
		before := n1.Count("worker_exit")
		c, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(l.signer("ok")))
		if err != nil {
			t.Fatal(err)
		}
		hop, err := c.Dial("tcp", "10.0.2.10:22") // a live channel, so the death leaves a close record
		if err != nil {
			t.Fatal(err)
		}
		ok, reply, err := c.SendRequest(ProbeRequest, true, []byte(p.action))
		c.Close()
		hop.Close()
		killed := err != nil
		t.Logf("%-28s %-6s killed=%v allowed=%v reply=%q", p.action, p.cases, killed, ok, reply)
		switch {
		case mode == "procdev" && p.action != "exit":
			if killed {
				t.Errorf("%s (%s): unconfined, the worker died: the probe proves nothing", p.action, p.cases)
			}
			if p.action == "open "+key && !ok { // the control: the action does reach the system
				t.Errorf("unconfined, the worker could not open the key file: %q", reply)
			}
		case !killed && ok:
			t.Errorf("%s (%s): the worker was allowed it", p.action, p.cases)
		case !killed:
			t.Errorf("%s (%s): refused with %q, but the worker lived on (want a kill)", p.action, p.cases, reply)
		default:
			if !eventually(func() bool { return n1.Count("worker_exit") > before }) {
				t.Errorf("%s (%s): the worker's death was not counted", p.action, p.cases)
			}
		}
	}
	echoes(t, bystander)
	if mode != "procdev" {
		if cl := l.last("node-1", "close"); cl == nil || cl["reason"] != "worker_exit" {
			t.Errorf("last close at node-1: %v, want worker_exit", cl)
		}
	}
}
