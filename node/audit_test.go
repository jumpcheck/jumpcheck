package node

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"golang.org/x/crypto/ssh"
)

// O1, L9: when an evidence record cannot be written, the node gives no access without it. node-3's writer fails
// while down is set, as a full volume or a failing signer would.
//
// The first open after the failure is where the node learns of it: its open_ok is not written, so the channel
// closes with nothing relayed. From then on a live stream is closed (the lab policy says on_audit_full close), an
// open is refused with audit_unavailable before anything is dialled, and a login is refused. When the writer works
// again, one more refused open is recorded (the probe) and the next open succeeds.
func TestNoAccessWithoutEvidence(t *testing.T) {
	var down atomic.Bool
	var dials atomic.Int64
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id != "node-3" {
			return
		}
		write, dial := c.Record, c.Dial
		c.Record = func(r jcss.Obj) error {
			if down.Load() {
				return errors.New("no space left on device")
			}
			return write(r)
		}
		c.Dial = func(ctx context.Context, a string) (net.Conn, error) { dials.Add(1); return dial(ctx, a) }
	})
	s := l.signer("ok")
	c1, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(s))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	login3 := func() (*ssh.Client, error) {
		hop, err := c1.Dial("tcp", "10.0.2.10:22")
		if err != nil {
			return nil, err
		}
		cc, chans, reqs, err := ssh.NewClientConn(hop, "10.0.2.10:22", clientConfig(s))
		if err != nil {
			return nil, err
		}
		return ssh.NewClient(cc, chans, reqs), nil
	}
	c3, err := login3()
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	live, err := c3.Dial("tcp", "10.0.3.10:22")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, live)
	count := func(k string) int64 {
		v, ok := l.nodes["node-3"].Counters.Load(k)
		if !ok {
			return 0
		}
		return v.(*atomic.Int64).Load()
	}
	closed := func(c net.Conn) bool {
		err := within(5*time.Second, func() error { _, err := c.Read(make([]byte, 1)); return err })
		return err != nil && !errors.Is(err, errTimeout)
	}

	down.Store(true)
	if c, err := c3.Dial("tcp", "10.0.3.10:22"); err == nil { // the node learns here
		_, _ = c.Write([]byte("x"))
		if !closed(c) {
			t.Fatal("an open without its open_ok record relayed")
		}
	}
	if !closed(live) {
		t.Fatal("the live stream stayed open with the audit down (on_audit_full close)")
	}
	if count("audit_unavailable") == 0 || count("closed:audit_full") == 0 {
		t.Fatalf("counters: audit_unavailable %d, closed:audit_full %d", count("audit_unavailable"), count("closed:audit_full"))
	}
	before := dials.Load()
	refusedBefore := count("open_refused:" + reason.AuditUnavailable)
	if _, err := c3.Dial("tcp", "10.0.3.10:22"); err == nil || count("open_refused:"+reason.AuditUnavailable) != refusedBefore+1 {
		t.Fatalf("open with the audit down: %v, want a refusal counted as %s (SF-19: the client sees no code)", err,
			reason.AuditUnavailable)
	}
	if dials.Load() != before {
		t.Fatal("the node dialled a target while its audit was down")
	}
	if c, err := login3(); err == nil {
		c.Close()
		t.Fatal("a login was admitted without its auth_ok record")
	}

	down.Store(false)
	if _, err := c3.Dial("tcp", "10.0.3.10:22"); err == nil {
		t.Fatal("the probe open was not refused")
	}
	if r := l.last("node-3", "open_refused"); r == nil || r["reason"] != reason.AuditUnavailable {
		t.Fatalf("probe record %v, want open_refused with %s", r, reason.AuditUnavailable)
	}
	again, err := c3.Dial("tcp", "10.0.3.10:22")
	if err != nil {
		t.Fatalf("open after the writer recovered: %v", err)
	}
	echoes(t, again)
	opens := 0
	l.mu.Lock()
	for _, r := range l.records["node-3"] {
		if r["kind"] == "open_ok" {
			opens++
		}
	}
	l.mu.Unlock()
	if opens != 2 {
		t.Fatalf("%d open_ok records, want 2 (before the failure and after recovery)", opens)
	}
}

// K3: every open in the audit carries the kind of the rule it was opened under: the hop at node-1, the target at
// node-3, and the Modbus rule where the lab has one.
func TestEveryOpenCarriesItsRuleKind(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	c, err := l.reach("ok")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c)
	want := map[string]string{"node-1": "hop", "node-3": "ssh"}
	l.mu.Lock()
	defer l.mu.Unlock()
	for node, kind := range want {
		n := 0
		for _, r := range l.records[node] {
			if r["kind"] != "open_ok" {
				continue
			}
			n++
			if r["rule_kind"] != kind || r["rule"] == nil || r["rule"] == "" {
				t.Errorf("%s open_ok %v: want rule_kind %s and a rule id", node, r, kind)
			}
		}
		if n == 0 {
			t.Errorf("%s recorded no open", node)
		}
	}
}

// O2: ten thousand refused opens from one login do not fill the log. Per ten seconds at most refuseBurst refusals
// are written one by one; the rest are counted and written as suppressed records, so every refusal is accounted for
// and the record count stays bounded. The heap does not grow with the flood.
func TestRefusedOpenFloodIsSuppressed(t *testing.T) {
	const flood = 10000
	l := newLab(t, time.Now().Unix())
	s := l.signer("ok")
	c1, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(s))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	hop, err := c1.Dial("tcp", "10.0.2.10:22")
	if err != nil {
		t.Fatal(err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(hop, "10.0.2.10:22", clientConfig(s))
	if err != nil {
		t.Fatal(err)
	}
	c3 := ssh.NewClient(cc, chans, reqs)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	for i := 0; i < flood; i++ {
		if c, err := c3.Dial("tcp", "10.0.3.99:22"); err == nil {
			c.Close()
			t.Fatal("an unlisted target opened")
		}
	}
	took := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&after)
	c3.Close()
	time.Sleep(300 * time.Millisecond) // the connection's end writes the last window's count
	var written, lines, counted int64
	l.mu.Lock()
	for _, r := range l.records["node-3"] {
		switch r["kind"] {
		case "open_refused":
			written++
		case "suppressed":
			lines++
			counted += r["count"].(int64)
			if r["from"].(int64) > r["to"].(int64) || r["reason"] == "" || r["sid"] == "" {
				t.Errorf("suppressed record %v", r)
			}
		}
	}
	l.mu.Unlock()
	windows := int64(took/(refuseWindow*time.Second)) + 2
	if written+counted != flood {
		t.Fatalf("%d written + %d suppressed, want %d refusals accounted for", written, counted, flood)
	}
	if written > refuseBurst*windows || lines == 0 || lines > windows {
		t.Fatalf("%d open_refused and %d suppressed records in %s: want at most %d per window and one line per window",
			written, lines, took, refuseBurst)
	}
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 8<<20 {
		t.Fatalf("heap grew %d bytes over the flood", grew)
	}
	t.Logf("%d refusals in %s: %d records, %d suppressed lines counting %d", flood, took, written, lines, counted)
}
