package node

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// closes waits for a live stream to end: a read that returns an error within d.
func closes(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	err := within(d, func() error { _, err := c.Read(make([]byte, 1)); return err })
	if err == nil || errors.Is(err, errTimeout) {
		t.Fatalf("stream still open: %v", err)
	}
}

// closedWith waits for node-3's close record: the client sees the stream end before the node writes it.
func closedWith(t *testing.T, l *lab, why string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if r := l.last("node-3", "close"); r != nil && r["reason"] == why {
			return
		}
	}
	t.Fatalf("no %s close record: %v", why, l.last("node-3", "close"))
}

func TestSyncDenyClosesTheLiveSession(t *testing.T) { // Z2
	l := newLab(t, time.Now().Unix())
	c, err := l.reach("ok")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c)
	changed, err := l.nodes["node-3"].Apply(l.kit["nodes/node-3/bundle-deny.env"])
	if err != nil || !changed {
		t.Fatalf("apply: %v %v", changed, err)
	}
	closes(t, c, 5*time.Second)
	if r := l.last("node-3", "bundle_apply"); r == nil || r["serial"] != int64(2) || r["prev_serial"] != int64(1) {
		t.Fatalf("bundle_apply record: %v", r)
	}
	closedWith(t, l, reason.DenyListed)
	if l.nodes["node-3"].Count("revoked:"+reason.DenyListed) != 1 {
		t.Fatal("revocation not counted")
	}
	if _, err := l.reach("ok"); err == nil { // and a new login is refused at node-3
		t.Fatal("denied certificate reached the target again")
	}
	if r := l.last("node-3", "refused"); r == nil || r["reason"] != reason.DenyListed {
		t.Fatalf("new login: %v", r)
	}
}

func TestSyncRuleRemovalEndsOnlyThatRulesSessions(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	ok, err := l.reach("ok")
	if err != nil {
		t.Fatal(err)
	}
	rdp, err := l.reachTo("rdp", "10.0.3.11:3389")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, ok)
	echoes(t, rdp)
	if _, err := l.nodes["node-3"].Apply(l.kit["nodes/node-3/bundle-no-rdp.env"]); err != nil {
		t.Fatal(err)
	}
	closes(t, rdp, 5*time.Second)
	echoes(t, ok) // the SSH rule is unchanged: that session goes on
	if l.nodes["node-3"].Count("revoked:"+reason.RuleNoMatch) != 1 {
		t.Fatalf("revocation: %d", l.nodes["node-3"].Count("revoked:"+reason.RuleNoMatch))
	}
}

func TestSyncSamePolicyKeepsSessionsAndRefusesRollback(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	c, err := l.reach("ok")
	if err != nil {
		t.Fatal(err)
	}
	n3 := l.nodes["node-3"]
	if changed, err := n3.Apply(l.kit["nodes/node-3/bundle-same.env"]); err != nil || !changed {
		t.Fatalf("apply: %v %v", changed, err)
	}
	echoes(t, c)
	if changed, err := n3.Apply(l.kit["nodes/node-3/bundle-same.env"]); err != nil || changed {
		t.Fatalf("the bundle in force again: %v %v", changed, err)
	}
	if _, err := n3.Apply(l.kit["nodes/node-3/bundle-deny.env"]); reason.Of(err) != reason.SerialRollback {
		t.Fatalf("another serial 2: %v", err)
	}
	echoes(t, c)
	if n3.Count("bundle_apply") != 1 {
		t.Fatal("applies counted wrong")
	}
}

func TestStateRefusesAnOlderNodeFile(t *testing.T) { // S1
	path := filepath.Join(t.TempDir(), "state.json")
	withState := func(id string, c *Config) {
		if id == "node-3" {
			c.StatePath = path
		}
	}
	l := newLab(t, time.Now().Unix(), withState)
	if _, err := l.nodes["node-3"].Apply(l.kit["nodes/node-3/bundle-same.env"]); err != nil {
		t.Fatal(err)
	}
	st, err := Load(l.kit["nodes/node-3/node.json"], time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	n3 := l.nodes["node-3"].cfg
	_, err = New(Config{State: st, HostKey: n3.HostKey, Dial: n3.Dial, StatePath: path})
	if err == nil || !strings.Contains(err.Error(), reason.SerialRollback) {
		t.Fatalf("restart from the serial 1 node file: %v", err)
	}
}

func TestSyncFromHTTP(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	blob := l.kit["nodes/node-3/bundle-same.env"]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(blob) }))
	defer srv.Close()
	src, err := HTTPSource(srv.URL + "/nodes/node-3/bundle")
	if err != nil {
		t.Fatal(err)
	}
	n3 := l.nodes["node-3"]
	n3.SyncOnce(context.Background(), src, 5*time.Second)
	if n3.Count("bundle_apply") != 1 {
		t.Fatal("not applied")
	}
	n3.SyncOnce(context.Background(), FileSource(filepath.Join(t.TempDir(), "missing")), time.Second)
	if n3.Count("sync:fetch_failed") != 1 {
		t.Fatal("fetch failure not counted")
	}
}

func TestHTTPSourceRules(t *testing.T) {
	for _, u := range []string{"http://10.0.0.1/b", "http://example.com/b", "ftp://127.0.0.1/b",
		"https://user:pw@example.com/b", "https://example.com/b#x", "not a url"} {
		if _, err := HTTPSource(u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"https://ctl.example/nodes/node-3/bundle", "http://127.0.0.1:8080/b", "http://[::1]/b"} {
		if _, err := HTTPSource(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("x"))
	}))
	defer other.Close()
	redir := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer redir.Close()
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.CopyN(w, zeros{}, 2300000) // above BundleCap (2232320)
	}))
	defer big.Close()
	for name, u := range map[string]string{"redirect": redir.URL, "above the cap": big.URL} {
		src, err := HTTPSource(u)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := src(context.Background()); err == nil {
			t.Errorf("%s: fetched", name)
		}
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestSyncMovesTheSessionDeadline(t *testing.T) { // the session ends with the bundle in force (N8), also a new one
	l := newLab(t, time.Now().Unix())
	c, err := l.reach("ok")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c)
	n3 := l.nodes["node-3"]
	if _, err := n3.Apply(l.kit["nodes/node-3/bundle-short.env"]); err != nil { // ends 5 s after the kit time
		t.Fatal(err)
	}
	end := objects.BundleEnd(l.states["node-3"])
	n3.mu.Lock()
	for lg := range n3.live {
		if lg.deadline.Unix() != end || lg.endWhy != "bundle_expired" {
			t.Errorf("deadline %d %s, want the new bundle's end %d", lg.deadline.Unix(), lg.endWhy, end)
		}
	}
	n3.mu.Unlock()
	closes(t, c, 10*time.Second) // the timer moved too
	closedWith(t, l, "bundle_expired")
}

// Draft 7 (SPEC-formats 5.1): the approval ratchet is persisted with the serial, so a node file whose approval is
// older than the one the node already applied does not start the node.
func TestStateRefusesAnOlderApproval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-3" {
			c.StatePath = path
		}
	})
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	ap, ok := p["approval"].(map[string]any)
	if !ok || ap["seq"].(float64) < 1 {
		t.Fatalf("state file without the approval ratchet: %s", b)
	}
	ap["seq"] = 99
	b, _ = json.Marshal(p)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Load(l.kit["nodes/node-3/node.json"], time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	n3 := l.nodes["node-3"].cfg
	_, err = New(Config{State: st, HostKey: n3.HostKey, Dial: n3.Dial, StatePath: path})
	if err == nil || !strings.Contains(err.Error(), reason.ApprovalStale) {
		t.Fatalf("restart behind the persisted approval: %v", err)
	}
}
