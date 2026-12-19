package node

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// N7 (operator 2026-12-07: finish break-glass). The kit's break-glass certificate names node-3's ssh-plc-inner rule;
// node-3's clock is moved half an hour past the bundle's not_after, inside max_after_s.
// breakGlassLab runs node-3 at a time inside the break-glass window. A state path that does not exist yet gets an
// established state file (no fresh_until), as on a node that has run before; freshStateLab skips that.
func breakGlassLab(t *testing.T, issued int64, statePath string) *lab {
	if statePath != "" {
		if _, err := os.Stat(statePath); err != nil {
			if err := os.WriteFile(statePath, []byte(`{"v":1,"floor":0,"spent":{}}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return freshStateLab(t, issued, statePath)
}

func freshStateLab(t *testing.T, issued int64, statePath string) *lab {
	return newLab(t, issued, func(id string, c *Config) {
		if id == "node-3" {
			at := vecgen.LabBreakGlassAt(issued)
			c.Now = func() int64 { return at }
			c.StatePath = statePath
		}
	})
}

func TestBreakGlassOpensItsRuleOnly(t *testing.T) {
	issued := time.Now().Unix()
	state := filepath.Join(t.TempDir(), "state.json")
	l := breakGlassLab(t, issued, state)
	c, err := ssh.Dial("tcp", l.addr["node-3"], clientConfig(l.signer("break-glass")))
	if err != nil {
		t.Fatalf("break-glass login refused: %v (%v)", err, l.last("node-3", "refused"))
	}
	defer c.Close()
	t.Run("rule target opens", func(t *testing.T) {
		s, err := c.Dial("tcp", "10.0.3.10:22")
		if err != nil {
			t.Fatal(err)
		}
		echoes(t, s)
		s.Close()
	})
	t.Run("another target is refused", func(t *testing.T) {
		if s, err := c.Dial("tcp", "10.0.3.11:3389"); err == nil {
			s.Close()
			t.Fatal("break-glass opened a target outside its rule")
		}
		// the refusal is the node's decision, not a failed dial
		if r := l.last("node-3", "open_refused"); r == nil || r["reason"] != "path_successor" {
			t.Fatalf("open_refused: %v", r)
		}
	})
	if r := l.last("node-3", "break_glass"); r == nil || r["rule"] != "ssh-plc-inner" || r["after_s"] != int64(1800) {
		t.Fatalf("break_glass record: %v", r)
	}
	if r := l.last("node-3", "open_ok"); r == nil || r["ticket_id"] != nil || r["rule"] != "ssh-plc-inner" {
		t.Fatalf("open_ok of a break-glass session: %v", r)
	}
	if b, err := os.ReadFile(state); err != nil || len(b) == 0 {
		t.Fatalf("state file not written: %v", err)
	}
	// The same certificate again: spent on this node.
	if c2, err := ssh.Dial("tcp", l.addr["node-3"], clientConfig(l.signer("break-glass"))); err == nil {
		c2.Close()
		t.Fatal("break-glass nonce used twice")
	}
	if r := l.last("node-3", "refused"); r == nil || r["reason"] != "break_glass_spent" {
		t.Fatalf("second use: %v", r)
	}
}

// A restart reads the spent nonces back: the certificate cannot be used again on a fresh process.
func TestBreakGlassSpentSurvivesRestart(t *testing.T) {
	issued := time.Now().Unix()
	state := filepath.Join(t.TempDir(), "state.json")
	l1 := breakGlassLab(t, issued, state)
	c, err := ssh.Dial("tcp", l1.addr["node-3"], clientConfig(l1.signer("break-glass")))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	l2 := breakGlassLab(t, issued, state) // a new process: fresh state from the node file, same state file
	if c2, err := ssh.Dial("tcp", l2.addr["node-3"], clientConfig(l2.signer("break-glass"))); err == nil {
		c2.Close()
		t.Fatal("break-glass nonce reused after a restart")
	}
	if r := l2.last("node-3", "refused"); r == nil || r["reason"] != "break_glass_spent" {
		t.Fatalf("after restart: %v", r)
	}
}

// Without a state file a spent nonce would be forgotten at the next restart, so break-glass is refused.
func TestBreakGlassNeedsAStateFile(t *testing.T) {
	l := breakGlassLab(t, time.Now().Unix(), "")
	if c, err := ssh.Dial("tcp", l.addr["node-3"], clientConfig(l.signer("break-glass"))); err == nil {
		c.Close()
		t.Fatal("break-glass admitted without a state file")
	}
	if r := l.last("node-3", "refused"); r == nil || r["reason"] != "state_unavailable" {
		t.Fatalf("without a state file: %v", r)
	}
	// and the nonce was not spent: the same certificate works once a state file exists (unspent on refusal)
	if l.states["node-3"].Node.Spent != nil && len(l.states["node-3"].Node.Spent) != 0 {
		t.Fatalf("nonce stayed spent after the refusal: %d", len(l.states["node-3"].Node.Spent))
	}
}

// An unreadable state file stops the node: starting without the spent nonces would allow a second use.
func TestUnreadableStateFileStopsTheNode(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(state, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(state); err == nil {
		t.Fatal("unreadable state file accepted")
	}
}

// R12: a clock moved forward past the certificate's expiry and back must not free a spent nonce. Pruning follows
// the time floor, not the wall clock.
func TestSpentNonceSurvivesClockJumps(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	p := &persisted{V: 1, Floor: 1000, Spent: map[string]int64{nonceKey("n1"): 5000}}
	if err := p.save(state); err != nil {
		t.Fatal(err)
	}
	q, err := loadState(state)
	if err != nil {
		t.Fatal(err)
	}
	q.prune(q.Floor) // what New does: the wall clock may say 9999, the floor says 1000
	if _, ok := q.Spent[nonceKey("n1")]; !ok {
		t.Fatal("a nonce whose certificate expires after the floor was pruned")
	}
	q.prune(5000)
	if _, ok := q.Spent[nonceKey("n1")]; ok {
		t.Fatal("a nonce whose certificate expired before the floor was kept")
	}
}

// R12 through New: the node starts with its wall clock 30 days ahead; a nonce whose certificate expires a day after
// the bundle's issued time (the floor) stays spent.
func TestNewKeepsNoncesAboveTheFloor(t *testing.T) {
	issued := time.Now().Unix()
	state := filepath.Join(t.TempDir(), "state.json")
	p := &persisted{V: 1, Spent: map[string]int64{nonceKey("n1"): issued + 86400}}
	if err := p.save(state); err != nil {
		t.Fatal(err)
	}
	l := newLab(t, issued, func(id string, c *Config) {
		if id == "node-3" {
			c.Now = func() int64 { return issued + 30*86400 }
			c.StatePath = state
		}
	})
	if !l.states["node-3"].Node.Spent["n1"] {
		t.Fatal("a clock 30 days ahead freed a nonce above the floor")
	}
}

// A new state file may belong to a box that replaced another with the same node id, so the nonces the old box spent
// are unknown: break-glass is refused for one maximal certificate lifetime (walkthrough S2), and nothing is spent.
func TestFreshStateRefusesBreakGlass(t *testing.T) {
	issued := time.Now().Unix()
	state := filepath.Join(t.TempDir(), "state.json")
	l := freshStateLab(t, issued, state)
	if c, err := ssh.Dial("tcp", l.addr["node-3"], clientConfig(l.signer("break-glass"))); err == nil {
		c.Close()
		t.Fatal("break-glass admitted on a fresh state file")
	}
	if r := l.last("node-3", "refused"); r == nil || r["reason"] != "state_unavailable" {
		t.Fatalf("fresh state: %v", r)
	}
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	at := vecgen.LabBreakGlassAt(issued)
	if p.FreshUntil < at+freshFor || len(p.Spent) != 0 {
		t.Fatalf("fresh_until %d (want at least %d), spent %d", p.FreshUntil, at+freshFor, len(p.Spent))
	}
	// a restart within the quarantine keeps it: the file is no longer new, but fresh_until stays
	l2 := freshStateLab(t, issued, state)
	if c, err := ssh.Dial("tcp", l2.addr["node-3"], clientConfig(l2.signer("break-glass"))); err == nil {
		c.Close()
		t.Fatal("break-glass admitted after a restart inside the quarantine")
	}
}
