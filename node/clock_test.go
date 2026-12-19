package node

import (
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

func clockLab(t *testing.T, clk HostClock, statePath string, policy func(st *objects.FleetState)) *lab {
	return newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-1" {
			c.Clock = func() HostClock { return clk }
			c.StatePath = statePath
			if policy != nil {
				policy(c.State)
			}
		}
	})
}

// N8, SF-18: a synchronised, authenticated clock raises the floor to now - skew and the node persists it; a clock
// that is only synchronised, or not at all, leaves the floor where the bundle put it.
func TestClockRaisesTheFloorOnlyWhenSyncedAndAuthenticated(t *testing.T) {
	for _, c := range []struct {
		name  string
		clk   HostClock
		raise bool
	}{
		{"synced and authenticated", HostClock{Synced: true, Authenticated: true}, true},
		{"synced only", HostClock{Synced: true}, false},
		{"unsynced", HostClock{}, false},
	} {
		state := filepath.Join(t.TempDir(), "state.json")
		t0 := time.Now()
		l := clockLab(t, c.clk, state, nil)
		before := l.states["node-1"].Node.Floor
		conn, err := l.reach("ok")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		conn.Close()
		l.nodes["node-1"].locked(func(*objects.FleetState) {})
		now := time.Now().Unix()
		f := l.states["node-1"].Node.Floor
		p, err := loadState(state)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		// the persisted floor lags the floor in memory by at most floorEvery seconds
		case c.raise && (f < now-l.states["node-1"].Skew-5 || p.Floor < f-floorEvery || p.Floor > f):
			t.Errorf("%s: floor %d persisted %d, want about now - skew (%d) in both", c.name, f, p.Floor,
				now-l.states["node-1"].Skew)
		// without the wall clock only elapsed boot time raises the floor (H13): at most the seconds this case took
		case !c.raise && (f < before || f > before+int64(time.Since(t0)/time.Second)+1):
			t.Errorf("%s: floor moved from %d to %d in %v", c.name, before, f, time.Since(t0))
		}
	}
}

// N8: the open sees the host's synchronised flag, so a policy with on_unsynced refuse refuses opens while the
// clock is not synchronised (the node used to report every clock as synchronised).
func TestUnsyncedClockRefusesOpensWhenThePolicySaysSo(t *testing.T) {
	refuse := func(st *objects.FleetState) {
		v, ok := st.Node.Bundle.Policy.Get("on_unsynced")
		if !ok {
			t.Fatal("policy without on_unsynced")
		}
		v.Str = "refuse"
	}
	l := clockLab(t, HostClock{}, "", refuse)
	if _, err := l.reach("ok"); err == nil {
		t.Fatal("an open passed node-1 with an unsynchronised clock and on_unsynced refuse")
	}
	if r := l.last("node-1", "open_refused"); r == nil || r["reason"] != "time_unsynced" {
		t.Fatalf("open_refused: %v, want time_unsynced", r)
	}
	l = clockLab(t, HostClock{Synced: true}, "", refuse)
	conn, err := l.reach("ok")
	if err != nil {
		t.Fatalf("a synchronised clock must open: %v", err)
	}
	conn.Close()
}

// H13 (island-mode 7 rule 1, I9, I22): elapsed boot time raises the floor on an unsynchronised clock, past the
// bundle's not_after, and the node persists it within floorEvery; T_auth starts at the bundle's issued time. A
// restart counts no time and charges nothing.
func TestHoldoverFloorFollowsBootTime(t *testing.T) {
	var boot atomic.Int64
	boot.Store(1000)
	state := filepath.Join(t.TempDir(), "state.json")
	issued := time.Now().Unix() // one kit for both starts: a kit made a second later carries another approval
	mk := func() *lab {
		return newLab(t, issued, func(id string, c *Config) {
			if id == "node-1" {
				c.Clock = func() HostClock { return HostClock{} }
				c.Boot = boot.Load
				c.StatePath = state
			}
		})
	}
	l := mk()
	n, st := l.nodes["node-1"], l.states["node-1"]
	f0 := st.Node.Floor
	v, _ := st.Node.Bundle.Wrapper.Get("not_after")
	na := int64(v.Num)
	n.locked(func(*objects.FleetState) {})
	if st.Node.Floor != f0 {
		t.Fatalf("floor moved from %d to %d with no boot time elapsed", f0, st.Node.Floor)
	}
	step := na - f0 + 3600 // past the bundle's not_after
	boot.Add(step)
	n.locked(func(*objects.FleetState) {})
	if st.Node.Floor != f0+step {
		t.Fatalf("floor %d after %d s of boot time, want %d", st.Node.Floor, step, f0+step)
	}
	p, err := loadState(state)
	if err != nil {
		t.Fatal(err)
	}
	if p.Floor != f0+step {
		t.Errorf("persisted floor %d, want %d", p.Floor, f0+step)
	}
	if v, _ = st.Node.Bundle.Wrapper.Get("issued"); p.TAuth != int64(v.Num) {
		t.Errorf("persisted t_auth %d, want the bundle's issued %d", p.TAuth, v.Num)
	}
	l2 := mk() // restart: the boot clock has not moved, nothing is charged
	if f := l2.states["node-1"].Node.Floor; f != f0+step {
		t.Errorf("floor after restart %d, want %d", f, f0+step)
	}
}
