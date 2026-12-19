package node

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// heartbeatFlags builds one heartbeat of node-1 with the given host clock and returns its time flags.
func heartbeatFlags(t *testing.T, clock func() HostClock) map[string]bool {
	t.Helper()
	state := filepath.Join(t.TempDir(), "state.json")
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-1" {
			c.Clock = clock
			c.StatePath = state
		}
	})
	log := &memLog{}
	log.grow(len(demoNode1()))
	blob, _, err := l.nodes["node-1"].Heartbeat(log, objects.Digest([]byte("test binary")))
	if err != nil {
		t.Fatal(err)
	}
	env, err := envelope.Parse(blob, objects.HeartbeatCap)
	if err != nil {
		t.Fatal(err)
	}
	v, err := jcss.Parse(env.Payload, jcss.Options{MaxBytes: objects.HeartbeatCap})
	if err != nil {
		t.Fatal(err)
	}
	fl, ok := v.Get("flags")
	if !ok {
		t.Fatal("no flags in the heartbeat")
	}
	got := map[string]bool{}
	for _, f := range fl.Arr {
		if f.Str == "time_unauthenticated" || f.Str == "time_unsynced" {
			got[f.Str] = true
		}
	}
	return got
}

// M5: the node runs no time protocol; its heartbeat says when the host clock is not synchronised, and when the
// operator has not declared the host's time source authenticated (or the clock is not synchronised, so the
// declaration does not count).
func TestHeartbeatStatesTheHostClock(t *testing.T) {
	for _, c := range []struct {
		name  string
		clock HostClock
		want  map[string]bool
	}{
		{"synchronised, authenticated", HostClock{Synced: true, Authenticated: true}, map[string]bool{}},
		{"synchronised only", HostClock{Synced: true}, map[string]bool{"time_unauthenticated": true}},
		{"not synchronised", HostClock{}, map[string]bool{"time_unauthenticated": true, "time_unsynced": true}},
	} {
		got := heartbeatFlags(t, func() HostClock { return c.clock })
		if len(got) != len(c.want) || got["time_unauthenticated"] != c.want["time_unauthenticated"] ||
			got["time_unsynced"] != c.want["time_unsynced"] {
			t.Errorf("%s: flags %v, want %v", c.name, got, c.want)
		}
	}
}
