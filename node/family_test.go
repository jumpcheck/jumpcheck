package node

import (
	"testing"
	"time"
)

// M1: one bundle holds targets of both families; each certificate opens its own literal and not the other family's
// address of the same PLC, and node-3 records the target as the rule pins it.
func TestM1TargetsOfEitherFamily(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	for _, c := range []struct{ cert, target, other string }{
		{"ok", "10.0.3.10:22", "[fd00::310]:22"},
		{"ok6", "[fd00::310]:22", "10.0.3.10:22"},
	} {
		conn, err := l.reachTo(c.cert, c.target)
		if err != nil {
			t.Fatalf("%s to %s: %v", c.cert, c.target, err)
		}
		conn.Close()
		// node-3 writes open_ok after it accepts the channel, so the record can land just after Dial returns.
		r := l.last("node-3", "open_ok")
		for deadline := time.Now().Add(5 * time.Second); (r == nil || r["target"] != c.target) && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
			r = l.last("node-3", "open_ok")
		}
		if r == nil || r["target"] != c.target {
			t.Fatalf("%s: node-3 open_ok %v, want target %s", c.cert, r, c.target)
		}
		if _, err := l.reachTo(c.cert, c.other); err == nil {
			t.Fatalf("%s opened %s, the other family's address", c.cert, c.other)
		}
	}
}
