package node

import (
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// N8: a ticketed session also ends with the bundle (S3); a break-glass session outlives it, inside its window.
func TestSessionEnd(t *testing.T) {
	for _, c := range []struct {
		name      string
		vb        int64
		sess      objects.Session
		bundleEnd int64
		end       int64
		why       string
	}{
		{"certificate first", 100, objects.Session{NotAfter: 200}, 300, 100, "cert_expired"},
		{"ticket first", 300, objects.Session{NotAfter: 100}, 400, 160, "ticket_expired"},
		{"bundle first", 300, objects.Session{NotAfter: 250}, 200, 200, "bundle_expired"},
		{"break-glass ignores the bundle", 900, objects.Session{Break: true, BreakUntil: 700}, 200, 700,
			"break_glass_window"},
	} {
		end, why := sessionEnd(c.vb, &c.sess, 60, c.bundleEnd)
		if end != c.end || why != c.why {
			t.Errorf("%s: got %d %s, want %d %s", c.name, end, why, c.end, c.why)
		}
	}
}

// S7: a session's deadline sits on the monotonic clock. A login decided 5 s ago, whose end lay 10 s ahead then, has
// 5 s left whatever the wall clock says now: here the wall clock at the decision read one hour ahead of the current
// one, as after an operator or an attacker set it back.
func TestDeadlineIgnoresWallClockSetBack(t *testing.T) {
	wallThen := time.Now().Add(time.Hour).Unix()
	lg := &login{t0: time.Now().Add(-5 * time.Second), t0Wall: wallThen}
	left := time.Until(lg.at(wallThen + 10))
	if left < 4*time.Second || left > 6*time.Second {
		t.Fatalf("%v left, want about 5 s (a wall-clock deadline would give about 1h0m10s)", left)
	}
	// set forward instead: the session ends early, it is never extended
	wallThen = time.Now().Add(-time.Hour).Unix()
	lg = &login{t0: time.Now().Add(-5 * time.Second), t0Wall: wallThen}
	if left := time.Until(lg.at(wallThen + 10)); left > 0 {
		t.Fatalf("%v left after a clock set forward, want none", left)
	}
}
