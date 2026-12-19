package objects

import (
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// An open past the ticket's not_after + skew is refused even when the connection is still up (J1; red team
// 2026-12-07 N1: the certificate may outlive the ticket).
func TestOpenRefusedAfterTicketEnd(t *testing.T) {
	to, err := jcss.Parse([]byte(`{"target":"10.0.3.10:22"}`), jcss.Options{MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	st := &FleetState{Skew: 60}
	st.Node.Session = &Session{Path: []string{"inner"}, Pos: 0, Final: true, To: to, NotAfter: 1000}
	for _, c := range []struct {
		now  int64
		want string
	}{{1059, ""}, {1060, reason.Expired}, {5000, reason.Expired}} {
		st.Now = c.now
		if got := reason.Of(Open(st, "10.0.3.10:22", true)); got != c.want {
			t.Errorf("at %d: %q, want %q", c.now, got, c.want)
		}
	}
}
