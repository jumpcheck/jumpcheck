package objects

import (
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// While a time reset waits for its follow-up bundle every access is refused with reset_pending, and a synchronised
// clock does not raise the floor (section 9 effects).
func TestPendingResetRefusesOpens(t *testing.T) {
	st := &FleetState{Now: 1780000000, Skew: 60}
	st.Node.Bundle = &Bundle{}
	st.Node.Floor = 1779900000
	st.ApplyTimeReset(&TimeReset{NewFloor: 1779000000, MaxIssued: 1780003600})
	if st.Node.Floor != 1779000000 || len(st.Node.ResetNonce) != 16 {
		t.Fatalf("floor %d, nonce %d bytes", st.Node.Floor, len(st.Node.ResetNonce))
	}
	if err := Open(st, "10.0.3.10:22", true); err == nil || err.Error() != reason.ResetPending {
		t.Fatalf("open: %v", err)
	}
	if _, err := auth(st, AuthRequest{}, nil); err == nil || err.Error() != reason.ResetPending {
		t.Fatalf("auth: %v", err)
	}
	st.SetClock(true)
	if st.Node.Floor != 1779000000 {
		t.Fatalf("the clock raised the floor to %d while the reset is pending", st.Node.Floor)
	}
	st.ApplyBundle(&Bundle{Wrapper: mustParse(t, `{"issued":1779990000}`)})
	if st.Node.Reset != nil || st.Node.Floor != 1779990000 {
		t.Fatalf("after the follow-up bundle: reset %v, floor %d", st.Node.Reset, st.Node.Floor)
	}
}

func mustParse(t *testing.T, s string) *jcss.Value {
	t.Helper()
	v, err := jcss.Parse([]byte(s), jcss.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return v
}
