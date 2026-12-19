package node

import (
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// buildTime is the commit time of a release build (tools/release.py sets it with -ldflags -X); a development build
// keeps the default, the start of this format's lab era (2026-12-01).
var buildTime = "1796083200"

// BuildTime is the binary's build time: no time reset lowers the floor below it (SPEC-formats 9).
var BuildTime = func() int64 {
	t, err := strconv.ParseInt(buildTime, 10, 64)
	if err != nil {
		panic("node: build time " + buildTime + " is not a unix time")
	}
	return t
}()

// ApplyReset verifies a time reset (SPEC-formats 9), persists the lowered floor, the pending reset and a new nonce
// before it takes effect, and writes a node_event record. From then on every access is refused with reset_pending
// until a bundle issued inside the reset's bounds is applied. Without a state file a reset is refused: the next
// start would forget it.
func (n *Node) ApplyReset(blob []byte) error {
	var rec jcss.Obj
	var err error
	n.locked(func(st *objects.FleetState) {
		var r *objects.TimeReset
		if r, err = objects.VerifyTimeReset(st, blob); err != nil {
			return
		}
		if n.state == nil {
			err = reason.New("state_write")
			return
		}
		prevF, prevR, prevN := n.state.Floor, n.state.Reset, n.state.ResetNonce
		oldFloor := st.Node.Floor
		nonce := objects.NewResetNonce()
		n.state.Floor, n.state.ResetNonce = r.NewFloor, nonce
		n.state.Reset = &objects.PendingReset{NewFloor: r.NewFloor, MaxIssued: r.MaxIssued}
		if e := n.state.save(n.cfg.StatePath); e != nil {
			n.state.Floor, n.state.Reset, n.state.ResetNonce = prevF, prevR, prevN
			err = reason.New("state_write")
			return
		}
		st.ApplyTimeReset(r)
		st.Node.ResetNonce = nonce
		n.holdF, n.holdB = r.NewFloor, n.cfg.Boot() // elapsed boot time raises the floor from the new one
		rec = jcss.Obj{"v": 1, "kind": "node_event", "t": st.Now, "event": "time_reset", "detail": jcss.Obj{
			"reason": strings.ReplaceAll(r.Reason, "_", "-"), "floor_from": oldFloor, "floor_to": r.NewFloor,
			"max_issued": r.MaxIssued}}
		for lg := range n.live {
			n.recheck(st, lg)
		}
	})
	if err != nil {
		return err
	}
	n.count("time_reset")
	_ = n.record(rec)
	return nil
}

// isTimeReset reports whether a fetched object is a time reset: the sync source carries bundles and time resets,
// told apart by the payload's typ. Anything else goes to Apply, which judges it as a bundle.
func isTimeReset(blob []byte) bool {
	env, err := envelope.Parse(blob, objects.TimeResetCap)
	if err != nil {
		return false
	}
	v, err := jcss.Parse(env.Payload, jcss.Options{MaxBytes: objects.TimeResetCap})
	if err != nil {
		return false
	}
	t, ok := v.Get("typ")
	return ok && t.Str == objects.NSTimeReset
}
