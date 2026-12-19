package objects

import (
	"crypto/rand"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Time reset constants (section 9).
const (
	NSTimeReset     = "jumpcheck-timereset-v1"
	TimeResetCap    = 2048
	TimeResetEnvCap = 8192
)

// PendingReset is an applied time reset waiting for its follow-up bundle (section 9 effects).
type PendingReset struct {
	NewFloor  int64 `json:"new_floor"`
	MaxIssued int64 `json:"max_issued"`
}

// TimeReset is a verified time reset.
type TimeReset struct {
	Payload             []byte
	V                   *jcss.Value
	NewFloor, MaxIssued int64
	Reason              string
}

func timeResetSchema() schema {
	return schema{
		{"node", true, idV()},
		{"nonce", true, b64V(16, 16)},
		{"bundle", true, objV(schema{{"serial", true, serialV()}, {"digest", true, digestV()}})},
		{"new_floor", true, timeV()},
		{"max_issued", true, timeV()},
		{"reason", true, enumV("clock_glitch", "signer_clock", "restore")},
		{"issued", true, timeV()},
	}
}

// VerifyTimeReset runs the node's checks of section 9 in its order: wrong_node, reset_nonce, manifest_mismatch,
// reset_floor, sig_threshold. No time checks apply to the object: the node's clock is the thing in doubt. It
// changes no state; ApplyTimeReset does.
func VerifyTimeReset(st *FleetState, blob []byte) (*TimeReset, error) {
	if len(blob) > TimeResetEnvCap {
		return nil, reason.New(reason.SizeExceeded)
	}
	env, err := envelope.Parse(blob, TimeResetCap)
	if err != nil {
		return nil, err
	}
	man, err := st.Stored()
	if err != nil {
		return nil, err
	}
	if man == nil {
		return nil, reason.New(reason.ManifestChain)
	}
	role := man.Role("timereset")
	cls, err := envelope.Classify(env, NSTimeReset, role.PubKeys(), sigOpts(uvFor(role)))
	if err != nil {
		return nil, err
	}
	v, err := payloadSteps(env.Payload, NSTimeReset, TimeResetCap, timeResetSchema())
	if err != nil {
		return nil, err
	}
	if str(v, "fleet") != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	if str(v, "node") != st.Bundle.Node {
		return nil, reason.New(reason.WrongNode)
	}
	if len(st.Node.ResetNonce) != 16 || string(b64(v, "nonce")) != string(st.Node.ResetNonce) {
		return nil, reason.New(reason.ResetNonce)
	}
	bv, _ := v.Get("bundle")
	b := st.Node.Bundle
	if b == nil || uint64(num(bv, "serial")) != st.Bundle.HighWater || str(bv, "digest") != Digest(b.Payload) {
		return nil, reason.New(reason.ManifestMismatch)
	}
	nf, mi := num(v, "new_floor"), num(v, "max_issued")
	if nf < st.Node.BuildTime || nf >= st.Node.Floor || mi < nf {
		return nil, reason.New(reason.ResetFloor)
	}
	if countSigners(cls, role) < role.K {
		return nil, reason.New(reason.SigThreshold)
	}
	return &TimeReset{Payload: env.Payload, V: v, NewFloor: nf, MaxIssued: mi, Reason: str(v, "reason")}, nil
}

// ApplyTimeReset applies a verified reset: F = new_floor, the nonce is replaced, and opens stay refused
// (reset_pending) until a bundle with a higher serial and new_floor <= issued <= max_issued is applied. The caller
// writes the node_event leaf and persists the state before it answers.
func (st *FleetState) ApplyTimeReset(r *TimeReset) {
	st.Node.Floor = r.NewFloor
	st.Node.Reset = &PendingReset{NewFloor: r.NewFloor, MaxIssued: r.MaxIssued}
	st.Node.ResetNonce = NewResetNonce()
}

// NewResetNonce returns 16 fresh random bytes for the heartbeat's reset_nonce.
func NewResetNonce() []byte {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
