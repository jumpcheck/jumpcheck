package objects

import (
	"regexp"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Acceptance constants (section 7, 1.6).
const (
	NSAcceptance     = "jumpcheck-acceptance-v1"
	AcceptanceCap    = 65536
	AcceptanceMaxWin = 7776000 // 90 days
)

var rePeerLabel = regexp.MustCompile(`^[a-z][a-z0-9-]{0,14}[a-z0-9]$`)

// HighWater is a persisted (serial, digest) mark of an object stream.
type HighWater struct {
	Serial uint64
	Digest string
}

func acceptanceSchema() schema {
	template := schema{{"id", true, idV()}, {"path", true, arrayV(1, 8, idV())}, {"to", true, func(v *jcss.Value) error {
		if v.Kind != jcss.Object {
			return invalid()
		}
		return nil // the members of a segment's to are checked with the ticket (section 6)
	}}}
	return schema{
		{"serial", true, serialV()}, {"withdrawn", true, boolV},
		{"peer", true, fleetIDV()}, {"peer_genesis", true, digestV()},
		{"label", true, strV(jcss.DefaultStr, rePeerLabel.MatchString)},
		{"peer_cas", true, arrayV(1, 8, objV(schema{{"ca", true, keyV}, {"refresh_after", true, timeV()}}))},
		{"peer_enrolment", true, roleV(5, 0)},
		{"peer_approvers", false, arrayV(0, 16, approverV)},
		{"peer_egress", true, setV(1, 16, addressV)},
		{"principals", true, setV(1, 512, strV(jcss.DefaultStr, rePrinc.MatchString))},
		{"entry_nodes", true, setV(1, 16, idV())},
		{"rules", true, setV(0, 512, idV())},
		{"templates", false, arrayV(0, 16, objV(template))},
		{"cert_ttl_max_s", true, uintIn(60, 86400)},
		{"not_before", true, timeV()}, {"not_after", true, timeV()},
	}
}

// Acceptance is a parsed acceptance payload.
type Acceptance struct {
	Payload   []byte
	V         *jcss.Value
	Fleet     string
	Peer      string
	Serial    uint64
	Withdrawn bool
}

// Key is the high-water key of the acceptance stream: (fleet, peer).
func (a *Acceptance) Key() string { return a.Fleet + "/" + a.Peer }

// VerifyAcceptance checks an acceptance envelope against the fleet state (section 7). The fleet state is the
// accepting fleet's; hw holds the per-(fleet, peer) high-water marks and may be nil.
func VerifyAcceptance(st *FleetState, blob []byte, hw map[string]HighWater) (*Acceptance, error) {
	env, err := envelope.Parse(blob, AcceptanceCap)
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
	role := man.Role("federation")
	if _, err := envelope.Classify(env, NSAcceptance, role.PubKeys(), sigOpts(uvFor(role))); err != nil {
		return nil, err
	}
	v, err := payloadSteps(env.Payload, NSAcceptance, AcceptanceCap, acceptanceSchema())
	if err != nil {
		return nil, err
	}
	a := &Acceptance{Payload: env.Payload, V: v, Fleet: str(v, "fleet"), Peer: str(v, "peer"), Serial: uint64(num(v, "serial"))}
	if w, _ := v.Get("withdrawn"); w != nil {
		a.Withdrawn = w.Bool
	}
	if a.Peer == a.Fleet { // step 7 (VQ25)
		return nil, invalid()
	}
	if a.Fleet != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	if err := window(num(v, "not_before"), num(v, "not_after"), st.Now, st.Skew, AcceptanceMaxWin); err != nil {
		return nil, err
	}
	if mark, ok := hw[a.Key()]; ok {
		switch {
		case a.Serial < mark.Serial:
			return nil, reason.New(reason.SerialRollback)
		case a.Serial == mark.Serial && Digest(a.Payload) != mark.Digest:
			return nil, reason.New(reason.SerialConflict)
		}
	}
	return a, nil
}

// PeerEnrolment returns the peer's enrolment role the acceptance pins (section 18); user verification is required
// unless the role says uv false, as for the manifest's enrolment role.
func (a *Acceptance) PeerEnrolment() *Role {
	m, _ := a.V.Get("peer_enrolment")
	return parseRole(m, true)
}

// Lists reports whether a set member of the acceptance holds s.
func (a *Acceptance) Lists(member, s string) bool {
	m, _ := a.V.Get(member)
	for _, e := range m.Arr {
		if e.Str == s {
			return true
		}
	}
	return false
}

// InForce returns the acceptance in force for a peer: the one carried, unless it is a tombstone.
func (st *FleetState) InForce(peer string) *Acceptance {
	for _, a := range st.Acceptances {
		if a.Peer == peer && !a.Withdrawn {
			return a
		}
	}
	return nil
}
