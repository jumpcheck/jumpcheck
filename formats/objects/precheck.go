package objects

import (
	"encoding/base64"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// CheckManifestPayload runs the payload steps of section 4.1 that need no signature and no state (steps 4 to 7:
// encoding, schema, the cross-member rules such as one key in two slots), and for a genesis manifest step 11's
// fleet id rule. The ceremony tools call it before anyone signs, so a payload people sign is one the node accepts.
func CheckManifestPayload(payload []byte) (*Manifest, error) {
	v, err := payloadSteps(payload, NSManifest, ManifestCap, manifestSchema())
	if err != nil {
		return nil, err
	}
	m := &Manifest{Payload: payload, V: v, Fleet: str(v, "fleet"), Serial: uint64(num(v, "serial")), Prev: str(v, "prev"),
		Roles: parseRoles(v), Origin: str(v, "log_origin")}
	if err := m.crossRules(); err != nil {
		return nil, err
	}
	if m.Serial == 1 && FleetID(m.Role("root")) != m.Fleet {
		return nil, reason.New(reason.FleetIDMismatch)
	}
	return m, nil
}

// CheckTopologyPayload runs the payload steps of section 4.2 that need no signature (steps 4 to 7) against the
// manifest the topology will be verified under.
func CheckTopologyPayload(man *Manifest, payload []byte) (*Topology, error) {
	v, err := payloadSteps(payload, NSTopology, TopologyCap, topologySchema())
	if err != nil {
		return nil, err
	}
	t := newTopology(payload, v)
	if err := t.crossRules(man); err != nil {
		return nil, err
	}
	if str(v, "fleet") != man.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	return t, nil
}

// CheckPolicy runs the policy part of a bundle load (section 5, step 7 and the reference and embedded-object checks
// of steps 10 and 11) on policy bytes for one node, without a wrapper or a signature. The compiler calls it on every
// policy it writes, so the signer never signs a policy the node would refuse.
func CheckPolicy(st *FleetState, node string, policy []byte) error {
	man, err := st.Stored()
	if err != nil {
		return err
	}
	topo, err := st.StoredTopology()
	if err != nil {
		return err
	}
	if man == nil || topo == nil {
		return reason.New(reason.ManifestMismatch)
	}
	ps := policySchema()
	b := &Bundle{PolicyBytes: policy, Node: node}
	if b.Policy, err = steps(policy, TypPolicy, PolicyCap, append(schema{{"v", true, uintIn(1, 1)},
		{"typ", true, strV(jcss.DefaultStr, nil)}}, ps...), ps); err != nil {
		return err
	}
	if err := b.policyRules(man); err != nil {
		return err
	}
	member := topo.Member(node)
	if member == nil {
		return reason.New(reason.WrongNode)
	}
	listen, _ := b.Policy.Get("listen")
	for _, l := range listen.Arr {
		if !contains(member.Listen, l.Str) {
			return invalid() // VQ23
		}
	}
	if !refKnown(b.Policy, "manifest", st.Manifests) || !refKnown(b.Policy, "topology", st.Topologies) {
		return reason.New(reason.ManifestMismatch)
	}
	hs, _ := b.Policy.Get("holders")
	for _, e := range hs.Arr {
		raw, _ := base64.StdEncoding.DecodeString(e.Str)
		if _, err := verifyHolder(st, raw, true); err != nil {
			return err
		}
	}
	return nil
}
