package objects

import (
	"bytes"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Topology constants (section 4.2, 1.6).
const (
	NSTopology     = "jumpcheck-topology-v1"
	TopologyCap    = 262144
	TopologyMaxWin = 400 * 86400
)

func sortedArrayV(min, max int, by string, elem checker) checker {
	arr := arrayV(min, max, elem)
	return func(v *jcss.Value) error {
		if err := arr(v); err != nil {
			return err
		}
		return sortedBy(v, by)
	}
}

func topologySchema() schema {
	member := schema{{"node", true, idV()}, {"host_key", true, fpV()}, {"log_vkey", true, vkeyV(VkeyLog)},
		{"listen", true, setV(1, 4, targetV)}, {"egress", true, setV(1, 4, addressV)}}
	group := schema{{"id", true, idV()}, {"members", true, sortedArrayV(1, 16, "node", objV(member))}}
	return schema{
		{"serial", true, serialV()}, {"prev", false, digestV()},
		{"issued", true, timeV()}, {"not_after", true, timeV()},
		{"groups", true, sortedArrayV(1, 64, "id", objV(group))},
		// J13: the adapters that seal an existing bastion's log (section 10.9); warpgate and teleport are reserved.
		{"bastions", false, sortedArrayV(1, 16, "id", objV(schema{{"id", true, strV(jcss.DefaultStr, BastionID)},
			{"source", true, enumV("openssh")}, {"log_vkey", true, vkeyV(VkeyLog)}}))},
	}
}

// Member is one topology member.
type Member struct {
	Node, Group, HostKey string
	LogKey               *Vkey
	Listen, Egress       []string
}

// Bastion is one bastion adapter of a topology (J13).
type Bastion struct {
	ID, Source string
	LogKey     *Vkey
}

// Topology is a parsed topology payload.
type Topology struct {
	Payload  []byte
	V        *jcss.Value
	Serial   uint64
	Prev     string
	Members  []Member
	Bastions []Bastion
}

func newTopology(payload []byte, v *jcss.Value) *Topology {
	t := &Topology{Payload: payload, V: v, Serial: uint64(num(v, "serial")), Prev: str(v, "prev")}
	gs, _ := v.Get("groups")
	strs := func(m *jcss.Value, name string) []string {
		a, _ := m.Get(name)
		var out []string
		for _, e := range a.Arr {
			out = append(out, e.Str)
		}
		return out
	}
	for i := range gs.Arr {
		g := &gs.Arr[i]
		ms, _ := g.Get("members")
		for j := range ms.Arr {
			m := &ms.Arr[j]
			lk, _ := ParseVkey(str(m, "log_vkey"), VkeyLog)
			t.Members = append(t.Members, Member{Node: str(m, "node"), Group: str(g, "id"), HostKey: str(m, "host_key"),
				LogKey: lk, Listen: strs(m, "listen"), Egress: strs(m, "egress")})
		}
	}
	if bs, ok := v.Get("bastions"); ok {
		for i := range bs.Arr {
			b := &bs.Arr[i]
			lk, _ := ParseVkey(str(b, "log_vkey"), VkeyLog)
			t.Bastions = append(t.Bastions, Bastion{ID: str(b, "id"), Source: str(b, "source"), LogKey: lk})
		}
	}
	return t
}

// LogKey returns the log key the topology pins for a node or bastion log, or nil.
func (t *Topology) LogKey(log string) *Vkey {
	if m := t.Member(log); m != nil {
		return m.LogKey
	}
	for i := range t.Bastions {
		if t.Bastions[i].ID == log {
			return t.Bastions[i].LogKey
		}
	}
	return nil
}

// Member returns the member of a node, or nil.
func (t *Topology) Member(node string) *Member {
	for i := range t.Members {
		if t.Members[i].Node == node {
			return &t.Members[i]
		}
	}
	return nil
}

// ParseTopology reads a stored topology payload (state already accepted).
func ParseTopology(payload []byte) (*Topology, error) {
	v, err := payloadSteps(payload, NSTopology, TopologyCap, topologySchema())
	if err != nil {
		return nil, err
	}
	return newTopology(payload, v), nil
}

// StoredTopology returns the newest accepted topology, or nil.
func (st *FleetState) StoredTopology() (*Topology, error) {
	if len(st.Topologies) == 0 {
		return nil, nil
	}
	return ParseTopology(st.Topologies[len(st.Topologies)-1])
}

// VerifyTopology checks a topology envelope against the fleet state (section 4.2).
func VerifyTopology(st *FleetState, blob []byte) (*Topology, error) {
	env, err := envelope.Parse(blob, TopologyCap)
	if err != nil {
		return nil, err
	}
	man, err := st.Stored()
	if err != nil {
		return nil, err
	}
	if man == nil {
		return nil, reason.New(reason.ManifestChain) // no manifest, no topology keys
	}
	role := man.Role("topology")
	cls, err := envelope.Classify(env, NSTopology, role.PubKeys(), sigOpts(uvFor(role)))
	if err != nil {
		return nil, err
	}
	v, err := payloadSteps(env.Payload, NSTopology, TopologyCap, topologySchema())
	if err != nil {
		return nil, err
	}
	t := newTopology(env.Payload, v)
	if err := t.crossRules(man); err != nil {
		return nil, err
	}
	if str(v, "fleet") != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	if err := window(num(v, "issued"), num(v, "not_after"), st.Now, st.Skew, TopologyMaxWin); err != nil {
		return nil, err
	}
	stored, err := st.StoredTopology()
	if err != nil {
		return nil, err
	}
	if stored == nil {
		err = chain(t.Serial, t.Prev, t.Payload, 0, nil)
	} else {
		err = chain(t.Serial, t.Prev, t.Payload, stored.Serial, stored.Payload)
	}
	if err != nil {
		return nil, err
	}
	if err := t.sameLogKeys(st); err != nil {
		return nil, err
	}
	if countSigners(cls, role) < role.K {
		return nil, reason.New(reason.SigThreshold)
	}
	return t, nil
}

// sameLogKeys: a node's log is pinned to one key, so a member keeps the log_vkey every earlier topology of the
// chain gave it, also after it left; a re-enrolled node gets a new node id (section 4.2, red team 2026-12-12 R6).
func (t *Topology) sameLogKeys(st *FleetState) error {
	for _, p := range st.Topologies {
		old, err := ParseTopology(p)
		if err != nil {
			continue
		}
		for i := range t.Members {
			m := &t.Members[i]
			if o := old.Member(m.Node); o != nil && o.LogKey != nil && m.LogKey != nil &&
				(o.LogKey.Name != m.LogKey.Name || !bytes.Equal(o.LogKey.Raw, m.LogKey.Raw)) {
				return reason.New(reason.FieldInvalid)
			}
		}
		for _, b := range t.Bastions {
			if o := old.LogKey(b.ID); o != nil && b.LogKey != nil && (o.Name != b.LogKey.Name || !bytes.Equal(o.Raw, b.LogKey.Raw)) {
				return reason.New(reason.FieldInvalid)
			}
		}
	}
	return nil
}

// crossRules is the cross-member part of step 7 (section 4.2), in the order the section lists.
func (t *Topology) crossRules(man *Manifest) error {
	nodes := map[string]bool{}
	for _, m := range t.Members {
		if nodes[m.Node] {
			return invalid()
		}
		nodes[m.Node] = true
	}
	fps, raws := map[string]bool{}, map[string]bool{}
	for _, k := range man.SlotKeys() {
		fps[Fingerprint(k.Pub.Marshal())] = true
	}
	for _, r := range man.SlotRaws() {
		raws[string(r)] = true
	}
	for _, m := range t.Members {
		if fps[m.HostKey] || raws[string(m.LogKey.Raw)] {
			return invalid()
		}
		fps[m.HostKey], raws[string(m.LogKey.Raw)] = true, true
	}
	for _, b := range t.Bastions {
		if raws[string(b.LogKey.Raw)] || b.LogKey.Name != man.Origin+"/"+b.ID {
			return invalid()
		}
		raws[string(b.LogKey.Raw)] = true
	}
	egress := map[string]string{}
	for _, m := range t.Members {
		for _, e := range m.Egress {
			if g, ok := egress[e]; ok && g != m.Group {
				return invalid()
			}
			egress[e] = m.Group
		}
	}
	for _, m := range t.Members {
		if m.LogKey.Name != man.Origin+"/"+m.Node {
			return invalid()
		}
	}
	return nil
}

// TopologyOf parses a topology payload that was verified before (VerifyTopology), for a node's own use of the
// member lists (peer sources, listen sets). It checks nothing.
func TopologyOf(payload []byte) (*Topology, error) {
	v, err := jcss.Parse(payload, jcss.Options{MaxBytes: BundleCap})
	if err != nil {
		return nil, err
	}
	return newTopology(payload, v), nil
}
