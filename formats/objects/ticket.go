package objects

import (
	"regexp"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Ticket constants (section 6, 1.6).
const (
	NSTicket        = "jumpcheck-ticket-v1"
	TypContainer    = "jumpcheck-ticket-container-v1"
	TypRoute        = "jumpcheck-route-v1"
	ContainerCap    = 12288
	SegmentCap      = 1536
	RouteCap        = 1024
	maxSegmentSigs  = 8
	segmentEnvelope = 1536*4/3 + 8*800 + 256
)

// reChangeRef is a change reference (section 2, AQ1): no space and no '@'.
var reChangeRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}$`)

// fromV is `client` or an object {fleet, group}.
func fromV(v *jcss.Value) error {
	if v.Kind == jcss.String {
		if v.Str != "client" {
			return invalid()
		}
		return nil
	}
	return objV(schema{{"fleet", true, fleetIDV()}, {"group", true, idV()}})(v)
}

// toV is the final {target, rule, kind} or the non-final {fleet, group}.
func toV(v *jcss.Value) error {
	if v.Kind != jcss.Object {
		return invalid()
	}
	if _, ok := v.Get("fleet"); ok {
		return objV(schema{{"fleet", true, fleetIDV()}, {"group", true, idV()}})(v)
	}
	return objV(schema{{"target", true, targetV}, {"rule", true, idV()}, {"kind", true, enumV(ruleKinds...)}})(v)
}

func segmentSchema() schema {
	return schema{
		{"ticket_id", true, strV(jcss.DefaultStr, reTicketID.MatchString)},
		{"seg", true, uintIn(0, 1)}, {"segs", true, uintIn(1, 2)},
		{"prev", false, digestV()}, {"route", true, digestV()}, {"home", true, fleetIDV()},
		{"principal", true, strV(jcss.DefaultStr, principalOrFederated)},
		{"holder_key_fp", true, fpV()},
		{"not_before", true, timeV()}, {"not_after", true, timeV()},
		{"from", true, fromV},
		{"path", true, arrayV(1, 8, idV())},
		{"to", true, toV},
		{"scope", true, enumV("view", "control")},
		{"origin", true, enumV("native", "browser")},
		{"request_id", false, strV(jcss.DefaultStr, reTicketID.MatchString)},
		{"template", false, idV()},
		{"reason_ref", false, strV(jcss.DefaultStr, reChangeRef.MatchString)},
	}
}

// container is a parsed ticket container (step 1 of section 6.1).
type container struct {
	fleets   []string
	segments [][]byte // envelope bytes
	route    []byte
}

// parseContainer: unsigned, so the schema is fixed and strict (section 1.2); breaks are enc_invalid, caps
// size_exceeded.
func parseContainer(b []byte) (*container, error) {
	if len(b) > ContainerCap {
		return nil, reason.New(reason.SizeExceeded)
	}
	v, err := jcss.Parse(b, jcss.Options{MaxBytes: ContainerCap})
	if err != nil {
		return nil, err
	}
	bad := reason.New(reason.EncInvalid)
	c := &container{}
	seen := map[string]bool{}
	for _, m := range v.Obj {
		switch m.Name {
		case "v":
			if m.Val.Kind != jcss.Number || m.Val.Num != 1 {
				return nil, reason.New(reason.VersionUnsupported)
			}
		case "typ":
			if m.Val.Kind != jcss.String || m.Val.Str != TypContainer {
				return nil, reason.New(reason.TypeMismatch)
			}
		case "fleets", "segments":
			if m.Val.Kind != jcss.Array || len(m.Val.Arr) == 0 {
				return nil, bad
			}
			if len(m.Val.Arr) > 2 {
				return nil, reason.New(reason.SizeExceeded)
			}
			for _, e := range m.Val.Arr {
				if e.Kind != jcss.String {
					return nil, bad
				}
				if m.Name == "fleets" {
					if !reFleetID.MatchString(e.Str) || seen[e.Str] {
						return nil, bad
					}
					seen[e.Str] = true
					c.fleets = append(c.fleets, e.Str)
				} else {
					s, err := jcss.DecodeB64(e.Str, segmentEnvelope)
					if err != nil {
						return nil, err
					}
					c.segments = append(c.segments, s)
				}
			}
		case "route":
			if m.Val.Kind != jcss.String {
				return nil, bad
			}
			if c.route, err = jcss.DecodeB64(m.Val.Str, RouteCap); err != nil {
				return nil, err
			}
		default:
			return nil, bad
		}
	}
	if c.fleets == nil || c.segments == nil || c.route == nil || len(c.fleets) != len(c.segments) {
		return nil, bad
	}
	return c, nil
}

// Segment is this node's verified segment.
type Segment struct {
	V         *jcss.Value
	Payload   []byte
	Index     int
	TicketID  string
	Principal string
	HolderFP  string
	Path      []string
	To        *jcss.Value
	Template  string
	cls       *envelope.Classified
}

// approverKeys collects the keys of step 2: the approver_set of the bundle and the peer approvers of every acceptance
// in force (templates), each with its uv rule.
type approverKey struct {
	id, typ, subject string
	key              *Key
	uv               bool
	peer             string // the acceptance's peer, "" for local approvers
}

func approverKeys(man *Manifest, b *Bundle) []approverKey {
	var out []approverKey
	inSet := map[string]bool{}
	set, _ := b.Policy.Get("approver_set")
	for _, a := range set.Arr {
		inSet[a.Str] = true
	}
	add := func(list *jcss.Value, peer string, filter bool) {
		for i := range list.Arr {
			a := &list.Arr[i]
			if filter && !inSet[str(a, "id")] {
				continue
			}
			k, _ := ParseKey(str(a, "key"))
			uv, _ := a.Get("uv")
			ak := approverKey{id: str(a, "id"), typ: str(a, "type"), subject: str(a, "subject"), key: k, peer: peer}
			if uv != nil {
				ak.uv = uv.Bool
			}
			out = append(out, ak)
		}
	}
	apps, _ := man.V.Get("approvers")
	add(apps, "", true)
	for _, acc := range b.Acceptances {
		if pa, ok := acc.V.Get("peer_approvers"); ok && !acc.Withdrawn {
			add(pa, acc.Peer, false)
		}
	}
	return out
}

// verifySegment runs steps 1 to 4 of section 6.1 on this fleet's segment.
func verifySegment(st *FleetState, man *Manifest, b *Bundle, cdata []byte) (*Segment, *container, error) {
	c, err := parseContainer(cdata)
	if err != nil {
		return nil, nil, err
	}
	idx := -1
	for i, f := range c.fleets {
		if f == st.Fleet {
			idx = i
		}
	}
	if idx < 0 {
		return nil, nil, reason.New(reason.TicketSegmentMissing)
	}
	// Step 2: section 1.4 steps 2 to 9.
	env, err := envelope.Parse(c.segments[idx], SegmentCap)
	if err != nil {
		return nil, nil, err
	}
	if len(env.Entries) > maxSegmentSigs {
		return nil, nil, reason.New(reason.SizeExceeded)
	}
	aks := approverKeys(man, b)
	var keys []ssh.PublicKey
	for _, a := range aks {
		if a.key != nil {
			keys = append(keys, a.key.Pub)
		}
	}
	uv := func(k ssh.PublicKey) bool {
		raw, _ := sshsig.RawKey(k)
		for _, a := range aks {
			if a.key != nil && a.uv && string(a.key.Raw) == string(raw) {
				return true
			}
		}
		return false
	}
	cls, err := envelope.Classify(env, NSTicket, keys, sigOpts(uv))
	if err != nil {
		return nil, nil, err
	}
	v, err := payloadSteps(env.Payload, NSTicket, SegmentCap, segmentSchema())
	if err != nil {
		return nil, nil, err
	}
	s := &Segment{V: v, Payload: env.Payload, Index: idx, TicketID: str(v, "ticket_id"), Principal: str(v, "principal"),
		HolderFP: str(v, "holder_key_fp"), Template: str(v, "template"), cls: cls}
	path, _ := v.Get("path")
	seenG := map[string]bool{}
	for _, g := range path.Arr {
		if seenG[g.Str] {
			return nil, nil, invalid() // no group twice (T4, T6)
		}
		seenG[g.Str] = true
		s.Path = append(s.Path, g.Str)
	}
	s.To, _ = v.Get("to")
	if str(v, "origin") == "browser" {
		if num(v, "segs") != 1 {
			return nil, nil, invalid()
		}
		if _, ok := v.Get("request_id"); !ok {
			return nil, nil, reason.New(reason.FieldMissing)
		}
	}
	if str(v, "fleet") != st.Fleet {
		return nil, nil, reason.New(reason.WrongFleet)
	}
	limits, _ := b.Policy.Get("limits")
	if err := window(num(v, "not_before"), num(v, "not_after"), st.Now, st.Skew, num(limits, "ticket_ttl_max_s")); err != nil {
		return nil, nil, err
	}
	// Step 3: chain.
	chainErr := reason.New(reason.TicketChain)
	seg, segs := int(num(v, "seg")), int(num(v, "segs"))
	_, hasPrev := v.Get("prev")
	from, _ := v.Get("from")
	final := seg == segs-1
	_, toIsFleet := s.To.Get("fleet")
	if segs != len(c.segments) || seg != idx || final == toIsFleet {
		return nil, nil, chainErr
	}
	if seg == 0 {
		if hasPrev || str(v, "home") != st.Fleet || from.Kind != jcss.String {
			return nil, nil, chainErr
		}
	} else {
		e0, err := envelope.Parse(c.segments[0], SegmentCap)
		if err != nil || str(v, "prev") != Digest(e0.Payload) || str(v, "home") != c.fleets[0] ||
			from.Kind != jcss.Object || str(from, "fleet") != c.fleets[0] {
			return nil, nil, chainErr
		}
	}
	// Step 4: route.
	if Digest(c.route) != str(v, "route") {
		return nil, nil, chainErr
	}
	rv, err := jcss.Parse(c.route, jcss.Options{MaxBytes: RouteCap})
	if err != nil || str(rv, "typ") != TypRoute || num(rv, "v") != 1 {
		return nil, nil, chainErr
	}
	hops, _ := rv.Get("hops")
	if hops == nil || hops.Kind != jcss.Array || len(hops.Arr) != segs {
		return nil, nil, chainErr
	}
	for j := range hops.Arr {
		if str(&hops.Arr[j], "fleet") != c.fleets[j] {
			return nil, nil, chainErr
		}
	}
	h := &hops.Arr[idx]
	hp, _ := h.Get("path")
	ht, _ := h.Get("to")
	if !jsonEqual(hp, path) || !jsonEqual(ht, s.To) {
		return nil, nil, chainErr
	}
	return s, c, nil
}

// jsonEqual compares two parsed values member by member.
func jsonEqual(a, b *jcss.Value) bool {
	if a == nil || b == nil || a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case jcss.String:
		return a.Str == b.Str
	case jcss.Number:
		return a.Num == b.Num
	case jcss.Bool:
		return a.Bool == b.Bool
	case jcss.Array:
		if len(a.Arr) != len(b.Arr) {
			return false
		}
		for i := range a.Arr {
			if !jsonEqual(&a.Arr[i], &b.Arr[i]) {
				return false
			}
		}
		return true
	case jcss.Object:
		if len(a.Obj) != len(b.Obj) {
			return false
		}
		for i := range a.Obj {
			if a.Obj[i].Name != b.Obj[i].Name || !jsonEqual(&a.Obj[i].Val, &b.Obj[i].Val) {
				return false
			}
		}
		return true
	}
	return false
}
