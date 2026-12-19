package objects

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Bundle constants (section 5, 1.6).
const (
	NSBundle     = "jumpcheck-bundle-v1"
	TypPolicy    = "jumpcheck-policy-v1"
	BundleCap    = 2232320 // draft 7: the policy's base64, the approval's base64 (102288), entry and proof, 32768 slack
	PolicyCap    = 1572864
	BundleMaxWin = 2592000
)

var (
	reSemver   = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})$`)
	reTicketID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ruleKinds  = []string{"hop", "exit", "ssh", "rdp", "winps", "netconf", "gnmi", "https", "k8s", "db", "vnc", "spice",
		"modbus"}
)

// ParseVersion reads `<major>.<minor>.<patch>`, each 0 to 65535.
func ParseVersion(s string) ([3]int, bool) {
	var out [3]int
	m := reSemver.FindStringSubmatch(s)
	if m == nil {
		return out, false
	}
	for i := range out {
		n, _ := strconv.Atoi(m[i+1])
		if n > 65535 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func versionLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// principalOrFederated is a principal or `<peer label>/<principal>`.
func principalOrFederated(s string) bool {
	if l, p, ok := strings.Cut(s, "/"); ok {
		return rePeerLabel.MatchString(l) && rePrinc.MatchString(p)
	}
	return rePrinc.MatchString(s)
}

func wrapperSchema() schema {
	return schema{
		{"node", true, idV()}, {"group", true, idV()}, {"serial", true, serialV()},
		{"issued", true, timeV()}, {"not_after", true, timeV()}, {"warn_after", true, timeV()},
		{"policy_hash", true, digestV()}, {"policy", true, b64V(PolicyCap, 0)},
		// Draft 7 (C-D8): the approval covering this node, its entry and the entry's inclusion proof; all or none.
		{"approval", false, b64V(envelope.OuterCap(ApprovalCap), 0)},
		{"approval_entry", false, objV(approvalEntrySchema())},
		{"approval_index", false, uintIn(0, ApprovalEntries-1)},
		{"approval_proof", false, arrayV(0, 10, digestV())},
	}
}

func ruleSchema() schema {
	return schema{
		{"id", true, idV()},
		{"principal", true, strV(jcss.DefaultStr, principalOrFederated)},
		{"kind", true, enumV(ruleKinds...)},
		{"target", true, strV(jcss.DefaultStr, nil)}, // by kind, in ruleRules
		{"peer_entry", false, setV(1, 4, targetV)},
		{"pred", true, setV(1, 8, strV(jcss.DefaultStr, func(s string) bool { return s == "client" || (reID.MatchString(s) && !reserved[s]) }))},
		{"approvals", true, objV(schema{{"k", true, uintIn(1, 8)}, {"types", true, setV(1, 3, enumV("fido", "keyclerk", "agent"))},
			{"min", false, func(v *jcss.Value) error {
				if v.Kind != jcss.Object {
					return invalid()
				}
				for _, m := range v.Obj {
					if m.Val.Kind != jcss.Number || m.Val.Num < 1 || m.Val.Num > 8 {
						return invalid()
					}
				}
				return nil
			}}})},
		{"ticket_ttl_max_s", false, uintIn(60, 2592000)},
		{"scope", true, enumV("view", "control")},
		{"origins", true, setV(1, 2, enumV("browser", "native"))},
		{"view_enforced", false, enumV("target", "client", "node")},
		{"name", false, strV(253, func(s string) bool { return hostName(s, 1) })},
		{"dnssec", false, enumV("secure", "not_required")},
		{"account", false, b64V(64, 0)},
	}
}

// denyV is one deny entry: exactly the identity members of its t (draft 7, PA-10), and until where allowed.
func denyV(v *jcss.Value, withUntil bool) error {
	s := schema{{"t", true, enumV("cert", "key", "ticket")}, {"ca", false, fpV()}, {"serial", false, serialV()},
		{"key", false, fpV()}, {"ticket", false, strV(jcss.DefaultStr, reTicketID.MatchString)}, {"until", false, timeV()}}
	if err := s.members(v); err != nil {
		return err
	}
	need := map[string][]string{"cert": {"ca", "serial"}, "key": {"key"}, "ticket": {"ticket"}}[str(v, "t")]
	for _, n := range need {
		if _, ok := v.Get(n); !ok {
			return reason.New(reason.FieldMissing)
		}
	}
	for _, m := range v.Obj {
		if m.Name != "t" && !contains(need, m.Name) && (m.Name != "until" || !withUntil) {
			return invalid()
		}
	}
	return nil
}

// peersV is the policy's label binding (draft 7, PA-6): per acceptance label, the peer fleet, its genesis and the
// digest of the acceptance's peer_approvers and templates.
func peersV() checker {
	return sortedArrayV(0, 8, "label", objV(schema{{"label", true, strV(jcss.DefaultStr, rePeerLabel.MatchString)},
		{"peer", true, fleetIDV()}, {"peer_genesis", true, digestV()}, {"terms", true, digestV()}}))
}

// AcceptanceTerms is the digest a policy's peers entry binds: JCS-S of the acceptance's peer_approvers and templates
// as present (absent members stay absent).
func AcceptanceTerms(acc *jcss.Value) string {
	o := jcss.Obj{}
	for _, n := range []string{"peer_approvers", "templates"} {
		if m, ok := acc.Get(n); ok {
			o[n] = m.Any()
		}
	}
	b, _ := jcss.Encode(o)
	return Digest(b)
}

func policySchema() schema {
	ref := objV(schema{{"serial", true, serialV()}, {"digest", true, digestV()}})
	return schema{
		{"fleet", false, func(*jcss.Value) error { return invalid() }}, // VQ21: scope is the wrapper's
		{"manifest", true, ref}, {"topology", true, ref},
		{"min_version", true, strV(jcss.DefaultStr, func(s string) bool { _, ok := ParseVersion(s); return ok })},
		{"listen", true, setV(1, 4, targetV)},
		{"limits", true, objV(schema{{"skew_s", true, uintIn(0, 300)}, {"path_max", true, uintIn(1, 8)},
			{"cert_ttl_max_s", true, uintIn(60, 86400)}, {"ticket_ttl_max_s", true, uintIn(60, 2592000)},
			{"channels_max", true, uintIn(1, 64)}, {"conns_per_pred_max", true, uintIn(1, 4096)}})},
		{"on_audit_full", true, enumV("close", "keep")},
		{"on_stale", true, enumV("serve", "refuse")},
		{"on_unsynced", true, enumV("serve", "refuse")},
		// H12 (T-D9): the weakest key exchange a client may use; absent is classical. pq_hybrid offers only
		// mlkem768x25519-sha256, so clients without it (OpenSSH before 9.9) cannot connect.
		{"kex_min", false, enumV("classical", "pq_hybrid")},
		// J12: the weakest worker isolation a node may run with; below it, or not split, it refuses start
		{"isolation_min", false, isolationMinV},
		// H16 (R-D2): how a previous hop is recognised at p > 0: address (absent, draft 6) or key (a signed statement,
		// plus the address of that same member where one is observed, R-D4). Required from draft 7.
		{"pred_auth", true, enumV("address", "key")}, // required from draft 7
		{"approver_set", true, setV(0, 64, idV())},
		{"rules", true, sortedArrayV(0, 1024, "id", objV(ruleSchema()))},
		{"deny", true, denySetV(0, 4096, true)}, // draft 7: a set sorted by identity
		{"peers", false, peersV()},              // draft 7: absent = no acceptance may be carried
		{"approval_max_age_s", false, uintIn(3600, 31536000)},
		{"acceptances", true, arrayV(0, 8, b64V(envelope.OuterCap(AcceptanceCap), 0))},
		{"holders", true, arrayV(0, 256, b64V(envelope.OuterCap(HolderCap), 0))},
		{"break_glass", false, objV(schema{{"max_after_s", true, uintIn(0, 604800)}, {"rules", true, setV(0, 1024, idV())},
			{"via_front", false, boolV},                // H15, P3-D1
			{"sources", false, setV(1, 8, prefixV)}})}, // draft 7 (R15): absent = any source
	}
}

// Bundle is a verified bundle.
type Bundle struct {
	Payload     []byte
	Wrapper     *jcss.Value
	PolicyBytes []byte
	Policy      *jcss.Value
	Node, Group string
	Serial      uint64
	Acceptances []*Acceptance
	Holders     []*Holder
	Approval    ApprovalState // the node's approval ratchet after this load (step 11a)
}

// BundleContext is what a node knows beyond the fleet state when it loads a bundle.
type BundleContext struct {
	Node      string        // this node
	Version   string        // the running binary
	HighWater uint64        // persisted bundle serial high-water (0: none)
	Prior     []byte        // signer, jumpcheck-verify: the predecessor bundle's envelope, for the re-sign check (nil: none)
	Approval  ApprovalState // persisted approval ratchet (Seq 0: none, the bundle needs an approval)
}

func b64(v *jcss.Value, name string) []byte {
	b, _ := base64.StdEncoding.DecodeString(str(v, name))
	return b
}

// VerifyBundle checks a bundle envelope on a node (section 5).
func VerifyBundle(st *FleetState, bc BundleContext, blob []byte) (*Bundle, error) {
	env, err := envelope.Parse(blob, BundleCap)
	if err != nil {
		return nil, err
	}
	man, err := st.Stored()
	if err != nil {
		return nil, err
	}
	topo, err := st.StoredTopology()
	if err != nil {
		return nil, err
	}
	if man == nil || topo == nil {
		return nil, reason.New(reason.ManifestMismatch)
	}
	// Step 3: the bundle role and every agent approver key (section 5: a ReliKey agent signs its own node's bundle).
	role := man.Role("bundle")
	keys := role.PubKeys()
	agents := map[string]string{} // raw key -> subject
	apps, _ := man.V.Get("approvers")
	for i := range apps.Arr {
		a := &apps.Arr[i]
		if str(a, "type") != "agent" {
			continue
		}
		if k, _ := ParseKey(str(a, "key")); k != nil {
			keys = append(keys, k.Pub)
			agents[string(k.Raw)] = str(a, "subject")
		}
	}
	cls, err := envelope.Classify(env, NSBundle, keys, sigOpts(uvFor(role)))
	if err != nil {
		return nil, err
	}
	w, err := payloadSteps(env.Payload, NSBundle, BundleCap, wrapperSchema())
	if err != nil {
		return nil, err
	}
	b := &Bundle{Payload: env.Payload, Wrapper: w, PolicyBytes: b64(w, "policy"), Node: str(w, "node"), Group: str(w, "group"),
		Serial: uint64(num(w, "serial"))}
	n := 0
	for _, m := range []string{"approval", "approval_entry", "approval_index", "approval_proof"} {
		if _, ok := w.Get(m); ok {
			n++
		}
	}
	if n != 0 && n != 4 {
		return nil, reason.New(reason.FieldMissing)
	}
	// Step 7: the policy.
	if Digest(b.PolicyBytes) != str(w, "policy_hash") {
		return nil, invalid()
	}
	ps := policySchema()
	b.Policy, err = steps(b.PolicyBytes, TypPolicy, PolicyCap, append(schema{{"v", true, uintIn(1, 1)},
		{"typ", true, strV(jcss.DefaultStr, nil)}}, ps...), ps)
	if err != nil {
		return nil, err
	}
	if err := b.policyRules(man); err != nil {
		return nil, err
	}
	member := topo.Member(b.Node)
	listen, _ := b.Policy.Get("listen")
	for _, l := range listen.Arr {
		if member == nil || !contains(member.Listen, l.Str) {
			return nil, invalid() // VQ23
		}
	}
	if str(w, "fleet") != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	// Step 8.
	if b.Node != bc.Node || member == nil || member.Group != b.Group {
		return nil, reason.New(reason.WrongNode)
	}
	// After a time reset only a bundle issued inside its bounds is applied, so one pre-signed under the same glitched
	// clock cannot raise the floor again (section 9); checked before the window, so such a bundle gets this code.
	if r := st.Node.Reset; r != nil && (num(w, "issued") < r.NewFloor || num(w, "issued") > r.MaxIssued) {
		return nil, reason.New(reason.ResetFloor)
	}
	// Step 9.
	if err := window(num(w, "issued"), num(w, "not_after"), st.Now, st.Skew, BundleMaxWin); err != nil {
		return nil, err
	}
	// Step 10.
	if bc.HighWater > 0 && b.Serial <= bc.HighWater {
		return nil, reason.New(reason.SerialRollback)
	}
	if !refKnown(b.Policy, "manifest", st.Manifests) || !refKnown(b.Policy, "topology", st.Topologies) {
		return nil, reason.New(reason.ManifestMismatch)
	}
	// Step 11: signer binding, version, embedded objects.
	bound := false
	for _, s := range cls.Signers {
		if role.Has(s) || agents[string(s)] == "node:"+bc.Node {
			bound = true
		}
	}
	if !bound {
		return nil, reason.New(reason.SigKeyBinding)
	}
	// Step 11a (draft 7, C-D8): the policy approval.
	if b.Approval, err = b.approvalStep(st, bc); err != nil {
		return nil, err
	}
	minV, _ := ParseVersion(str(b.Policy, "min_version"))
	if run, ok := ParseVersion(bc.Version); !ok || versionLess(run, minV) {
		return nil, reason.New(reason.VersionBelowMinimum)
	}
	inner := *st
	inner.Acceptances = nil
	accs, _ := b.Policy.Get("acceptances")
	for _, e := range accs.Arr {
		raw, _ := base64.StdEncoding.DecodeString(e.Str)
		a, err := VerifyAcceptance(st, raw, st.AcceptanceHW)
		if err != nil {
			return nil, err
		}
		if !b.bound(a) {
			return nil, reason.New(reason.AcceptanceUnbound)
		}
		b.Acceptances = append(b.Acceptances, a)
		inner.Acceptances = append(inner.Acceptances, a)
	}
	hs, _ := b.Policy.Get("holders")
	for _, e := range hs.Arr {
		raw, _ := base64.StdEncoding.DecodeString(e.Str)
		h, err := verifyHolder(&inner, raw, true)
		if err != nil {
			return nil, err
		}
		b.Holders = append(b.Holders, h)
	}
	if bc.Prior != nil {
		// The predecessor is verified as a bundle of this fleet and node with a lower serial: an unsigned or foreign
		// prior must not make a policy change look like a re-sign (red team CT-8).
		pw, err := signedBundle(st, man, bc.Node, bc.Prior)
		if err != nil {
			return nil, err
		}
		if uint64(num(pw, "serial")) >= b.Serial {
			return nil, reason.New(reason.SerialRollback)
		}
		if !bytes.Equal(b64(pw, "policy"), b.PolicyBytes) {
			return nil, reason.New(reason.ResignPolicyChanged)
		}
	}
	return b, nil
}

// bound reports whether the policy's peers entry for the acceptance's label names its peer, genesis and terms.
func (b *Bundle) bound(a *Acceptance) bool {
	peers, _ := b.Policy.Get("peers")
	if peers == nil {
		return false
	}
	for i := range peers.Arr {
		p := &peers.Arr[i]
		if str(p, "label") == str(a.V, "label") {
			return str(p, "peer") == a.Peer && str(p, "peer_genesis") == str(a.V, "peer_genesis") &&
				str(p, "terms") == AcceptanceTerms(a.V)
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// refKnown checks a policy's manifest or topology reference: a stored digest and not older than the newest.
func refKnown(p *jcss.Value, name string, stored [][]byte) bool {
	ref, _ := p.Get(name)
	if len(stored) == 0 {
		return false
	}
	newest := stored[len(stored)-1]
	return str(ref, "digest") == Digest(newest)
}

// policyRules are the cross-member rules of section 5, step 7, in the order of its table.
func (b *Bundle) policyRules(man *Manifest) error {
	p := b.Policy
	ids := map[string]bool{}
	apps, _ := man.V.Get("approvers")
	for i := range apps.Arr {
		ids[str(&apps.Arr[i], "id")] = true
	}
	set, _ := p.Get("approver_set")
	for _, a := range set.Arr {
		if !ids[a.Str] {
			return invalid()
		}
	}
	limits, _ := p.Get("limits")
	ttlMax := num(limits, "ticket_ttl_max_s")
	rules, _ := p.Get("rules")
	ruleIDs := map[string]bool{} // id -> the rule may be a break-glass rule (one node only: not hop, not exit; N7)
	for i := range rules.Arr {
		r := &rules.Arr[i]
		ruleIDs[str(r, "id")] = str(r, "kind") != "hop" && str(r, "kind") != "exit"
		if err := ruleRules(r, ttlMax); err != nil {
			return err
		}
	}
	for i := range rules.Arr {
		if err := ruleTarget(&rules.Arr[i]); err != nil {
			return err
		}
	}
	if bg, ok := p.Get("break_glass"); ok {
		rs, _ := bg.Get("rules")
		for _, r := range rs.Arr {
			if !ruleIDs[r.Str] {
				return invalid()
			}
		}
	}
	return nil
}

// ruleRules: approvals.min, view_enforced, browser for a federated principal, the rule's ticket TTL, peer_entry.
func ruleRules(r *jcss.Value, ttlMax int64) error {
	ap, _ := r.Get("approvals")
	k := num(ap, "k")
	if min, ok := ap.Get("min"); ok {
		types, _ := ap.Get("types")
		sum := int64(0)
		for _, m := range min.Obj {
			found := false
			for _, t := range types.Arr {
				found = found || t.Str == m.Name
			}
			if !found {
				return invalid()
			}
			sum += int64(m.Val.Num)
		}
		if sum > k {
			return invalid()
		}
	}
	if str(r, "scope") == "view" {
		ve, ok := r.Get("view_enforced")
		if !ok {
			return reason.New(reason.FieldMissing)
		}
		if ve.Str == "client" && k < 2 {
			return invalid()
		}
	}
	// P2 (operator 2026-12-07): a modbus rule is read-only and the node enforces it; only a modbus rule can say so.
	if modbus, byNode := str(r, "kind") == "modbus", str(r, "view_enforced") == "node"; modbus != byNode ||
		(modbus && str(r, "scope") != "view") {
		return invalid()
	}
	if org, _ := r.Get("origins"); strings.Contains(str(r, "principal"), "/") {
		for _, o := range org.Arr {
			if o.Str == "browser" {
				return invalid()
			}
		}
	}
	if t, ok := r.Get("ticket_ttl_max_s"); ok && int64(t.Num) > ttlMax {
		return invalid()
	}
	if _, ok := r.Get("peer_entry"); str(r, "kind") == "exit" && !ok {
		return reason.New(reason.FieldMissing)
	}
	return nil
}

// ruleTarget: a group id for hop, a fleet id for exit, otherwise a target (target_invalid).
func ruleTarget(r *jcss.Value) error {
	t := str(r, "target")
	switch str(r, "kind") {
	case "hop":
		if !reID.MatchString(t) || reserved[t] {
			return invalid()
		}
	case "exit":
		if !reFleetID.MatchString(t) {
			return invalid()
		}
	default:
		if !ParseTarget(t) {
			return targetInvalid()
		}
	}
	return nil
}

// signedBundle checks that blob is a bundle of this fleet for node, signed by the stored manifest's bundle role or by
// node's own agent approver, and returns its wrapper. It does not judge the window, the serial high-water or the
// policy: it answers "did this fleet sign this for that node", for the re-sign check and the ceremony's baseline.
func signedBundle(st *FleetState, man *Manifest, node string, blob []byte) (*jcss.Value, error) {
	env, err := envelope.Parse(blob, BundleCap)
	if err != nil {
		return nil, err
	}
	role := man.Role("bundle")
	keys := role.PubKeys()
	agents := map[string]string{}
	apps, _ := man.V.Get("approvers")
	for i := range apps.Arr {
		a := &apps.Arr[i]
		if str(a, "type") != "agent" {
			continue
		}
		if k, _ := ParseKey(str(a, "key")); k != nil {
			keys = append(keys, k.Pub)
			agents[string(k.Raw)] = str(a, "subject")
		}
	}
	cls, err := envelope.Classify(env, NSBundle, keys, sigOpts(uvFor(role)))
	if err != nil {
		return nil, err
	}
	bound := false
	for _, s := range cls.Signers {
		if role.Has(s) || agents[string(s)] == "node:"+node {
			bound = true
		}
	}
	if !bound {
		return nil, reason.New(reason.SigKeyBinding)
	}
	w, err := payloadSteps(env.Payload, NSBundle, BundleCap, wrapperSchema())
	if err != nil {
		return nil, err
	}
	if str(w, "fleet") != st.Fleet || str(w, "node") != node {
		return nil, reason.New(reason.WrongNode)
	}
	if Digest(b64(w, "policy")) != str(w, "policy_hash") {
		return nil, invalid()
	}
	return w, nil
}

// SignedPolicy returns the policy bytes and serial of a bundle this fleet signed for node (signedBundle), whatever
// its window: the ceremony compares a new compile with what the nodes were last given (red team CT-4).
func SignedPolicy(st *FleetState, node string, blob []byte) ([]byte, uint64, error) {
	man, err := st.Stored()
	if err != nil {
		return nil, 0, err
	}
	if man == nil {
		return nil, 0, reason.New(reason.ManifestMismatch)
	}
	w, err := signedBundle(st, man, node, blob)
	if err != nil {
		return nil, 0, err
	}
	return b64(w, "policy"), uint64(num(w, "serial")), nil
}
