package objects

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"sort"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Policy approval constants (section 5.1, 1.6; draft 7, C-D8).
const (
	NSApproval      = "jumpcheck-approval-v1"
	ApprovalCap     = 8192
	ApprovalMaxWin  = 7776000 // 90 days from issued to not_after
	ApprovalEntries = 1024    // per-node entries under one root
	DenyRemovedMax  = 64      // deny identities one entry may remove
)

var reCommit = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// grantCut are the policy members outside the grant: other roles sign them (manifest, topology, holders,
// acceptances) or the deny rule covers them (deny).
var grantCut = []string{"acceptances", "deny", "holders", "manifest", "topology"}

func approvalSchema() schema {
	ref := objV(schema{{"serial", true, serialV()}, {"digest", true, digestV()}})
	return schema{
		{"seq", true, serialV()}, {"prev", false, digestV()},
		{"issued", true, timeV()}, {"not_after", true, timeV()},
		{"manifest", true, ref},
		{"root", true, digestV()}, {"size", true, uintIn(1, ApprovalEntries)},
		{"source", false, digestV()}, {"commit", false, strV(64, reCommit.MatchString)}, {"note", false, strV(512, nil)},
	}
}

// approvalEntrySchema is one leaf of the approval's tree: what the owner approved for one node.
func approvalEntrySchema() schema {
	return schema{{"node", true, idV()}, {"group", true, idV()}, {"grant", true, digestV()},
		{"deny_removed", true, denySetV(0, DenyRemovedMax, false)}}
}

// denySetV is the policy's deny set (and an entry's deny_removed): sorted by identity, each identity once
// (field_invalid otherwise). withUntil says whether an element may carry until.
func denySetV(min, max int, withUntil bool) checker {
	return func(v *jcss.Value) error {
		if err := arrayV(min, max, func(e *jcss.Value) error { return denyV(e, withUntil) })(v); err != nil {
			return err
		}
		for i := 1; i < len(v.Arr); i++ {
			if bytes.Compare(DenyIdentity(&v.Arr[i-1]), DenyIdentity(&v.Arr[i])) >= 0 {
				return invalid()
			}
		}
		return nil
	}
}

// DenyIdentity is what a deny entry revokes: its JCS-S bytes without until (section 5, draft 7 PA-10).
func DenyIdentity(e *jcss.Value) []byte {
	o := jcss.Obj{}
	for i := range e.Obj {
		if e.Obj[i].Name != "until" {
			o[e.Obj[i].Name] = e.Obj[i].Val.Any()
		}
	}
	b, _ := jcss.Encode(o)
	return b
}

// Grant is the digest of what a policy grants: its bytes with the members of grantCut taken out. The policy is
// JCS-S, so this is the JCS-S encoding of the remaining members (section 5.1).
func Grant(policy *jcss.Value) string {
	o := jcss.Obj{}
	for i := range policy.Obj {
		if !contains(grantCut, policy.Obj[i].Name) {
			o[policy.Obj[i].Name] = policy.Obj[i].Val.Any()
		}
	}
	b, _ := jcss.Encode(o)
	return Digest(b)
}

// ApprovalState is the node's persisted approval ratchet (section 5.1): the newest approval applied, the grant it
// approved, and the deny entries of the last bundle applied. Seq 0 is no state: the next bundle needs an approval.
type ApprovalState struct {
	Seq    uint64
	Digest string // digest of that approval's payload
	Grant  string
	Issued int64    // that approval's issued, for approval_max_age_s
	DenyHW [][]byte // JCS-S of each deny entry of the last applied bundle, until included
}

// Approval is a verified approval with the entry the bundle carried for its node.
type Approval struct {
	Payload  []byte
	V        *jcss.Value
	Seq      uint64
	Issued   int64
	NotAfter int64
	Entry    *jcss.Value
}

// VerifyApproval checks an approval envelope against the fleet state (section 5.1): the maintainer role of the
// stored manifest, its own members, the fleet and the manifest it names. It does not judge the node's ratchet.
func VerifyApproval(st *FleetState, blob []byte) (*Approval, error) {
	env, err := envelope.Parse(blob, ApprovalCap)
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
	role := man.Role("maintainer")
	cls, err := envelope.Classify(env, NSApproval, role.PubKeys(), sigOpts(uvFor(role)))
	if err != nil {
		return nil, err
	}
	v, err := payloadSteps(env.Payload, NSApproval, ApprovalCap, approvalSchema())
	if err != nil {
		return nil, err
	}
	a := &Approval{Payload: env.Payload, V: v, Seq: uint64(num(v, "seq")), Issued: num(v, "issued"), NotAfter: num(v, "not_after")}
	if _, ok := v.Get("prev"); ok != (a.Seq > 1) {
		if ok {
			return nil, invalid()
		}
		return nil, reason.New(reason.FieldMissing)
	}
	if a.NotAfter <= a.Issued {
		return nil, invalid()
	}
	if a.NotAfter-a.Issued > ApprovalMaxWin {
		return nil, reason.New(reason.LifetimeExceeded)
	}
	if str(v, "fleet") != st.Fleet {
		return nil, reason.New(reason.WrongFleet)
	}
	if countSigners(cls, role) < role.K {
		return nil, reason.New(reason.SigThreshold)
	}
	ref, _ := v.Get("manifest")
	known := false
	for _, m := range st.Manifests {
		known = known || Digest(m) == str(ref, "digest")
	}
	if !known {
		return nil, reason.New(reason.ManifestMismatch)
	}
	return a, nil
}

// entryLeaf is the leaf an entry contributes to the approval's tree: the JCS-S bytes of the entry.
func entryLeaf(e *jcss.Value) merkle.Hash {
	b, _ := jcss.Encode(e.Any())
	return merkle.LeafHash(b)
}

// ApprovalRoot is the root over entries (sorted by node, each node once) as the approve command signs it, with each
// entry's inclusion proof as hex digests; for the generator and the approve command.
func ApprovalRoot(entries [][]byte) (string, [][]string, error) {
	leaves := make([]merkle.Hash, len(entries))
	for i, e := range entries {
		leaves[i] = merkle.LeafHash(e)
	}
	proofs := make([][]string, len(entries))
	for i := range entries {
		p, err := merkle.InclusionProof(leaves, uint64(i))
		if err != nil {
			return "", nil, err
		}
		for _, h := range p {
			proofs[i] = append(proofs[i], "sha256:"+hex.EncodeToString(h[:]))
		}
	}
	r := merkle.Root(leaves)
	return "sha256:" + hex.EncodeToString(r[:]), proofs, nil
}

func digestHash(s string) (merkle.Hash, bool) {
	var h merkle.Hash
	b, err := hex.DecodeString(s[len("sha256:"):])
	if err != nil || len(b) != len(h) {
		return h, false
	}
	copy(h[:], b)
	return h, true
}

// approvalStep is step 11a (section 5): whether this bundle needs an approval, the approval's checks and the
// node's new ratchet.
func (b *Bundle) approvalStep(st *FleetState, bc BundleContext) (ApprovalState, error) {
	w, cur := b.Wrapper, bc.Approval
	now := max(st.Now, st.Node.Floor)
	grant := Grant(b.Policy)
	deny, _ := b.Policy.Get("deny")
	next := ApprovalState{Seq: cur.Seq, Digest: cur.Digest, Grant: cur.Grant, Issued: cur.Issued}
	for i := range deny.Arr {
		e, _ := jcss.Encode(deny.Arr[i].Any())
		next.DenyHW = append(next.DenyHW, e)
	}
	needs := cur.Seq == 0 || grant != cur.Grant || !b.denyCovers(cur.DenyHW, nil, now-st.Skew)
	raw, present := w.Get("approval")
	if !present {
		if needs {
			return next, reason.New(reason.ApprovalMissing)
		}
		return next, b.maxAge(next, now, st.Skew)
	}
	blob, _ := base64.StdEncoding.DecodeString(raw.Str)
	a, err := VerifyApproval(st, blob)
	if err != nil {
		return next, err
	}
	entry, _ := w.Get("approval_entry")
	root, _ := digestHash(str(a.V, "root"))
	var proof []merkle.Hash
	pr, _ := w.Get("approval_proof")
	for _, p := range pr.Arr {
		h, _ := digestHash(p.Str)
		proof = append(proof, h)
	}
	if merkle.VerifyInclusion(uint64(num(w, "approval_index")), uint64(num(a.V, "size")), entryLeaf(entry), proof, root) != nil {
		return next, reason.New(reason.ApprovalMismatch)
	}
	d := Digest(a.Payload)
	switch {
	case a.Seq < cur.Seq, a.Seq == cur.Seq && (d != cur.Digest || needs):
		return next, reason.New(reason.ApprovalStale)
	case a.Seq > cur.Seq:
		removed, _ := entry.Get("deny_removed")
		if str(entry, "node") != b.Node || str(entry, "group") != b.Group || str(entry, "grant") != grant ||
			!b.denyCovers(cur.DenyHW, removed, now-st.Skew) {
			return next, reason.New(reason.ApprovalMismatch)
		}
		if now > a.NotAfter+st.Skew {
			return next, reason.New(reason.ApprovalExpired)
		}
		next.Seq, next.Digest, next.Grant, next.Issued = a.Seq, d, grant, a.Issued
	}
	return next, b.maxAge(next, now, st.Skew)
}

// DenyDigest is the digest of the deny_hw list as one JCS-S array, as a bundle_apply record logs it.
func (a ApprovalState) DenyDigest() string {
	out := []byte{'['}
	for i, d := range a.DenyHW {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, d...)
	}
	return Digest(append(out, ']'))
}

// Reapprove runs step 11a again on a verified bundle against a persisted ratchet: a node that restarts from its
// node file judges that file's bundle against the approval state it already applied.
func (b *Bundle) Reapprove(st *FleetState, prior ApprovalState) (ApprovalState, error) {
	return b.approvalStep(st, BundleContext{Approval: prior})
}

// denyCovers reports whether the policy's deny set keeps every entry of hw: the same identity with an until no
// earlier (absent is never), unless the hw entry's until is before cutoff (now - skew_s) or removed names it.
func (b *Bundle) denyCovers(hw [][]byte, removed *jcss.Value, cutoff int64) bool {
	deny, _ := b.Policy.Get("deny")
	have := map[string]int64{} // identity -> until (0: none)
	for i := range deny.Arr {
		have[string(DenyIdentity(&deny.Arr[i]))] = num(&deny.Arr[i], "until")
	}
	gone := map[string]bool{}
	if removed != nil {
		for i := range removed.Arr {
			gone[string(DenyIdentity(&removed.Arr[i]))] = true
		}
	}
	for _, e := range hw {
		v, err := jcss.Parse(e, jcss.Options{})
		if err != nil {
			return false
		}
		id, until := DenyIdentity(v), num(v, "until")
		if gone[string(id)] || (until != 0 && until < cutoff) {
			continue
		}
		u, ok := have[string(id)]
		if !ok || (until == 0 && u != 0) || (until != 0 && u != 0 && u < until) {
			return false
		}
	}
	return true
}

// maxAge applies the policy's approval_max_age_s to the approval in force after this load.
func (b *Bundle) maxAge(s ApprovalState, now, skew int64) error {
	if m, ok := b.Policy.Get("approval_max_age_s"); ok && now > s.Issued+int64(m.Num)+skew {
		return reason.New(reason.ApprovalExpired)
	}
	return nil
}

// DenyID is a deny entry's identity as the compiler builds it: its JCS-S bytes without until.
func DenyID(o jcss.Obj) []byte {
	c := jcss.Obj{}
	for k, v := range o {
		if k != "until" {
			c[k] = v
		}
	}
	b, _ := jcss.Encode(c)
	return b
}

// SortDeny sorts deny entries by identity (section 5); for generators and the compiler.
func SortDeny(entries []jcss.Obj) {
	sort.Slice(entries, func(i, j int) bool { return bytes.Compare(DenyID(entries[i]), DenyID(entries[j])) < 0 })
}
