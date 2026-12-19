package vecgen

import (
	"sort"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// approvalVectors: the policy approval of SPEC-formats 5.1 (draft 7, C-D8, red team PA-1 to PA-19), as bundle loads
// on node-1 of fleet a. base is the bundle context, pol the generator's policy.
func (g *Gen) approvalVectors(a, b *fleet, pol, base Obj, ctx string, g1, p2 []byte) {
	bk, mk := a.role["bundle"], a.role["maintainer"]
	env := func(p Obj, serial int, ap Obj) []byte {
		pb := Enc(p)
		w := Obj{"v": 1, "typ": nsBundle, "fleet": a.id, "node": "node-1", "group": "edge", "serial": serial,
			"issued": tBIssued, "not_after": tBIssued + 7*86400, "warn_after": tBIssued + 5*86400,
			"policy_hash": Digest(pb), "policy": B64(pb)}
		if ap != nil {
			w = w.merge(ap)
		}
		wb := Enc(w)
		return Envelope(wb, SSHSig(bk, nsBundle, wb, SigOpt{}))
	}
	// ap is a one-entry approval at seq over p for node-1 in edge; mod bends its own members, keys sign it.
	ap := func(seq int, p Obj, mod func(Obj) Obj, keys ...*Key) Obj {
		pb := Enc(p)
		bs := apBase(seq, pb, tBIssued)
		if mod != nil {
			bs = mod(bs)
		}
		if keys == nil {
			keys = []*Key{mk}
		}
		_, m := a.approval(bs, []Obj{apEntry("node-1", "edge", pb)}, keys...)
		return m[0]
	}
	// apE is an approval over the given entries (sorted here by node), returning node-1's members.
	apE := func(seq int, p Obj, entries ...Obj) Obj {
		sort.Slice(entries, func(i, j int) bool { return entries[i]["node"].(string) < entries[j]["node"].(string) })
		_, m := a.approval(apBase(seq, Enc(p), tBIssued), entries, mk)
		for i, e := range entries {
			if e["node"] == "node-1" {
				return m[i]
			}
		}
		return m[0]
	}
	load := func(class, slug, desc string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "bundle", Class: class, Slug: slug, Desc: desc, Context: ctx, Op: "load", Input: in,
			Reason: code, Cases: cases})
	}
	seq := func(slug, desc string, steps ...Step) {
		for i := range steps {
			steps[i].Op = "load"
		}
		g.add(&Vector{Object: "bundle", Class: "sequence", Slug: slug, Desc: desc, Context: ctx, Steps: steps,
			Cases: []string{"PA"}})
	}
	r0 := pol["rules"].([]any)[0].(Obj)
	wide := pol.with("rules", []any{r0.with("target", "10.0.3.11:22")}) // another grant
	k1 := Obj{"t": "key", "key": a.approv[0].FP()}
	c7 := Obj{"t": "cert", "ca": a.issuer.FP(), "serial": 7}
	denied := func(es ...Obj) Obj {
		l := []any{}
		for _, e := range es {
			l = append(l, e)
		}
		return pol.with("deny", l)
	}

	// One load from a fresh node: the first bundle always needs an approval.
	load("valid", "approval-first", "a first bundle with the owner's approval of its grant", env(pol, 1, ap(1, pol, nil)), "", "PA")
	load("invalid", "approval-missing-first", "a first bundle without an approval", env(pol, 1, nil), reason.ApprovalMissing, "PA")
	part := ap(1, pol, nil).with("approval_proof", nil)
	load("invalid", "approval-members-partial", "approval and its entry without approval_proof", env(pol, 1, part), reason.FieldMissing, "PA")
	load("invalid", "approval-other-grant", "an approval of another grant", env(pol, 1, ap(1, wide, nil)), reason.ApprovalMismatch, "PA")
	for _, c := range critCases() {
		load("invalid", "approval-"+c.slug, "an approval with "+c.desc, env(pol, 1, ap(1, pol, c.mod)), c.code, "W3")
	}
	n2 := apEntry("node-2", "edge", Enc(pol))
	load("valid", "approval-two-entries", "an approval over node-1 and node-2, node-1's entry and proof", env(pol, 1, apE(1, pol, apEntry("node-1", "edge", Enc(pol)), n2)), "", "PA")
	other := apE(1, pol, apEntry("node-1", "edge", Enc(pol)), n2)
	{
		// node-2's entry with node-2's proof, in node-1's bundle.
		entries := []Obj{apEntry("node-1", "edge", Enc(pol)), n2}
		_, m := a.approval(apBase(1, Enc(pol), tBIssued), entries, mk)
		load("invalid", "approval-other-node", "node-2's entry and proof in node-1's bundle", env(pol, 1, m[1]), reason.ApprovalMismatch, "PA")
		load("invalid", "approval-proof-other-index", "node-1's entry with node-2's index and proof", env(pol, 1, m[0].with("approval_index", 1, "approval_proof", m[1]["approval_proof"])), reason.ApprovalMismatch, "PA")
	}
	load("invalid", "approval-entry-edited", "node-1's entry with deny_removed added after signing", env(pol, 1, other.with("approval_entry", other["approval_entry"].(Obj).with("deny_removed", []any{k1}))), reason.ApprovalMismatch, "PA")
	_, grp := a.approval(apBase(1, Enc(pol), tBIssued), []Obj{apEntry("node-1", "core", Enc(pol))}, mk)
	load("invalid", "approval-other-group", "an approval naming node-1 in group core (a group move, PA-13)", env(pol, 1, grp[0]), reason.ApprovalMismatch, "PA")
	{
		entries := []Obj{apEntry("node-1", "edge", Enc(pol))}
		for i := 0; len(entries) < 1024; i++ {
			entries = append(entries, apEntry("n"+twoDigits(i/100)+twoDigits(i%100), "edge", Enc(pol)))
		}
		load("valid", "approval-size-1024", "node-1's entry in an approval of 1024 entries (a proof of 10 hashes)", env(pol, 1, apE(1, pol, entries...)), "", "PA")
	}
	load("invalid", "approval-signed-by-bundle-key", "an approval signed by the bundle key", env(pol, 1, ap(1, pol, nil, bk)), reason.SigKeyUnknown, "PA")
	load("invalid", "approval-signed-by-other-fleet", "an approval signed by fleet b's maintainer key", env(pol, 1, ap(1, pol, nil, b.role["maintainer"])), reason.SigKeyUnknown, "PA")
	load("invalid", "approval-fleet-other", "an approval naming fleet b, signed by this fleet's maintainer", env(pol, 1, ap(1, pol, func(o Obj) Obj { return o.with("fleet", b.id) })), reason.WrongFleet, "PA")
	load("invalid", "approval-expired-fresh-node", "a fresh node and an approval whose not_after has passed (PA-5)",
		env(pol, 1, ap(1, pol, func(o Obj) Obj { return o.with("issued", tNow-100*86400, "not_after", tNow-10*86400) })), reason.ApprovalExpired, "PA")
	load("invalid", "approval-window-91-days", "an approval with 91 days from issued to not_after",
		env(pol, 1, ap(1, pol, func(o Obj) Obj { return o.with("not_after", o["issued"].(int64)+91*86400) })), reason.LifetimeExceeded, "PA")
	load("invalid", "approval-not-after-before-issued", "an approval whose not_after is its issued",
		env(pol, 1, ap(1, pol, func(o Obj) Obj { return o.with("not_after", o["issued"]) })), reason.FieldInvalid, "PA")
	load("invalid", "approval-seq-2-without-prev", "an approval at seq 2 without prev",
		env(pol, 1, ap(2, pol, func(o Obj) Obj { return o.with("prev", nil) })), reason.FieldMissing, "PA")
	load("invalid", "approval-seq-1-with-prev", "an approval at seq 1 with prev",
		env(pol, 1, ap(1, pol, func(o Obj) Obj { return o.with("prev", Digest([]byte("approval 0"))) })), reason.FieldInvalid, "PA")
	load("invalid", "approval-manifest-unknown", "an approval naming a manifest the node does not hold",
		env(pol, 1, ap(1, pol, func(o Obj) Obj { return o.with("manifest", Obj{"serial": 9, "digest": Digest([]byte("manifest 9"))}) })), reason.ManifestMismatch, "PA")
	load("valid", "approval-manifest-older", "an approval naming manifest 1, older than the stored manifest 2",
		env(pol, 1, ap(1, pol, func(o Obj) Obj { return o.with("manifest", Obj{"serial": 1, "digest": Digest(g1)}) })), "", "PA")
	load("valid", "approval-note-commit-source", "an approval with note, commit and source",
		env(pol, 1, ap(1, pol, func(o Obj) Obj {
			return o.with("note", "Widen the PLC rule for the Tuesday maintenance window.", "commit", "0123456789abcdef0123456789abcdef01234567",
				"source", Digest([]byte("policy source")))
		})), "", "PA")
	aged := pol.with("approval_max_age_s", 86400)
	load("invalid", "approval-max-age-passed", "approval_max_age_s 86400 and an approval issued two days before now",
		env(aged, 1, ap(1, aged, nil)), reason.ApprovalExpired, "PA")
	load("valid", "approval-max-age-inside", "approval_max_age_s 7 days and an approval issued two days before now",
		env(pol.with("approval_max_age_s", 7*86400), 1, ap(1, pol.with("approval_max_age_s", 7*86400), nil)), "", "PA")

	// Deny is a set sorted by identity; until is not part of the identity (PA-10).
	load("invalid", "deny-unsorted", "deny with a key entry before a cert entry", env(denied(k1, c7), 1, ap(1, denied(k1, c7), nil)), reason.FieldInvalid, "PA")
	dup := denied(k1, k1.with("until", tNow+86400))
	load("invalid", "deny-identity-twice", "deny with one key twice, once with an until", env(dup, 1, ap(1, dup, nil)), reason.FieldInvalid, "PA")
	extra := denied(k1.with("ca", a.issuer.FP()))
	load("invalid", "deny-key-with-ca", "a key deny entry that also carries ca", env(extra, 1, ap(1, extra, nil)), reason.FieldInvalid, "PA")
	load("invalid", "approval-deny-removed-until", "an approval entry whose deny_removed carries until",
		env(pol, 1, func() Obj {
			_, m := a.approval(apBase(1, Enc(pol), tBIssued), []Obj{apEntry("node-1", "edge", Enc(pol), k1.with("until", tNow))}, mk)
			return m[0]
		}()), reason.FieldInvalid, "PA")

	// Sequences: the ratchet across loads.
	seq("approval-resign-without", "serial 1 with approval seq 1, then serial 2 with the same policy and no approval",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(pol, 2, nil)})
	seq("approval-carried-again", "serial 1 with approval seq 1, then serial 2 carrying the same approval",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(pol, 2, ap(1, pol, nil))})
	seq("approval-deny-grown-without", "a deny entry added without an approval (a revocation does not wait)",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(denied(k1), 2, nil)})
	seq("approval-deny-shrunk-without", "a deny entry dropped without an approval",
		Step{Input: env(denied(k1), 1, ap(1, denied(k1), nil))}, Step{Input: env(pol, 2, nil), Reason: reason.ApprovalMissing})
	seq("approval-pa1-unrevoke", "PA-1: deny grown by the bundle key, then dropped again without an approval",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(denied(k1), 2, nil)},
		Step{Input: env(pol, 3, nil), Reason: reason.ApprovalMissing})
	seq("approval-pa2-equal-seq-after-revocation", "PA-2: approval seq 1, a revocation, then the seq 1 approval again with the entry dropped",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(denied(k1), 2, ap(1, pol, nil))},
		Step{Input: env(pol, 3, ap(1, pol, nil)), Reason: reason.ApprovalStale})
	seq("approval-grant-changed-without", "a rule changed without an approval",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(wide, 2, nil), Reason: reason.ApprovalMissing})
	seq("approval-grant-changed-with", "a rule changed with approval seq 2 of the new grant",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(wide, 2, ap(2, wide, nil))})
	seq("approval-seq-lower", "approval seq 2, then a changed grant under approval seq 1",
		Step{Input: env(pol, 1, ap(2, pol, nil))}, Step{Input: env(wide, 2, ap(1, wide, nil)), Reason: reason.ApprovalStale})
	seq("approval-seq-equal-other", "approval seq 2, then a changed grant under another approval at seq 2",
		Step{Input: env(pol, 1, ap(2, pol, nil))}, Step{Input: env(wide, 2, ap(2, wide, nil)), Reason: reason.ApprovalStale})
	seq("approval-pa3-superseded", "PA-3: seq 3 re-approves the grant in force (cancelling seq 2), then seq 2's wider grant",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(pol, 2, ap(3, pol, nil))},
		Step{Input: env(wide, 3, ap(2, wide, nil)), Reason: reason.ApprovalStale})
	seq("approval-unneeded-mismatch", "an unchanged grant carrying a newer approval of another grant",
		Step{Input: env(pol, 1, ap(1, pol, nil))}, Step{Input: env(pol, 2, ap(2, wide, nil)), Reason: reason.ApprovalMismatch})
	rm := func(seq int, p Obj, removed ...any) Obj {
		_, m := a.approval(apBase(seq, Enc(p), tBIssued), []Obj{apEntry("node-1", "edge", Enc(p), removed...)}, mk)
		return m[0]
	}
	seq("approval-deny-removed", "a deny entry dropped under an approval that names it in deny_removed",
		Step{Input: env(denied(k1), 1, ap(1, denied(k1), nil))}, Step{Input: env(pol, 2, rm(2, pol, k1))})
	seq("approval-deny-removed-other", "a deny entry dropped under an approval that names another one",
		Step{Input: env(denied(c7, k1), 1, ap(1, denied(c7, k1), nil))}, Step{Input: env(denied(k1), 2, rm(2, denied(k1), k1)), Reason: reason.ApprovalMismatch})
	seq("approval-deny-expired-drops", "a deny entry past until + skew_s dropped without an approval (PA-12)",
		Step{Input: env(denied(k1.with("until", tNow-3600)), 1, ap(1, denied(k1.with("until", tNow-3600)), nil))},
		Step{Input: env(pol, 2, nil)})
	seq("approval-deny-until-shortened", "a deny entry without until given one in the past, without an approval",
		Step{Input: env(denied(k1), 1, ap(1, denied(k1), nil))},
		Step{Input: env(denied(k1.with("until", tNow-3600)), 2, nil), Reason: reason.ApprovalMissing})
	seq("approval-deny-until-later", "a deny entry's until moved later, without an approval",
		Step{Input: env(denied(k1.with("until", tNow+86400)), 1, ap(1, denied(k1.with("until", tNow+86400)), nil))},
		Step{Input: env(denied(k1.with("until", tNow+2*86400)), 2, nil)})

	// The label binding (PA-6): an acceptance must match the policy's peers entry for its label.
	gb := Enc(b.manifest(1, "", tG1Issued, tG1After))
	acc := Obj{"v": 1, "typ": nsAcceptance, "fleet": a.id, "serial": 1, "withdrawn": false, "peer": b.id,
		"peer_genesis": Digest(gb), "label": "partner-b",
		"peer_cas":       []any{Obj{"ca": b.issuer.Line(), "refresh_after": tNow + 30*86400}},
		"peer_enrolment": roleObj(1, b.role["enrolment"]), "peer_egress": []string{"10.20.0.1"},
		"principals": []string{"bob"}, "entry_nodes": []string{"node-1"}, "rules": []string{"ssh-plc"},
		"cert_ttl_max_s": 3600, "not_before": tNow - 86400, "not_after": tNow + 60*86400}
	accB64 := func(x Obj) string {
		p := Enc(x)
		return B64(Envelope(p, SSHSig(a.role["federation"], nsAcceptance, p, SigOpt{})))
	}
	bound := withAccs(pol, accB64(acc))
	peer0 := bound["peers"].([]any)[0].(Obj)
	load("valid", "acceptance-bound", "an acceptance matching the policy's peers entry", env(bound, 1, ap(1, bound, nil)), "", "PA")
	unb := bound.with("peers", nil)
	load("invalid", "acceptance-no-peers", "an acceptance and no peers member", env(unb, 1, ap(1, unb, nil)), reason.AcceptanceUnbound, "PA")
	for _, c := range []struct{ slug, desc, member string }{
		{"acceptance-rebound-peer", "the label's peers entry names another fleet", "peer"},
		{"acceptance-rebound-genesis", "the label's peers entry names another genesis", "peer_genesis"},
		{"acceptance-rebound-terms", "the label's peers entry names other terms", "terms"},
	} {
		var v any = Digest([]byte("other"))
		if c.member == "peer" {
			v = a.id
		}
		p := bound.with("peers", []any{peer0.with(c.member, v)})
		load("invalid", c.slug, c.desc, env(p, 1, ap(1, p, nil)), reason.AcceptanceUnbound, "PA")
	}
	tmpl := withAccs(pol, accB64(acc.with("templates", []any{Obj{"id": "t1", "path": []string{"edge"}, "to": Obj{"kind": "ssh", "target": "10.0.3.10:22"}}})))
	p := tmpl.with("peers", []any{tmpl["peers"].([]any)[0].(Obj).with("terms", peer0["terms"])})
	load("invalid", "acceptance-templates-added", "an acceptance that gained templates under the old peers terms", env(p, 1, ap(1, p, nil)), reason.AcceptanceUnbound, "PA")

	// The maintainer role with k 2 (PA-14): one signature of two is not enough.
	m1, m2 := g.kr.Ed("maintainer-a-k2-1", "maintainer"), g.kr.Ed("maintainer-a-k2-2", "maintainer")
	p3 := Enc(a.manifest(3, Digest(p2), tM2Issued+86400, tM2After).with("maintainer", roleObj(2, m1, m2)))
	k2ctx := "fleet-a-node-1-maintainer-k2"
	g.context(k2ctx, base.with("manifests", []string{B64(g1), B64(p2), B64(p3)}))
	pol3 := pol.with("manifest", Obj{"serial": 3, "digest": Digest(p3)})
	ap3 := func(keys ...*Key) Obj {
		_, m := a.approval(apBase(1, Enc(pol3), tBIssued), []Obj{apEntry("node-1", "edge", Enc(pol3))}, keys...)
		return m[0]
	}
	g.add(&Vector{Object: "bundle", Class: "valid", Slug: "approval-k2-two-sigs", Desc: "maintainer k 2: an approval with both signatures",
		Context: k2ctx, Op: "load", Input: env(pol3, 1, ap3(m1, m2)), Cases: []string{"PA"}})
	g.add(&Vector{Object: "bundle", Class: "invalid", Slug: "approval-k2-one-sig", Desc: "maintainer k 2: an approval with one signature",
		Context: k2ctx, Op: "load", Input: env(pol3, 1, ap3(m1)), Reason: reason.SigThreshold, Cases: []string{"PA"}})

	g.gap("bundle", "approval renewal after a maintainer rotation (needs a manifest rotation context; ceremony runbook, PA-8)",
		"approval object encoding errors are the shared envelope and JCS-S rows; no separate approval matrix")
}
