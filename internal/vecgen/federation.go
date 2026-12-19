package vecgen

import (
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const nsHolder = "jumpcheck-holder-v1"

// acceptance returns fleet a's minimal acceptance of fleet b with the given serial.
func (g *Gen) acceptance(serial int) Obj {
	a, b := g.fleetA, g.fleetB
	gb := Enc(b.manifest(1, "", tG1Issued, tG1After))
	return Obj{"v": 1, "typ": nsAcceptance, "fleet": a.id, "serial": serial, "withdrawn": false, "peer": b.id,
		"peer_genesis": Digest(gb), "label": "partner-b",
		"peer_cas":       []any{Obj{"ca": b.issuer.Line(), "refresh_after": tNow + 30*86400}},
		"peer_enrolment": roleObj(1, b.role["enrolment"]), "peer_egress": []string{"10.20.0.1", "[fd00:20::1]"},
		"principals": []string{"bob"}, "entry_nodes": []string{"node-1"}, "rules": []string{"ssh-plc"},
		"cert_ttl_max_s": 3600, "not_before": tNow - 86400, "not_after": tNow + 60*86400}
}

func (g *Gen) acceptanceVectors() {
	a, b := g.fleetA, g.fleetB
	fk := a.role["federation"]
	ctx := "fleet-a-m1"
	acc := g.acceptance(3)
	sign := func(p []byte, keys ...*Key) []byte {
		sigs := make([][]byte, len(keys))
		for i, k := range keys {
			sigs[i] = SSHSig(k, nsAcceptance, p, SigOpt{})
		}
		return Envelope(p, sigs...)
	}
	princ := make([]string, 513)
	for i := range princ {
		princ[i] = "user" + twoDigits(i/100) + twoDigits(i%100)
	}
	g.matrix(&objSpec{
		object: "acceptance", ns: nsAcceptance, ctx: ctx, base: acc,
		full: acc.with("peer_approvers", []any{Obj{"id": "approver-b1", "type": "fido", "subject": "bob", "key": b.approv[0].Line(), "uv": true}},
			"templates", []any{Obj{"id": "tpl-plc", "path": []string{"edge"}, "to": Obj{"kind": "ssh", "rule": "ssh-plc", "target": "10.0.3.10:22"}}}),
		signers: []*Key{fk}, otherRole: a.role["bundle"], otherFleet: []*Key{b.role["federation"]},
		payloadCap: 65536,
		arrayOver:  acc.with("principals", set(princ...)), arrayDesc: "513 principals where the cap is 512",
		setUnsorted: acc.with("principals", []string{"bob", "alice"}), setDesc: "principals out of order",
		wrongFleet: acc.with("fleet", g.newFleet("c", 3, 2).id), wrongFleetDesc: "fleet of a third fleet (not the peer), signed by this fleet's federation key",
		required: "peer_genesis", wrongType: acc.with("withdrawn", "false"),
		issued: tNow - 86400, after: tNow + 60*86400, cases: []string{"W1", "W2", "W3"},
	})
	g.question("An acceptance template is `id`, `path` (array of group id) and `to` (the object of section 6), so that " +
		"section 6.3 can require the segment's `path` and `to` to equal it exactly (amends the VQ24 default, which " +
		"had node ids and a rule id).")

	add := func(class, slug, desc string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "acceptance", Class: class, Slug: slug, Desc: desc, Context: ctx, Op: "load", Input: in, Reason: code, Cases: cases})
	}
	ok := func(slug, desc string, x Obj, cases ...string) {
		add("valid", slug, desc, sign(Enc(x), fk), "", cases...)
	}
	bad := func(slug, desc string, x Obj, code string, cases ...string) {
		add("invalid", slug, desc, sign(Enc(x), fk), code, cases...)
	}
	ok("tombstone", "withdrawn true", acc.with("withdrawn", true), "F3")
	bad("window-91-days", "not_before to not_after of 91 days", acc.with("not_after", tNow-86400+91*86400), reason.LifetimeExceeded, "F2")
	ok("window-90-days", "not_before to not_after of exactly 90 days", acc.with("not_after", tNow-86400+90*86400), "F2")
	bad("principal-pattern", "a principal bo*", acc.with("principals", []string{"bo*"}), reason.FieldInvalid, "F1")
	bad("principal-federated", "a principal with a slash", acc.with("principals", []string{"partner-b/bob"}), reason.FieldInvalid, "F1")
	bad("label-too-long", "a label of 17 characters", acc.with("label", "partner-b-abcdefg"), reason.FieldInvalid, "F1")
	bad("label-upper-case", "label Partner-b", acc.with("label", "Partner-b"), reason.FieldInvalid, "F1")
	bad("peer-is-own-fleet", "peer is the accepting fleet", acc.with("peer", a.id), reason.FieldInvalid, "F5")
	g.question("An acceptance whose `peer` is its own `fleet` is read as field_invalid; section 7 does not list it.")
	bad("cert-ttl-86401", "cert_ttl_max_s 86401", acc.with("cert_ttl_max_s", 86401), reason.FieldInvalid, "F2")
	bad("entry-node-reserved", "entry_nodes holds the reserved id ctl", acc.with("entry_nodes", []string{"ctl"}), reason.FieldInvalid, "F4")
	for _, id := range []string{"front", "link"} { // reserved from draft 7 (HD5, RTp)
		bad("entry-node-reserved-"+id, "entry_nodes holds the reserved id "+id, acc.with("entry_nodes", []string{id}), reason.FieldInvalid, "F4")
	}
	ok("peer-egress-ipv6-only", "peer_egress with an IPv6 address only", acc.with("peer_egress", []string{"[fd00:20::1]"}), "T5")
	for _, r := range []addrRef{
		{"v4-loopback", "127.0.0.1", "loopback"}, {"v6-loopback", "[::1]", "loopback"},
		{"v6-v4-mapped", "[::ffff:10.20.0.1]", "IPv4-mapped"}, {"v6-upper-case", "[FD00:20::1]", "upper case"},
		{"v6-zone-id", "[fe80::1%eth0]", "zone id"}, {"with-port", "10.20.0.1:22", "an address, not a target"},
	} {
		bad("peer-egress-"+r.slug, "peer_egress "+r.addr+" ("+r.why+")", acc.with("peer_egress", []string{r.addr}), reason.TargetInvalid, "T5")
	}
	g.question("A `peer_egress` value that breaks the address rules is given target_invalid, as for targets.")

	// Sequences: high-water per (fleet, peer).
	p3 := sign(Enc(acc), fk)
	t4 := sign(Enc(acc.with("serial", 4, "withdrawn", true)), fk)
	g.add(&Vector{Object: "acceptance", Class: "sequence", Slug: "reembedded-after-tombstone", Context: ctx, Cases: []string{"F3", "SF-8"},
		Desc: "serial 3, tombstone serial 4, then serial 3 again", Steps: []Step{
			{Op: "load", Input: p3}, {Op: "load", Input: t4}, {Op: "load", Input: p3, Reason: reason.SerialRollback}}})
	g.add(&Vector{Object: "acceptance", Class: "sequence", Slug: "same-serial-other-digest", Context: ctx, Cases: []string{"SF-8"},
		Desc: "serial 3, then serial 3 with other bytes", Steps: []Step{
			{Op: "load", Input: p3}, {Op: "load", Input: sign(Enc(acc.with("cert_ttl_max_s", 1800)), fk), Reason: reason.SerialConflict}}})
	g.add(&Vector{Object: "acceptance", Class: "sequence", Slug: "same-serial-same-bytes-restores", Context: ctx, Cases: []string{"F3"},
		Desc: "serial 3 loaded twice: the second load restores, it is not a conflict", Steps: []Step{
			{Op: "load", Input: p3}, {Op: "load", Input: p3}}})
	g.question("The tombstone sequence loads acceptances directly; section 17.4 says the third step is 'a bundle with " +
		"serial 3', which needs a bundle per step. The high-water rule is the same either way.")
}

func (g *Gen) holderVectors() {
	a, b := g.fleetA, g.fleetB
	g1 := Enc(a.manifest(1, "", tG1Issued, tG1After))
	e1, e2, e3 := g.kr.SK("enrol-a1", "enrolment", "ssh:"), g.kr.SK("enrol-a2", "enrolment", "ssh:"), g.kr.SK("enrol-a3", "enrolment", "ssh:")
	m2 := a.manifest(2, Digest(g1), tM2Issued, tM2After).with("enrolment", roleObj(2, e1, e2, e3))
	p2 := Enc(m2)
	acc := g.acceptance(1)
	accEnv := Envelope(Enc(acc), SSHSig(a.role["federation"], nsAcceptance, Enc(acc), SigOpt{}))
	ctx := "fleet-a-enrol"
	g.context(ctx, Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1), "manifests": []string{B64(g1), B64(p2)},
		"acceptances": []string{B64(accEnv)}})
	g.question("Decided 2026-12-06 (VQ28): a role object may carry `uv` (bool); for `enrolment` it defaults to true, " +
		"so enrolment sk signatures need user verification unless the manifest sets `uv` false deliberately.")
	g.question("Holder contexts carry `acceptances` (envelopes in force), from which a peer holder's `peer_enrolment` is taken.")

	uvf := byte(0x05)
	upf := byte(0x01)
	uv := SigOpt{Flags: &uvf}
	alice := g.kr.Ed("holder-a-alice", "holder")
	h := Obj{"v": 1, "typ": nsHolder, "fleet": a.id, "principal": "alice", "key_fp": alice.FP(), "kind": "native",
		"serial": 1, "enrolled": tNow - 86400, "not_after": tNow + 364*86400}
	sign := func(p []byte, o SigOpt, keys ...*Key) []byte {
		sigs := make([][]byte, len(keys))
		for i, k := range keys {
			sigs[i] = SSHSig(k, nsHolder, p, o)
		}
		return Envelope(p, sigs...)
	}
	g.matrix(&objSpec{
		object: "holder", ns: nsHolder, ctx: ctx, base: h, opt: uv,
		signers: []*Key{e1, e2}, thresholdCode: reason.SigThreshold,
		// Fleet c's enrolment key: fleet b's is pinned by the acceptance in force, so it is known at step 3 and the
		// refusal would come at step 11 (sig_threshold, as peer-holder-signed-by-local-enrolment shows).
		otherRole: a.role["bundle"], otherFleet: []*Key{g.newFleet("c", 3, 2).role["enrolment"]},
		payloadCap: 1024,
		wrongFleet: h.with("fleet", g.newFleet("c", 3, 2).id), wrongFleetDesc: "fleet of a fleet with no acceptance, signed by this fleet's enrolment keys",
		required: "key_fp", wrongType: h.with("serial", "1"),
		issued: tNow - 86400, after: tNow + 364*86400, cases: []string{"SF-2"},
	})
	g.question("A holder `fleet` names the person's home fleet, so a peer's holder is legitimate; the generic `wrong-fleet` " +
		"vector uses a fleet with no acceptance in force, which the generator reads as wrong_fleet.")

	add := func(class, slug, desc string, in []byte, code string) {
		g.add(&Vector{Object: "holder", Class: class, Slug: slug, Desc: desc, Context: ctx, Op: "load", Input: in, Reason: code, Cases: []string{"SF-2"}})
	}
	ok := func(slug, desc string, x Obj) { add("valid", slug, desc, sign(Enc(x), uv, e1, e2), "") }
	bad := func(slug, desc string, x Obj, code string) {
		add("invalid", slug, desc, sign(Enc(x), uv, e1, e2), code)
	}
	ok("passkey", "kind passkey with rp", h.with("kind", "passkey", "rp", "issuer.a.example"))
	ok("reader", "kind reader", h.with("kind", "reader", "principal", "auditor1"))
	add("valid", "signed-by-all-three", "signed by all three enrolment keys", sign(Enc(h), uv, e1, e2, e3), "")
	pk := Enc(h)
	add("invalid", "signed-k-minus-1", "signed by one enrolment key where k is 2", sign(pk, uv, e1), reason.SigThreshold)
	add("invalid", "signed-by-issuer-ca", "signed by the issuer CA", sign(pk, SigOpt{}, a.issuer), reason.SigKeyUnknown)
	add("invalid", "signed-by-approver-key", "signed by an approver key", sign(pk, SigOpt{}, a.approv[0]), reason.SigKeyUnknown)
	add("invalid", "enrolment-sig-without-uv", "enrolment sk signatures with presence but no verification", sign(pk, SigOpt{Flags: &upf}, e1, e2), reason.SigNoPresence)
	bad("passkey-without-rp", "kind passkey without rp", h.with("kind", "passkey"), reason.FieldMissing)
	bad("window-401-days", "enrolled to not_after of 401 days", h.with("not_after", tNow-86400+401*86400), reason.LifetimeExceeded)
	ok("window-400-days", "enrolled to not_after of exactly 400 days", h.with("not_after", tNow-86400+400*86400))
	bad("principal-federated", "principal in federated form", h.with("principal", "partner-b/bob"), reason.FieldInvalid)
	bad("kind-unknown", "kind token", h.with("kind", "token"), reason.FieldInvalid)

	// Peer holders: verified against the acceptance's peer_enrolment.
	bob := g.kr.Ed("holder-b-bob", "holder")
	ph := h.with("fleet", b.id, "principal", "bob", "key_fp", bob.FP())
	pp := Enc(ph)
	add("valid", "peer-holder", "fleet b's holder signed by b's enrolment key pinned in the acceptance", sign(pp, SigOpt{}, b.role["enrolment"]), "")
	add("invalid", "peer-holder-signed-by-local-enrolment", "fleet b's holder signed by fleet a's enrolment keys", sign(pp, uv, e1, e2), reason.SigThreshold)
	pc := Enc(ph.with("principal", "carol"))
	add("invalid", "peer-holder-principal-unmapped", "fleet b's holder for a principal the acceptance does not list", sign(pc, SigOpt{}, b.role["enrolment"]), reason.PeerPrincipalUnmapped)
	m2n := m2.with("enrolment", roleObj(2, e1, e2, e3).with("uv", false))
	g.context("fleet-a-enrol-no-uv", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1),
		"manifests": []string{B64(g1), B64(Enc(m2n))}})
	g.add(&Vector{Object: "holder", Class: "valid", Slug: "enrolment-uv-false-no-uv-sig", Context: "fleet-a-enrol-no-uv", Op: "load",
		Desc: "enrolment role with uv false: signatures with presence only are accepted", Input: sign(pk, SigOpt{Flags: &upf}, e1, e2), Cases: []string{"SF-2"}})
	g.gap("holder", "holder outside its window inside a bundle, then a ticket on it (holder_unregistered; needs ticket vectors)")
}
