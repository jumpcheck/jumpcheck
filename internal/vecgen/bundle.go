package vecgen

import (
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const (
	nsBundle     = "jumpcheck-bundle-v1"
	nsAcceptance = "jumpcheck-acceptance-v1"
	tBIssued     = tNow - 86400
)

func rule(id, principal, kind, target string) Obj {
	return Obj{"id": id, "principal": principal, "kind": kind, "target": target, "pred": []string{"client"},
		"approvals": Obj{"k": 1, "types": []string{"fido"}}, "scope": "control", "origins": []string{"native"}}
}

func (g *Gen) bundleVectors() {
	a, b := g.fleetA, g.fleetB
	g1 := Enc(a.manifest(1, "", tG1Issued, tG1After))
	gb := Enc(b.manifest(1, "", tG1Issued, tG1After))
	ag1, ag2 := g.kr.Ed("agent-a-node-1", "agent"), g.kr.Ed("agent-a-node-2", "agent")
	m2 := a.manifest(2, Digest(g1), tM2Issued, tM2After).with("approvers", []any{
		Obj{"id": "agent-node-1", "type": "agent", "subject": "node:node-1", "key": ag1.Line(), "uv": false},
		Obj{"id": "agent-node-2", "type": "agent", "subject": "node:node-2", "key": ag2.Line(), "uv": false},
		Obj{"id": "approver-a1", "type": "fido", "subject": "alice", "key": a.approv[0].Line(), "uv": true},
	})
	p2 := Enc(m2)
	ns := g.nodes(a)
	t1 := Enc(topology(a, ns, 1, "", tG1Issued+86400, tG1Issued+86400+365*86400))
	base := Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1), "manifests": []string{B64(g1), B64(p2)},
		"topologies": []string{B64(t1)}, "node": "node-1", "version": "1.1.0"}
	ctx := "fleet-a-node-1"
	g.context(ctx, base.clone())
	g.context("fleet-a-node-1-hw5", base.with("bundle_high_water", 5))
	g.question("Bundle contexts add `node` (this node), `version` (the running binary) and `bundle_high_water` (the " +
		"persisted serial); `topologies` is the pinned topology chain, oldest first.")

	pol := Obj{"v": 1, "typ": "jumpcheck-policy-v1",
		"manifest": Obj{"serial": 2, "digest": Digest(p2)}, "topology": Obj{"serial": 1, "digest": Digest(t1)},
		"min_version": "1.0.0", "listen": ns[0].listen,
		"limits":        Obj{"skew_s": 60, "path_max": 4, "cert_ttl_max_s": 3600, "ticket_ttl_max_s": 86400, "channels_max": 16, "conns_per_pred_max": 64},
		"on_audit_full": "close", "on_stale": "serve", "on_unsynced": "serve", "pred_auth": "address",
		"approver_set": []string{"approver-a1"},
		"rules":        []any{rule("ssh-plc", "alice", "ssh", "10.0.3.10:22")},
		"deny":         []any{}, "acceptances": []any{}, "holders": []any{}}
	wrapRaw := func(pb []byte, serial int, issued int64) Obj {
		return Obj{"v": 1, "typ": nsBundle, "fleet": a.id, "node": "node-1", "group": "edge", "serial": serial,
			"issued": issued, "not_after": issued + 7*86400, "warn_after": issued + 5*86400,
			"policy_hash": Digest(pb), "policy": B64(pb)}.merge(a.approved("node-1", "edge", pb, serial, issued))
	}
	wrap := func(p Obj) Obj { return wrapRaw(Enc(p), 1, tBIssued) }
	w := wrap(pol)
	bk := a.role["bundle"]
	sign := func(p []byte, keys ...*Key) []byte {
		sigs := make([][]byte, len(keys))
		for i, k := range keys {
			sigs[i] = SSHSig(k, nsBundle, p, SigOpt{})
		}
		return Envelope(p, sigs...)
	}
	withRule := func(r Obj) Obj { return wrap(pol.with("rules", []any{r})) }
	r0 := pol["rules"].([]any)[0].(Obj)

	// Generic matrix.
	many := make([]any, 1025)
	for i := range many {
		many[i] = rule("r"+twoDigits(i/100)+twoDigits(i%100), "alice", "ssh", "10.0.3.10:22")
	}
	host := strings.Repeat("h", 63) + "." + strings.Repeat("h", 63) + "." + strings.Repeat("h", 63) + "." + strings.Repeat("h", 62)
	spec := &objSpec{
		object: "bundle", ns: nsBundle, ctx: ctx, base: w,
		full: wrap(pol.with("break_glass", Obj{"max_after_s": 3600, "rules": []string{"ssh-plc"}},
			"rules", []any{r0.with("name", "plc1.a.example", "dnssec", "secure", "account", B64([]byte("operator")), "ticket_ttl_max_s", 3600)})),
		signers:   []*Key{bk},
		otherRole: a.role["release"], otherFleet: []*Key{b.role["bundle"]},
		payloadCap: 2232320,
		arrayOver:  wrap(pol.with("rules", many)), arrayDesc: "1025 rules where the cap is 1024",
		stringOver: withRule(r0.with("name", host)), stringDesc: "a rule name of 254 characters",
		b64Over: withRule(r0.with("account", B64(make([]byte, 65)))), b64Desc: "a rule account of 65 bytes",
		setUnsorted: wrap(pol.with("listen", []string{ns[0].listen[1], ns[0].listen[0]})), setDesc: "policy listen out of order",
		wrongFleet: w.with("fleet", b.id), wrongFleetDesc: "fleet of another fleet, signed by this fleet's bundle key",
		required: "policy_hash", wrongType: w.with("serial", "1"),
		issued: tBIssued, after: tBIssued + 7*86400, cases: []string{"W1", "W2", "W3"},
	}
	if strings.HasSuffix(w["policy"].(string), "=") {
		spec.b64Member = "policy"
	}
	g.matrix(spec)
	g.gap("bundle", "policy one decoded byte over 1572864 (the rule account covers the b64 cap; a 3 MB vector is kept out)")

	add := func(class, slug, desc, c string, in []byte, code string, cases ...string) *Vector {
		v := &Vector{Object: "bundle", Class: class, Slug: slug, Desc: desc, Context: c, Op: "load", Input: in, Reason: code, Cases: cases}
		g.add(v)
		return v
	}
	ok := func(slug, desc string, x Obj, cases ...string) {
		add("valid", slug, desc, ctx, sign(Enc(x), bk), "", cases...)
	}
	bad := func(slug, desc string, x Obj, code string, cases ...string) {
		add("invalid", slug, desc, ctx, sign(Enc(x), bk), code, cases...)
	}
	pw := Enc(w)

	// Serial, node, signer.
	add("invalid", "serial-below-high-water", "serial 4 after serial 5", "fleet-a-node-1-hw5", sign(Enc(wrapRaw(Enc(pol), 4, tBIssued)), bk), reason.SerialRollback, "S1")
	add("invalid", "serial-equal-high-water", "serial 5 again after serial 5", "fleet-a-node-1-hw5", sign(Enc(wrapRaw(Enc(pol), 5, tBIssued)), bk), reason.SerialRollback, "S1")
	add("valid", "serial-above-high-water", "serial 6 after serial 5", "fleet-a-node-1-hw5", sign(Enc(wrapRaw(Enc(pol), 6, tBIssued)), bk), "", "S1")
	// node-2's own bundle (its listen addresses), so the step-7 listen check passes and step 8 decides (red team).
	bgs := func(src ...string) Obj {
		return wrap(pol.with("break_glass", Obj{"max_after_s": 3600, "rules": []string{"ssh-plc"}, "sources": src}))
	}
	ok("break-glass-sources", "break_glass.sources with an IPv4 and an IPv6 prefix", bgs("10.30.0.0/24", "[fd00:30::]/64"), "R15")
	bad("break-glass-sources-any", "break_glass.sources 0.0.0.0/0", bgs("0.0.0.0/0"), reason.FieldInvalid, "R15")
	bad("break-glass-sources-short", "break_glass.sources 10.0.0.0/7: shorter than /8", bgs("10.0.0.0/7"), reason.FieldInvalid, "R15")
	bad("break-glass-sources-v6-short", "break_glass.sources [fd00::]/31: shorter than /32", bgs("[fd00::]/31"), reason.FieldInvalid, "R15")
	bad("break-glass-sources-host-bits", "break_glass.sources 10.30.0.5/24: host bits set", bgs("10.30.0.5/24"), reason.FieldInvalid, "R15")
	bad("break-glass-sources-leading-zero", "break_glass.sources 10.30.0.0/024", bgs("10.30.0.0/024"), reason.FieldInvalid, "R15")
	bad("break-glass-sources-empty", "break_glass.sources an empty set", bgs(), reason.FieldInvalid, "R15")
	bad("pred-auth-missing", "a policy without pred_auth (required from draft 7)", wrap(pol.with("pred_auth", nil)), reason.FieldMissing, "H16")
	ok("pred-auth-key", "a policy with pred_auth key", wrap(pol.with("pred_auth", "key")), "H16")
	ok("isolation-min", "a policy requiring workers in all four namespaces, Landlock ABI 4 and seccomp (J12)",
		wrap(pol.with("isolation_min", Obj{"ns": set("user", "net", "pid", "ipc"), "landlock_abi": 4, "seccomp": true})), "P3")
	bad("isolation-min-empty", "isolation_min with no member (J12)", wrap(pol.with("isolation_min", Obj{})),
		reason.FieldInvalid, "P3")
	bad("isolation-min-seccomp-false", "isolation_min with seccomp false (J12: only true)",
		wrap(pol.with("isolation_min", Obj{"seccomp": false})), reason.FieldInvalid, "P3")
	bad("isolation-min-abi-zero", "isolation_min with landlock_abi 0 (J12: 1 to 255)",
		wrap(pol.with("isolation_min", Obj{"landlock_abi": 0})), reason.FieldInvalid, "P3")
	bad("other-node", "the bundle of node-2 (same group) loaded on node-1", wrap(pol.with("listen", ns[1].listen)).with("node", "node-2"), reason.WrongNode, "S2")
	bad("other-group", "node-1 under the group inner", w.with("group", "inner"), reason.WrongNode, "S2")
	add("valid", "signed-by-own-agent", "signed by the agent whose subject is node:node-1", ctx, sign(pw, ag1), "", "S2")
	add("invalid", "node-a-signed-by-agent-of-node-b", "node-1's bundle signed by the agent of node-2", ctx, sign(pw, ag2), reason.SigKeyBinding, "S2")
	bad("window-31-days", "not_after 31 days after issued", w.with("not_after", tBIssued+31*86400), reason.LifetimeExceeded, "S3")
	bad("window-30-days-plus-1", "not_after 2592001 s after issued", w.with("not_after", tBIssued+2592001), reason.LifetimeExceeded, "S3")
	ok("window-30-days", "not_after exactly 2592000 s after issued", w.with("not_after", tBIssued+2592000), "S3")

	// What the policy was compiled against, and the binary.
	bad("manifest-unknown", "policy compiled against an unknown manifest digest", wrap(pol.with("manifest", Obj{"serial": 2, "digest": Digest([]byte("x"))})), reason.ManifestMismatch, "U1")
	bad("manifest-older", "policy compiled against manifest serial 1 while serial 2 is stored", wrap(pol.with("manifest", Obj{"serial": 1, "digest": Digest(g1)})), reason.ManifestMismatch, "U1")
	bad("topology-unknown", "policy compiled against an unknown topology digest", wrap(pol.with("topology", Obj{"serial": 1, "digest": Digest([]byte("y"))})), reason.ManifestMismatch, "U1")
	bad("binary-below-min-version", "min_version 1.2.0 on a 1.1.0 binary", wrap(pol.with("min_version", "1.2.0")), reason.VersionBelowMinimum, "U1")
	ok("binary-at-min-version", "min_version 1.1.0 on a 1.1.0 binary", wrap(pol.with("min_version", "1.1.0")), "U1")
	bad("min-version-part-65536", "min_version 1.65536.0", wrap(pol.with("min_version", "1.65536.0")), reason.FieldInvalid, "U1")
	bad("min-version-two-parts", "min_version 1.1", wrap(pol.with("min_version", "1.1")), reason.FieldInvalid, "U1")

	// Policy bytes (C3, SF-23).
	bad("policy-hash-wrong", "policy_hash of other bytes", w.with("policy_hash", Digest([]byte("other"))), reason.FieldInvalid, "C3")
	pj := string(Enc(pol))
	nonJCS := []byte(strings.Replace(pj, `"v":1`, `"v":1,"zz":null`, 1))
	bad("policy-not-jcs", "policy bytes with a null value", wrapRaw(nonJCS, 1, tBIssued), reason.EncInvalid, "C3")
	bad("policy-not-canonical", "policy bytes with a space after a colon", wrapRaw([]byte(strings.Replace(pj, `"v":1`, `"v": 1`, 1)), 1, tBIssued), reason.EncNotCanonical, "C3")
	bad("policy-typ-wrong", "policy typ jumpcheck-bundle-v1", wrap(pol.with("typ", nsBundle)), reason.TypeMismatch, "C3")
	bad("policy-has-fleet", "policy carrying a fleet member (scope is the wrapper's)", wrap(pol.with("fleet", a.id)), reason.FieldInvalid, "C3")
	g.question("A `fleet` member inside the policy ('no fleet: the wrapper carries scope') is read as field_invalid, " +
		"not as an unknown non-critical member.")
	resign := wrapRaw(Enc(pol), 2, tNow) // issued at now: later than the original, not in the future (red team 2026-12-06)
	v := add("valid", "expiry-resign-same-policy-bytes", "a re-sign with a later window around the same policy bytes", ctx, sign(Enc(resign), bk), "", "C3")
	v.Op, v.Args = "verify", Obj{"prior": B64(sign(pw, bk))}
	changed := wrapRaw(Enc(pol.with("rules", []any{r0.with("target", "10.0.3.11:22")})), 2, tNow)
	v = add("invalid", "resign-policy-changed", "a re-sign with a changed rule target and no maintainer signature", ctx, sign(Enc(changed), bk), reason.ResignPolicyChanged, "C3")
	v.Op, v.Args = "verify", Obj{"prior": B64(sign(pw, bk))}
	// The predecessor is verified too (red team CT-8): an unsigned, foreign or not-older prior must not turn a policy
	// change into a re-sign.
	v = add("invalid", "resign-prior-signed-by-release-key", "a re-sign whose predecessor is signed by the release key, not the bundle key", ctx, sign(Enc(resign), bk), reason.SigKeyUnknown, "C3")
	v.Op, v.Args = "verify", Obj{"prior": B64(sign(pw, a.role["release"]))}
	v = add("invalid", "resign-prior-other-node", "a re-sign whose predecessor is another node's bundle", ctx, sign(Enc(resign), bk), reason.WrongNode, "C3")
	v.Op, v.Args = "verify", Obj{"prior": B64(sign(Enc(w.with("node", "node-b")), bk))}
	v = add("invalid", "resign-prior-same-serial", "a re-sign whose predecessor has the same serial", ctx, sign(Enc(resign), bk), reason.SerialRollback, "C3")
	v.Op, v.Args = "verify", Obj{"prior": B64(sign(Enc(w.with("serial", 2)), bk))}
	g.question("The re-sign check is run with op `verify` and `args.prior` holding the predecessor bundle; the vectors " +
		"assume no maintainer signature on the commit, which a vector cannot carry.")

	// Embedded acceptance (F7).
	acc := Obj{"v": 1, "typ": nsAcceptance, "fleet": a.id, "serial": 1, "withdrawn": false, "peer": b.id,
		"peer_genesis": Digest(gb), "label": "partner-b",
		"peer_cas":       []any{Obj{"ca": b.issuer.Line(), "refresh_after": tNow + 30*86400}},
		"peer_enrolment": roleObj(1, b.role["enrolment"]), "peer_egress": []string{"10.20.0.1", "[fd00:20::1]"},
		"principals": []string{"bob"}, "entry_nodes": []string{"node-1"}, "rules": []string{"ssh-plc"},
		"cert_ttl_max_s": 3600, "not_before": tNow - 86400, "not_after": tNow + 60*86400}
	ap := Enc(acc)
	accBy := func(k *Key) string { return B64(Envelope(ap, SSHSig(k, nsAcceptance, ap, SigOpt{}))) }
	ok("acceptance-embedded", "a bundle carrying an acceptance signed by the federation key", wrap(withAccs(pol, accBy(a.role["federation"]))), "F7")
	bad("acceptance-signed-by-bundle-key", "an embedded acceptance signed by the bundle key", wrap(withAccs(pol, accBy(bk))), reason.SigKeyUnknown, "F7")
	bad("acceptance-window-91-days", "an embedded acceptance with a 91-day window", wrap(withAccs(pol, func() string {
		x := Enc(acc.with("not_after", tNow-86400+91*86400))
		return B64(Envelope(x, SSHSig(a.role["federation"], nsAcceptance, x, SigOpt{})))
	}())), reason.LifetimeExceeded, "F7")

	// Listen (Z5) and targets (section 2), IPv4 and IPv6.
	ok("listen-ipv6-only", "listen on the member's IPv6 address only", wrap(pol.with("listen", []string{ns[0].listen[1]})), "Z5")
	ok("listen-ipv4-only", "listen on the member's IPv4 address only", wrap(pol.with("listen", []string{ns[0].listen[0]})), "Z5")
	bad("listen-wildcard-v4", "listen 0.0.0.0:22", wrap(pol.with("listen", []string{"0.0.0.0:22"})), reason.TargetInvalid, "Z5")
	bad("listen-wildcard-v6", "listen [::]:22", wrap(pol.with("listen", []string{"[::]:22"})), reason.TargetInvalid, "Z5")
	bad("listen-not-member", "listen on an address the topology member lacks", wrap(pol.with("listen", []string{"10.0.1.99:22"})), reason.FieldInvalid, "Z5")
	bad("listen-five", "five listen addresses where the cap is 4", wrap(pol.with("listen", set("10.0.1.10:22", "10.0.1.10:2222", "10.0.1.10:2223", "[fd00::110]:22", "[fd00::110]:2222"))), reason.SizeExceeded, "Z5")
	g.question("A policy `listen` address absent from the member's topology `listen` is read as field_invalid (a member " +
		"rule, step 7); target_invalid is kept for breaks of the address grammar.")
	ok("target-ipv6", "a rule target [fd00::310]:22", withRule(r0.with("target", "[fd00::310]:22")), "T5")
	for _, r := range refusedAddrs {
		t := r.addr + ":22"
		bad("target-"+r.slug, "rule target "+t+" ("+r.why+")", withRule(r0.with("target", t)), reason.TargetInvalid, "T5")
	}
	exit := rule("exit-b", "alice", "exit", b.id).with("peer_entry", []string{"10.20.0.10:22", "[fd00:20::10]:22"})
	ok("exit-peer-entry-v4-v6", "an exit rule with IPv4 and IPv6 peer_entry", wrap(pol.with("rules", []any{exit, r0})), "SF-4")
	bad("peer-entry-v6-uncompressed", "peer_entry [fd00:20:0:0:0:0:0:10]:22", wrap(pol.with("rules", []any{exit.with("peer_entry", []string{"[fd00:20:0:0:0:0:0:10]:22"}), r0})), reason.TargetInvalid, "SF-4")
	bad("peer-entry-v4-loopback", "peer_entry 127.0.0.1:22", wrap(pol.with("rules", []any{exit.with("peer_entry", []string{"127.0.0.1:22"}), r0})), reason.TargetInvalid, "SF-4")
	bad("exit-without-peer-entry", "an exit rule without peer_entry", wrap(pol.with("rules", []any{exit.with("peer_entry", nil), r0})), reason.FieldMissing, "SF-4")

	// Rule member rules.
	acct := append(append([]byte("CORP"), 92), []byte("admin")...)
	ok("account-backslash-b64", "account CORP, backslash, admin as raw bytes in b64", withRule(r0.with("account", B64(acct))), "SF-10")
	bad("min-sum-exceeds-k", "approvals min fido 2 + keyclerk 1 with k 2", withRule(r0.with("approvals", Obj{"k": 2, "types": []string{"fido", "keyclerk"}, "min": Obj{"fido": 2, "keyclerk": 1}})), reason.FieldInvalid, "J4")
	ok("min-sum-equals-k", "approvals min fido 1 + keyclerk 1 with k 2", withRule(r0.with("approvals", Obj{"k": 2, "types": []string{"fido", "keyclerk"}, "min": Obj{"fido": 1, "keyclerk": 1}})), "J4")
	bad("min-type-not-in-types", "approvals min names agent, absent from types", withRule(r0.with("approvals", Obj{"k": 2, "types": []string{"fido"}, "min": Obj{"agent": 1}})), reason.FieldInvalid, "J4")
	view := r0.with("scope", "view", "view_enforced", "client")
	bad("view-client-k-1", "view_enforced client with k 1", withRule(view), reason.FieldInvalid, "R12")
	ok("view-client-k-2", "view_enforced client with k 2", withRule(view.with("approvals", Obj{"k": 2, "types": []string{"fido"}})), "R12")
	bad("view-without-enforced", "scope view without view_enforced", withRule(r0.with("scope", "view")), reason.FieldMissing, "R12")
	bad("browser-origin-federated", "origins browser on a rule for a federated principal", withRule(r0.with("principal", "partner-b/bob", "origins", []string{"browser", "native"})), reason.FieldInvalid, "R5")
	bad("approver-set-unknown-id", "approver_set names an id the manifest lacks", wrap(pol.with("approver_set", []string{"approver-zz"})), reason.FieldInvalid, "J2")
	bad("rules-unsorted", "rules not sorted by id", wrap(pol.with("rules", []any{rule("zz-rule", "alice", "ssh", "10.0.3.10:22"), r0})), reason.FieldInvalid, "K3")
	bad("principal-wildcard", "principal *", withRule(r0.with("principal", "*")), reason.FieldInvalid, "I3")
	// P2 (operator 2026-12-07): a modbus rule is read-only, enforced by the node; nothing else may claim node.
	mb := rule("ssh-plc", "alice", "modbus", "10.0.3.14:502").with("scope", "view", "view_enforced", "node")
	ok("modbus-read-only", "a modbus rule: scope view, enforced by the node", withRule(mb), "P2")
	bad("modbus-control", "a modbus rule with scope control", withRule(mb.with("scope", "control")),
		reason.FieldInvalid, "P2")
	bad("modbus-view-by-target", "a modbus rule whose view the target enforces",
		withRule(mb.with("view_enforced", "target")), reason.FieldInvalid, "P2")
	bad("view-by-node-not-modbus", "an ssh rule claiming the node enforces view",
		withRule(r0.with("scope", "view", "view_enforced", "node")), reason.FieldInvalid, "P2")
	bad("kind-unknown", "kind telnet", withRule(r0.with("kind", "telnet")), reason.FieldInvalid, "K3")
	bad("rule-ttl-above-bundle", "rule ticket_ttl_max_s above the bundle's", withRule(r0.with("ticket_ttl_max_s", 86401)), reason.FieldInvalid, "T1")
	bad("limits-skew-301", "limits skew_s 301", wrap(pol.with("limits", pol["limits"].(Obj).with("skew_s", 301))), reason.FieldInvalid, "S4")
	bad("break-glass-hop-rule", "break_glass names a hop rule: break-glass is one node only (N7)",
		wrap(pol.with("rules", []any{r0, rule("zz-hop", "alice", "hop", "inner")}, "break_glass",
			Obj{"max_after_s": 3600, "rules": []string{"zz-hop"}})), reason.FieldInvalid, "B2", "N7")
	bad("break-glass-unknown-rule", "break_glass names a rule the policy lacks", wrap(pol.with("break_glass", Obj{"max_after_s": 3600, "rules": []string{"zz-rule"}})), reason.FieldInvalid, "B2")
	ok("deny-entries", "deny entries of each kind", wrap(pol.with("deny", []any{
		Obj{"t": "cert", "ca": a.issuer.FP(), "serial": 7, "until": tNow + 86400},
		Obj{"t": "key", "key": a.approv[0].FP(), "until": tNow + 86400},
		Obj{"t": "ticket", "ticket": "0123456789abcdef0123456789abcdef", "until": tNow - 86400}})), "F6")
	ok("deny-past-until-loads", "a deny entry past its until still loads", wrap(pol.with("deny", []any{
		Obj{"t": "cert", "ca": a.issuer.FP(), "serial": 7, "until": tNow - 30*86400}})), "SF-29")

	g.gap("bundle", "embedded holder failing inside a bundle (the holder rows are under holder)")
	g.approvalVectors(a, b, pol, base, ctx, g1, p2)
}
