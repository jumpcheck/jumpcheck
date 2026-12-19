package vecgen

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const (
	nsTicket = "jumpcheck-ticket-v1"
	tT0      = tNow - 1200 // certificate valid_after; valid_before is tT0 + 3600
	tNB      = tNow - 600  // ticket not_before
	tNA      = tNow + 600  // ticket not_after
)

// ticketKit holds the fleet-a auth setup: manifest with approvers, topology, holders and contexts per policy.
type ticketKit struct {
	g                       *Gen
	a, b                    *fleet
	g1, p2, t1              []byte
	carol, dave, aliceAp    *Key // fido approvers (sk); aliceAp has subject alice
	agent                   *Key // agent approver, subject node:node-1
	bgCA                    *Key // a CA key no manifest lists (break-glass from an unknown CA)
	alice, bob, carolU, n1U *Key // user keys
	ns                      []node
	tid                     string
	sid                     []byte
	uv                      SigOpt
	quinn                   *Key  // read approver (SPEC-formats 10.6.1)
	d                       int64 // added to every time the kit sets: 0 for the vectors, now - tNow for a lab kit
}

func (g *Gen) newTicketKit() *ticketKit { return g.newTicketKitAt(0) }

// newTicketKitAt is the kit with every time it sets moved by d seconds (the lab kit, LabKit).
func (g *Gen) newTicketKitAt(d int64) *ticketKit {
	a, b := g.fleetA, g.fleetB
	t := &ticketKit{g: g, a: a, b: b, d: d}
	t.g1 = Enc(a.manifest(1, "", tG1Issued+d, tG1After+d))
	t.carol = g.kr.SK("approver-a-carol", "approver", "ssh:")
	t.dave = g.kr.SK("approver-a-dave", "approver", "ssh:")
	t.aliceAp = g.kr.SK("approver-a-alice", "approver", "ssh:")
	t.agent = g.kr.Ed("agent-a-node-1", "agent")
	t.bgCA = g.kr.Ed("break-glass-ca-unlisted", "none")
	t.quinn = g.kr.SK("read-approver-a-quinn", "read_approver", "ssh:")
	m2 := a.manifest(2, Digest(t.g1), tM2Issued+d, tM2After+d).with("approvers", []any{
		Obj{"id": "agent-node-1", "type": "agent", "subject": "node:node-1", "key": t.agent.Line(), "uv": false},
		Obj{"id": "approver-alice", "type": "fido", "subject": "alice", "key": t.aliceAp.Line(), "uv": false},
		Obj{"id": "approver-carol", "type": "fido", "subject": "carol", "key": t.carol.Line(), "uv": true},
		Obj{"id": "approver-dave", "type": "fido", "subject": "dave", "key": t.dave.Line(), "uv": false},
	}).with("read_approvers", []any{Obj{"id": "read-quinn", "subject": "quinn", "key": t.quinn.Line()}})
	if g.waiveReadApproval {
		m2 = m2.with("read_approval_waived", true)
	}
	t.p2 = Enc(m2)
	t.ns = g.nodes(a)
	top := topology(a, t.ns, 1, "", tG1Issued+d+86400, tG1Issued+d+86400+365*86400)
	if g.demoBastion {
		bo, _ := g.bastionEntry(a)
		top = top.with("bastions", []any{bo})
	}
	t.t1 = Enc(top)
	t.alice = g.kr.Ed("holder-a-alice", "holder")
	t.bob = g.kr.Ed("user-a-unregistered", "user")
	t.carolU = g.kr.Ed("holder-a-carol", "holder")
	t.n1U = g.kr.Ed("holder-a-node-1-person", "holder")
	h := sha256.Sum256([]byte("jumpcheck-test-ticket-id"))
	t.tid = hex.EncodeToString(h[:16])
	s := sha256.Sum256([]byte("jumpcheck-test-sid"))
	t.sid = s[:]
	f := byte(0x05)
	t.uv = SigOpt{Flags: &f}
	return t
}

func (t *ticketKit) holder(principal string, k *Key, notAfter int64) string {
	p := Enc(Obj{"v": 1, "typ": nsHolder, "fleet": t.a.id, "principal": principal, "key_fp": k.FP(), "kind": "native",
		"serial": 1, "enrolled": notAfter - 300*86400, "not_after": notAfter})
	return B64(Envelope(p, SSHSig(t.a.role["enrolment"], nsHolder, p, SigOpt{})))
}

func (t *ticketKit) holders() []string {
	return set(t.holder("alice", t.alice, tNow+t.d+200*86400), t.holder("carol", t.carolU, tNow+t.d+200*86400),
		t.holder("node-1", t.n1U, tNow+t.d+200*86400))
}

// policy is node n's policy with the given rules (sorted by id by the caller).
func (t *ticketKit) policy(n node, rules []any) Obj {
	return Obj{"v": 1, "typ": "jumpcheck-policy-v1",
		"manifest": Obj{"serial": 2, "digest": Digest(t.p2)}, "topology": Obj{"serial": 1, "digest": Digest(t.t1)},
		"min_version": "1.0.0", "listen": n.listen,
		"limits":        Obj{"skew_s": 60, "path_max": 4, "cert_ttl_max_s": 3600, "ticket_ttl_max_s": 86400, "channels_max": 16, "conns_per_pred_max": 64},
		"on_audit_full": "close", "on_stale": "serve", "on_unsynced": "serve", "pred_auth": "address",
		"approver_set": []string{"agent-node-1", "approver-alice", "approver-carol", "approver-dave"},
		"rules":        rules, "deny": []any{}, "acceptances": []any{}, "holders": t.holders()}.withBreakGlass(rules)
}

// viaFront is args for an arrival on a front listener: no source, front true (H15, H-D1).
func viaFront(args Obj) Obj {
	o := Obj{}
	for k, v := range args {
		if k != "source" {
			o[k] = v
		}
	}
	o["front"] = true
	return o
}

// withBreakGlass adds the break_glass member naming rule ssh-plc when the policy has that rule; a policy without it
// (node-3's) carries no break_glass, since naming a rule the policy lacks is field_invalid (red team 2026-12-06).
func (o Obj) withBreakGlass(rules []any) Obj {
	for _, r := range rules {
		if r.(Obj)["id"] == "ssh-plc" {
			return o.with("break_glass", Obj{"max_after_s": 3600, "rules": []string{"ssh-plc"}})
		}
	}
	return o
}

// context writes a context for node n with policy pol as its applied bundle.
func (t *ticketKit) context(name string, n node, pol Obj) { t.contextAt(name, n, pol, tBIssued) }

// bundleEnv is node n's bundle around pol, issued at the given time, with the given serial.
func (t *ticketKit) bundleEnv(n node, pol Obj, issued int64, serial int) []byte {
	return t.bundleEnvUntil(n, pol, issued, issued+7*86400, serial)
}

// bundleEnvUntil is bundleEnv with its own not_after; warn_after is five sevenths of the way, as in bundleEnv.
func (t *ticketKit) bundleEnvUntil(n node, pol Obj, issued, notAfter int64, serial int) []byte {
	pb := Enc(pol)
	w := Enc(Obj{"v": 1, "typ": nsBundle, "fleet": t.a.id, "node": n.id, "group": n.group, "serial": serial,
		"issued": issued, "not_after": notAfter, "warn_after": issued + (notAfter-issued)*5/7,
		"policy_hash": Digest(pb), "policy": B64(pb)}.merge(t.a.approved(n.id, n.group, pb, serial, issued)))
	return Envelope(w, SSHSig(t.a.role["bundle"], nsBundle, w, SigOpt{}))
}

func (t *ticketKit) contextAt(name string, n node, pol Obj, issued int64) {
	env := t.bundleEnv(n, pol, issued, 1)
	t.g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": t.a.id, "genesis": Digest(t.g1),
		"manifests": []string{B64(t.g1), B64(t.p2)}, "topologies": []string{B64(t.t1)},
		"node": n.id, "version": "1.1.0", "bundle": B64(env)})
}

// seg is the minimal single-segment payload for alice to ssh-plc through group edge.
func (t *ticketKit) seg() Obj {
	return Obj{"v": 1, "typ": nsTicket, "fleet": t.a.id, "ticket_id": t.tid, "seg": 0, "segs": 1, "home": t.a.id,
		"principal": "alice", "holder_key_fp": t.alice.FP(), "not_before": tNB + t.d, "not_after": tNA + t.d, "from": "client",
		"path": []string{"edge"}, "to": Obj{"kind": "ssh", "rule": "ssh-plc", "target": "10.0.3.10:22"},
		"scope": "control", "origin": "native"}
}

func routeOf(segs ...Obj) []byte {
	hops := make([]any, len(segs))
	for i, s := range segs {
		hops[i] = Obj{"fleet": s["fleet"], "path": s["path"], "to": s["to"]}
	}
	return Enc(Obj{"hops": hops, "typ": "jumpcheck-route-v1", "v": 1})
}

// withRoute sets each segment's route digest (and prev for segment 1) and returns the route bytes.
func withRoute(segs ...Obj) ([]Obj, []byte) {
	r := routeOf(segs...)
	out := make([]Obj, len(segs))
	for i, s := range segs {
		out[i] = s.with("route", Digest(r))
	}
	if len(out) == 2 {
		out[1] = out[1].with("prev", Digest(Enc(out[0])))
	}
	return out, r
}

func (t *ticketKit) sign(p []byte, o SigOpt, keys ...*Key) []byte {
	sigs := make([][]byte, len(keys))
	for i, k := range keys {
		sigs[i] = SSHSig(k, nsTicket, p, o)
	}
	return Envelope(p, sigs...)
}

func container(fleets []string, envs [][]byte, route []byte) []byte {
	segs := make([]string, len(envs))
	for i, e := range envs {
		segs[i] = B64(e)
	}
	return Enc(Obj{"v": 1, "typ": "jumpcheck-ticket-container-v1", "fleets": fleets, "segments": segs, "route": B64(route)})
}

// auth presents container c in a certificate of key k for principal; the args carry sid, user_sig and source.
func (t *ticketKit) auth(k *Key, principal string, c []byte, source string) ([]byte, Obj) {
	cert := certBlob(k, t.a.issuer, certOpt{Serial: 1001, KeyID: "jc1:" + t.a.id + ":issuer-a:" + t.tid,
		Principals: []string{principal}, After: tT0, Before: tT0 + 3600,
		Ext: []certExt{{Name: "ticket-v1@" + extDom, Data: c}}})
	us := userSig(k, t.sid, principal, "ssh-ed25519-cert-v01@openssh.com", cert, nil)
	return cert, Obj{"sid": B64(t.sid), "user_sig": B64(us), "source": source, "user": principal}
}

func (g *Gen) ticketVectors() {
	t := g.newTicketKit()
	a, b := t.a, t.b
	n1, n3 := t.ns[0], t.ns[2]
	appr := func(k int, types ...string) Obj { return Obj{"k": k, "types": types} }
	exitB := rule("exit-b", "alice", "exit", b.id).with("peer_entry", []string{"10.20.0.10:22", "[fd00:20::10]:22"})
	hop := rule("hop-inner", "alice", "hop", "inner")
	n1plc := rule("node1-plc", "node-1", "ssh", "10.0.3.10:22").with("approvals", appr(1, "agent"))
	plc := rule("ssh-plc", "alice", "ssh", "10.0.3.10:22")
	plcK2 := rule("ssh-plc-k2", "alice", "ssh", "10.0.3.10:22").with("approvals", appr(2, "fido"))
	plcKC := rule("ssh-plc-kc", "alice", "ssh", "10.0.3.10:22").with("approvals", appr(1, "keyclerk"))
	plcV6 := rule("ssh-plc-v6", "alice", "ssh", "[fd00::310]:22")
	main := t.policy(n1, []any{exitB, hop, n1plc, plc, plcK2, plcKC, plcV6})
	t.context("ticket-node-1", n1, main)
	t.context("ticket-node-2", t.ns[1], main.with("listen", t.ns[1].listen))
	t.context("ticket-node-1-no-hop", n1, t.policy(n1, []any{n1plc, plc}))
	t.context("ticket-node-1-view-hop", n1, t.policy(n1, []any{hop.with("scope", "view", "view_enforced", "target"),
		n1plc, plc}))
	t.context("ticket-node-1-deny", n1, main.with("deny", []any{Obj{"t": "ticket", "ticket": t.tid, "until": tNow + 86400}}))
	t.context("ticket-node-1-holder-expired", n1, main.with("holders", set(t.holder("alice", t.alice, tNow-86400))))
	t.context("ticket-node-3", n3, t.policy(n3, []any{rule("ssh-plc-inner", "alice", "ssh", "10.0.3.10:22").with("pred", []string{"edge"})}))
	g.question("Auth contexts carry `bundle`, the applied bundle envelope of the node, beside the manifest and topology " +
		"chains; vectors with op `auth` give `sid`, `user_sig` (RFC 4252 publickey signature over sid, user name, " +
		"algorithm and certificate) and `source` in args, and the SSH user name is the certificate's principal.")
	g.question("Until the extension domain is registered (OD-7) certificate vectors name the ticket extension " +
		"`ticket-v1@EXTDOM` literally; choosing the domain regenerates them.")

	ctx := "ticket-node-1"
	add := func(class, slug, desc, c string, in []byte, args Obj, code string, cases ...string) *Vector {
		v := &Vector{Object: "ticket", Class: class, Slug: slug, Desc: desc, Context: c, Op: "auth", Input: in, Args: args, Reason: code, Cases: cases}
		g.add(v)
		return v
	}
	// one builds a single-segment ticket from a modified base, signed by keys, presented by alice.
	one := func(mod Obj, keys ...*Key) []byte {
		s := t.seg()
		for k, v := range mod {
			s[k] = v
		}
		segs, r := withRoute(s)
		return container([]string{a.id}, [][]byte{t.sign(Enc(segs[0]), t.uv, keys...)}, r)
	}
	okT := func(slug, desc, c string, mod Obj, keys []*Key, cases ...string) {
		in, args := t.auth(t.alice, "alice", one(mod, keys...), "10.30.0.5")
		add("valid", slug, desc, c, in, args, "", cases...)
	}
	badT := func(slug, desc, c string, mod Obj, keys []*Key, code string, cases ...string) {
		in, args := t.auth(t.alice, "alice", one(mod, keys...), "10.30.0.5")
		add("invalid", slug, desc, c, in, args, code, cases...)
	}
	C := []*Key{t.carol}
	cert, args := t.auth(t.alice, "alice", one(nil, t.carol), "10.30.0.5")
	g.authLeaf = &authLeaf{ctx: g.contexts[ctx].clone(), node: n1, cert: cert, args: args, user: t.alice, ca: a.issuer,
		sid: t.sid, other: func(sid []byte) []byte {
			return userSig(t.alice, sid, "alice", "ssh-ed25519-cert-v01@openssh.com", cert, nil)
		}}

	// Generic matrix over the segment, each envelope presented in alice's certificate.
	base, r0 := withRoute(t.seg())
	nine := make([]string, 9)
	for i := range nine {
		nine[i] = "g" + itoa(i+1)
	}
	g.matrix(&objSpec{
		object: "ticket", ns: nsTicket, ctx: ctx, op: "auth", base: base[0], opt: t.uv,
		signers: C, otherRole: a.issuer, otherFleet: []*Key{b.approv[0]},
		payloadCap: 1536,
		arrayOver:  base[0].with("path", nine), arrayDesc: "a path of 9 groups where the cap is 8",
		wrongFleet: base[0].with("fleet", b.id), wrongFleetDesc: "segment of fleet b under a fleets hint naming fleet a",
		required: "scope", wrongType: base[0].with("seg", "0"),
		issued: tNB, after: tNA, cases: []string{"W1", "W2", "W3", "T1"},
		wrap: func(env []byte) ([]byte, Obj) {
			return t.auth(t.alice, "alice", container([]string{a.id}, [][]byte{env}, r0), "10.30.0.5")
		},
	})
	g.gap("ticket", "every optional member (template needs a peer acceptance; request_id needs browser origin; reason_ref has its own vectors)")

	// Signers and holder (T1, T2, SF-2).
	badT("signed-by-issuer-ca", "the segment signed by the issuer CA", ctx, nil, []*Key{a.issuer}, reason.SigKeyUnknown, "T1")
	c1 := one(nil, t.carol)
	in, args := t.auth(t.bob, "alice", c1, "10.30.0.5")
	add("invalid", "other-holder", "alice's ticket presented in a certificate for another key", ctx, in, args, reason.TicketHolderMismatch, "T2")
	in, args = t.auth(t.bob, "alice", one(Obj{"holder_key_fp": t.bob.FP()}, t.carol), "10.30.0.5")
	add("invalid", "holder-unregistered", "ticket and certificate for a key with no holder object", ctx, in, args, reason.HolderUnregistered, "SF-2")
	in, args = t.auth(t.carolU, "alice", one(Obj{"holder_key_fp": t.carolU.FP()}, t.carol), "10.30.0.5")
	add("invalid", "holder-other-principal", "a key registered as holder for carol, used for alice", ctx, in, args, reason.HolderUnregistered, "SF-2")
	badT("holder-expired", "alice's holder object is past its not_after", "ticket-node-1-holder-expired", nil, C, reason.HolderUnregistered, "SF-2")
	okT("minimal-sibling-member", "path edge accepted on node-2, the other member of edge", "ticket-node-2", nil, C, "H2")
	badT("outside-node", "path inner presented on node-1", ctx, Obj{"path": []string{"inner"}}, C, reason.PathNotMember, "H2")

	// Path and chain (T4, T6).
	badT("path-max-plus-1", "a path of 5 groups where path_max is 4", ctx, Obj{"path": []string{"edge", "g2", "g3", "g4", "g5"}}, C, reason.PathTooLong, "T4")
	s := t.seg()
	segs, r := withRoute(s)
	sp := Enc(segs[0].with("route", Digest([]byte("x"))))
	in, args = t.auth(t.alice, "alice", container([]string{a.id}, [][]byte{t.sign(sp, t.uv, t.carol)}, r), "10.30.0.5")
	add("invalid", "route-digest", "segment route digest does not match the route bytes", ctx, in, args, reason.TicketChain, "T6")
	other := routeOf(s.with("path", []string{"inner"}))
	sp = Enc(s.with("route", Digest(other)))
	in, args = t.auth(t.alice, "alice", container([]string{a.id}, [][]byte{t.sign(sp, t.uv, t.carol)}, other), "10.30.0.5")
	add("invalid", "route-hop-differs", "route hop path differs from the segment path (digest matches)", ctx, in, args, reason.TicketChain, "T6")
	two0 := t.seg().with("to", Obj{"fleet": b.id, "group": "edge"}, "segs", 2)
	two1 := t.seg().with("fleet", b.id, "seg", 1, "segs", 2, "from", Obj{"fleet": a.id, "group": "edge"}, "principal", "partner-a/alice")
	ts, tr := withRoute(two0, two1)
	e0 := t.sign(Enc(ts[0]), t.uv, t.carol)
	e1 := t.sign(Enc(ts[1]), SigOpt{}, b.approv[0])
	auth2 := func(fleets []string, envs ...[]byte) ([]byte, Obj) {
		return t.auth(t.alice, "alice", container(fleets, envs, tr), "10.30.0.5")
	}
	in, args = auth2([]string{a.id, b.id}, e0, e1)
	add("valid", "two-segments-at-first-fleet", "two segments; node-1 checks segment 0 and an exit rule to fleet b", ctx, in, args, "", "SF-4")
	in, args = auth2([]string{a.id, b.id}, e0, []byte("not json, never parsed here"))
	add("valid", "later-foreign-segment-opaque", "segment 1 is not JSON; a node of the first fleet never parses it", ctx, in, args, "", "SF-4")
	in, args = auth2([]string{b.id, a.id}, e1, e0)
	add("invalid", "segments-reordered", "segments and fleets swapped: segment 0 at index 1", ctx, in, args, reason.TicketChain, "T6")
	// The segment node-1 lands on is fleet b's payload signed by carol, a key of node-1's own context, so the
	// signatures pass and step 8 (scope) decides; signed by fleet b it would stop at step 3 (red team 2026-12-06).
	in, args = auth2([]string{b.id, a.id}, e0, t.sign(Enc(ts[1]), t.uv, t.carol))
	add("invalid", "fleets-hint-other-segment", "the fleets hint points node-1 at fleet b's segment (signed by a key node-1 knows)", ctx, in, args, reason.WrongFleet, "T6")
	in, args = t.auth(t.alice, "alice", container([]string{a.id}, [][]byte{e0}, tr), "10.30.0.5")
	add("invalid", "segs-two-container-one", "segs 2 in a container of one segment", ctx, in, args, reason.TicketChain, "T6")
	in, args = t.auth(t.alice, "alice", container([]string{a.id, b.id, g.newFleet("c", 3, 2).id}, [][]byte{e0, e1, e1}, tr), "10.30.0.5")
	add("invalid", "three-segments", "a container of three segments", ctx, in, args, reason.SizeExceeded, "SF-4")
	in, args = auth2([]string{a.id, b.id}, t.sign(Enc(ts[0].with("origin", "browser", "request_id", t.tid)), t.uv, t.carol), e1)
	add("invalid", "origin-browser-two-segments", "origin browser on a two-segment ticket", ctx, in, args, reason.FieldInvalid, "R5")
	in, args = t.auth(t.alice, "alice", container([]string{a.id, b.id}, [][]byte{e0, e1}, tr), "10.30.0.5")
	add("invalid", "no-exit-rule", "two segments on a node whose policy has no exit rule", "ticket-node-1-no-hop", in, args, reason.RuleNoMatch, "SF-4")

	// Rules at each position.
	okT("intermediate-hop-rule", "path edge, inner on node-1 with a hop rule to inner", ctx, Obj{"path": []string{"edge", "inner"}}, C, "SF-4")
	badT("intermediate-no-hop-rule", "path edge, inner on node-1 without a hop rule", "ticket-node-1-no-hop", Obj{"path": []string{"edge", "inner"}}, C, reason.RuleNoMatch, "SF-4")
	badT("scope-view-on-control-rule", "scope view on a control rule", ctx, Obj{"scope": "view"}, C, reason.ScopeMismatch, "R12")
	// A hop rule grants transit only: a control hop also carries a view ticket, a view hop only view (P2 decision).
	hopPath := Obj{"path": []string{"edge", "inner"}}
	okT("scope-view-through-control-hop", "a view ticket through node-1's control hop rule", ctx,
		hopPath.with("scope", "view"), C, "R12", "P2")
	okT("scope-view-through-view-hop", "a view ticket through a view hop rule", "ticket-node-1-view-hop",
		hopPath.with("scope", "view"), C, "R12", "P2")
	badT("scope-control-through-view-hop", "a control ticket through a view hop rule", "ticket-node-1-view-hop",
		hopPath, C, reason.ScopeMismatch, "R12", "P2")
	g.gap("ticket", "origin browser on a native-only rule (origin_refused): needs a certificate with delegation-v1, "+
		"since without it 6.1 step 7 refuses first with delegation_missing")
	okT("target-ipv6", "to.target [fd00::310]:22 matching an IPv6 rule", ctx, Obj{"to": Obj{"kind": "ssh", "rule": "ssh-plc-v6", "target": "[fd00::310]:22"}}, C, "T5")
	badT("target-ipv6-other-form", "to.target [fd00:0:0:0:0:0:0:310]:22 against the rule's [fd00::310]:22", ctx, Obj{"to": Obj{"kind": "ssh", "rule": "ssh-plc-v6", "target": "[fd00:0:0:0:0:0:0:310]:22"}}, C, reason.TargetInvalid, "T5")
	badT("window-over-rule", "a window above the rule's ticket_ttl_max_s", ctx, Obj{"not_before": tNow - 86400, "not_after": tNow + 3600}, C, reason.LifetimeExceeded, "T1")

	// Change reference (draft 5, AQ1): signed, informational, grammar-checked.
	okT("reason-ref", "reason_ref CHG-4411", ctx, Obj{"reason_ref": "CHG-4411"}, C, "AQ1")
	okT("reason-ref-path", "reason_ref as a URL path, 64 characters", ctx, Obj{"reason_ref": "change/" + strings.Repeat("a", 57)}, C, "AQ1")
	badT("reason-ref-space", "reason_ref with a space (a sentence)", ctx, Obj{"reason_ref": "CHG 4411"}, C, reason.FieldInvalid, "AQ1")
	badT("reason-ref-mail", "reason_ref holding a mail address", ctx, Obj{"reason_ref": "jdoe@example.org"}, C, reason.FieldInvalid, "AQ1")
	badT("reason-ref-65", "reason_ref of 65 characters", ctx, Obj{"reason_ref": "C" + strings.Repeat("1", 64)}, C, reason.FieldInvalid, "AQ1")

	// Approvals (J2, J4, SF-28).
	k2 := Obj{"to": Obj{"kind": "ssh", "rule": "ssh-plc-k2", "target": "10.0.3.10:22"}}
	badT("one-approval-of-two", "one approval where the rule needs two", ctx, k2, C, reason.ApprovalsInsufficient, "J2")
	okT("two-approvals-of-two", "two approvals where the rule needs two", ctx, k2, []*Key{t.carol, t.dave}, "J2")
	badT("one-key-twice-of-two", "one approver signing twice where two are needed", ctx, k2, []*Key{t.carol, t.carol}, reason.ApprovalsInsufficient, "J2")
	// I5 (island red team 2026-12-08): one person counts once. Manifest 3 adds carol's spare token as a second
	// approver with subject carol; the context's bundle is compiled against it and lists both.
	spare := g.kr.SK("approver-a-carol-spare", "approver", "ssh:")
	m3 := Enc(a.manifest(3, Digest(t.p2), tM2Issued+86400, tM2After).with("approvers", []any{
		Obj{"id": "agent-node-1", "type": "agent", "subject": "node:node-1", "key": t.agent.Line(), "uv": false},
		Obj{"id": "approver-alice", "type": "fido", "subject": "alice", "key": t.aliceAp.Line(), "uv": false},
		Obj{"id": "approver-carol", "type": "fido", "subject": "carol", "key": t.carol.Line(), "uv": true},
		Obj{"id": "approver-carol-spare", "type": "fido", "subject": "carol", "key": spare.Line(), "uv": true},
		Obj{"id": "approver-dave", "type": "fido", "subject": "dave", "key": t.dave.Line(), "uv": false},
	}))
	spareSet := []string{"agent-node-1", "approver-alice", "approver-carol", "approver-carol-spare", "approver-dave"}
	sparePol := main.with("manifest", Obj{"serial": 3, "digest": Digest(m3)}, "approver_set", spareSet)
	g.context("ticket-node-1-spare-token", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(t.g1),
		"manifests": []string{B64(t.g1), B64(t.p2), B64(m3)}, "topologies": []string{B64(t.t1)}, "node": n1.id,
		"version": "1.1.0", "bundle": B64(t.bundleEnv(n1, sparePol, tBIssued, 1))})
	badT("one-person-two-tokens-of-two", "carol's token and her spare token where the rule needs two people",
		"ticket-node-1-spare-token", k2, []*Key{t.carol, spare}, reason.ApprovalsInsufficient, "J2", "I5")
	okT("spare-token-plus-other", "carol's spare token and dave where the rule needs two people",
		"ticket-node-1-spare-token", k2, []*Key{spare, t.dave}, "J2", "I5")
	badT("fido-where-keyclerk", "a fido approval where the rule demands keyclerk", ctx, Obj{"to": Obj{"kind": "ssh", "rule": "ssh-plc-kc", "target": "10.0.3.10:22"}}, C, reason.ApproverType, "J4")
	badT("self-approval", "approved only by the approver whose subject is alice", ctx, nil, []*Key{t.aliceAp}, reason.ApprovalSelf, "SF-28")
	okT("self-approval-plus-other", "alice's own approval uncounted, carol's counts", ctx, nil, []*Key{t.aliceAp, t.carol}, "SF-28")
	in, args = t.auth(t.n1U, "node-1", one(Obj{"principal": "node-1", "holder_key_fp": t.n1U.FP(), "to": Obj{"kind": "ssh", "rule": "node1-plc", "target": "10.0.3.10:22"}}, t.agent), "10.30.0.5")
	add("valid", "agent-beside-principal", "agent node:node-1 approving principal node-1 is not a self-approval", ctx, in, args, "", "SF-31")
	upOnly := byte(0x00)
	in, args = t.auth(t.alice, "alice", func() []byte {
		segs, r := withRoute(t.seg())
		return container([]string{a.id}, [][]byte{t.sign(Enc(segs[0]), SigOpt{Flags: &upOnly}, t.carol)}, r)
	}(), "10.30.0.5")
	add("invalid", "sk-approval-no-presence", "the only approval is an sk signature without user presence", ctx, in, args, reason.SigNoPresence, "Z4")
	nine2 := make([]*Key, 9)
	for i := range nine2 {
		nine2[i] = t.carol
	}
	badT("ninth-signature", "a segment with nine signature entries", ctx, nil, nine2, reason.SizeExceeded, "SF-4")
	badT("ticket-denied", "the ticket id is on the node's deny list", "ticket-node-1-deny", nil, C, reason.DenyListed, "Z2")
	g.gap("ticket", "KeyClerk proofs: J5 forged, re-bound, replayed, other purpose, subject is principal, one proof twice, max proofs (proof profile not committed)")

	// Predecessor at node-3 (T5), IPv4 and IPv6 sources.
	in3 := one(Obj{"path": []string{"edge", "inner"}, "to": Obj{"kind": "ssh", "rule": "ssh-plc-inner", "target": "10.0.3.10:22"}}, t.carol)
	for _, c := range []struct {
		class, slug, src, code string
	}{{"valid", "pred-source-edge-v4", "10.0.1.10", ""}, {"valid", "pred-source-edge-v6", "[fd00::110]", ""},
		{"valid", "pred-source-sibling-v6", "[fd00::120]", ""},
		{"invalid", "pred-source-own-group", "10.0.2.10", reason.PathPredecessor},
		{"invalid", "pred-source-unknown-v6", "[fd00::999]", reason.PathPredecessor},
		{"invalid", "pred-source-v6-other-form", "[fd00:0:0:0:0:0:0:110]", reason.PathPredecessor}} {
		in, args := t.auth(t.alice, "alice", in3, c.src)
		add(c.class, c.slug, "node-3 at position 1, connection from "+c.src, "ticket-node-3", in, args, c.code, "T5")
	}
	in, args = t.auth(t.alice, "alice", in3, "10.0.1.10")
	add("invalid", "pred-via-front", "node-3 at position 1, arriving on a front listener: a front proves no hop (H15)",
		"ticket-node-3", in, viaFront(args), reason.FrontScope, "H15")
	// Hop statements (H16, R-D2): node-3 under pred_auth key at position 1.
	t.context("ticket-node-3-key", n3, t.policy(n3, []any{rule("ssh-plc-inner", "alice", "ssh", "10.0.3.10:22").
		with("pred", []string{"edge"})}).with("pred_auth", "key"))
	hn := sha256.Sum256([]byte("jumpcheck-test-hop-nonce"))
	nonce := hn[:16]
	stmt := func(mod Obj) Obj {
		o := Obj{"v": 1, "typ": "jumpcheck-hop-v1", "fleet": a.id, "node": "node-1", "to": Obj{"node": "node-3"},
			"nonce": B64(nonce), "t": tNow, "sid": B64(t.sid), "key_fp": t.alice.FP(), "kind": "ticket",
			"ticket_id": t.tid, "seg": 0, "pos": 0}
		for k, v := range mod {
			o[k] = v
		}
		return o
	}
	hopEnv := func(o Obj, k *Key, ns string) []byte { p := Enc(o); return Envelope(p, SSHSig(k, ns, p, SigOpt{})) }
	inH, argsH := t.auth(t.alice, "alice", in3, "10.0.1.10")
	n2 := t.ns[1]
	for _, c := range []struct {
		class, slug, desc string
		env               []byte
		src, code         string
	}{
		{"valid", "hop-statement", "node-1's statement bound to this nonce, node-3, alice's key, the ticket, seg 0, pos 0",
			hopEnv(stmt(nil), n1.host, "jumpcheck-hop-v1"), "10.0.1.10", ""},
		{"invalid", "hop-missing", "pred_auth key and no statement: the address alone is not enough (R-D4)",
			nil, "10.0.1.10", reason.HopProof},
		{"invalid", "hop-nonce-other", "a statement over another connection's nonce", hopEnv(stmt(Obj{"nonce": B64(
			make([]byte, 16))}), n1.host, "jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-to-other-node", "a statement for another node than node-3",
			hopEnv(stmt(Obj{"to": Obj{"node": "node-4"}}),
				n1.host, "jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-pos-off", "pos 1 instead of the previous position 0", hopEnv(stmt(Obj{"pos": 1}), n1.host,
			"jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-seg-off", "seg 1 instead of the checked segment 0", hopEnv(stmt(Obj{"seg": 1}), n1.host,
			"jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-other-holder", "key_fp of another holder", hopEnv(stmt(Obj{"key_fp": t.bob.FP()}), n1.host,
			"jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-other-ticket", "another ticket id",
			hopEnv(stmt(Obj{"ticket_id": "0123456789abcdef0123456789abcdef"}),
				n1.host, "jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-signed-by-own-group", "node-3 states its own hop (group inner is not the predecessor)",
			hopEnv(stmt(Obj{"node": "node-3"}), n3.host, "jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-node-not-signer", "node-1's key signs a statement naming node-2", hopEnv(stmt(Obj{"node": "node-2"}),
			n1.host, "jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-namespace", "the statement signed in the ticket namespace", hopEnv(stmt(nil), n1.host, nsTicket),
			"10.0.1.10", reason.HopProof},
		{"invalid", "hop-fleet-other", "a statement for fleet b", hopEnv(stmt(Obj{"fleet": b.id}), n1.host,
			"jumpcheck-hop-v1"), "10.0.1.10", reason.HopProof},
		{"invalid", "hop-member-address-other", "node-1's statement on a connection from node-2's address (R-D4)",
			hopEnv(stmt(nil), n1.host, "jumpcheck-hop-v1"), n2.egress[0], reason.PathPredecessor},
	} {
		args := Obj{}
		for k, v := range argsH {
			args[k] = v
		}
		args["source"], args["nonce"] = c.src, B64(nonce)
		if c.env != nil {
			args["hop"] = B64(c.env)
		}
		add(c.class, c.slug, c.desc+" (H16)", "ticket-node-3-key", inH, args, c.code, "H16", "T5")
	}
	g.question("A source address is compared as the canonical literal of section 2, so `[fd00:0:0:0:0:0:0:110]` does not " +
		"match the pinned `[fd00::110]` (path_predecessor); a node renders the socket address canonically first.")

	// Opens (T7) and replay (SF-3): sequences.
	seq := func(slug, desc, c string, cases []string, steps ...Step) {
		g.add(&Vector{Object: "ticket", Class: "sequence", Slug: slug, Desc: desc, Context: c, Cases: cases, Steps: steps})
	}
	authStep := func(c []byte) Step {
		in, args := t.auth(t.alice, "alice", c, "10.30.0.5")
		return Step{Op: "auth", Input: in, Args: args}
	}
	open := func(target, code string) Step {
		return Step{Op: "open", Input: []byte{}, Args: Obj{"open_target": target}, Reason: code}
	}
	fin := authStep(c1)
	seq("open-final-target", "auth, then open the final target", ctx, []string{"T7"}, fin, open("10.0.3.10:22", ""))
	seq("open-non-successor", "auth, then open another address", ctx, []string{"T7"}, fin, open("10.0.3.11:22", reason.PathSuccessor))
	v6 := authStep(one(Obj{"to": Obj{"kind": "ssh", "rule": "ssh-plc-v6", "target": "[fd00::310]:22"}}, t.carol))
	seq("open-final-target-v6", "auth, then open the IPv6 final target", ctx, []string{"T7"}, v6, open("[fd00::310]:22", ""))
	seq("open-final-target-v6-other-form", "auth, then open the IPv6 target written uncompressed", ctx, []string{"T7"}, v6, open("[fd00:0:0:0:0:0:0:310]:22", reason.PathSuccessor))
	hopA := authStep(one(Obj{"path": []string{"edge", "inner"}}, t.carol))
	seq("open-hop-next-member-v4", "hop: open node-3's IPv4 listen", ctx, []string{"T7"}, hopA, open("10.0.2.10:22", ""))
	seq("open-hop-next-member-v6", "hop: open node-3's IPv6 listen", ctx, []string{"T7"}, hopA, open("[fd00::210]:22", ""))
	seq("open-hop-own-group", "hop: open node-2, a member of the own group", ctx, []string{"T7"}, hopA, open("10.0.1.20:22", reason.PathSuccessor))
	ex := authStep(container([]string{a.id, b.id}, [][]byte{e0, e1}, tr))
	seq("open-exit-peer-entry-v4", "exit: open a pinned IPv4 peer_entry", ctx, []string{"T7", "SF-4"}, ex, open("10.20.0.10:22", ""))
	seq("open-exit-peer-entry-v6", "exit: open a pinned IPv6 peer_entry", ctx, []string{"T7", "SF-4"}, ex, open("[fd00:20::10]:22", ""))
	seq("exit-target-not-in-exit-rule", "exit: open an address not in the exit rule's peer_entry", ctx, []string{"T7", "SF-4"}, ex, open("10.20.0.11:22", reason.PathSuccessor))
	seq("auth-sid-replay", "the same sid and user_sig twice", ctx, []string{"SF-3"}, fin, Step{Op: "auth", Input: fin.Input, Args: fin.Args, Reason: reason.SidReplay})
}
