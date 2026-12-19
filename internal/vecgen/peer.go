package vecgen

import (
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// peerVectors: node-1 of fleet a as the second fleet of a federated ticket from fleet b (sections 6.1 steps 5 and
// 11, 6.3, 7), and the bundle's open-time rows (sections 5 and 9).
func (g *Gen) peerVectors() {
	t := g.newTicketKit()
	a, b := t.a, t.b
	c := g.newFleet("c", 3, 2)
	n1 := t.ns[0]
	gb := Enc(b.manifest(1, "", tG1Issued, tG1After))
	gc := Enc(c.manifest(1, "", tG1Issued, tG1After))
	erin := g.kr.SK("approver-b-erin", "approver", "ssh:")
	bobB := g.kr.Ed("holder-b-bob", "holder")
	tpl := Obj{"id": "tpl-peer", "path": []string{"edge"}, "to": Obj{"kind": "ssh", "rule": "ssh-plc-peer", "target": "10.0.3.10:22"}}
	tplOther := Obj{"id": "tpl-peer-other", "path": []string{"edge"}, "to": Obj{"kind": "ssh", "rule": "ssh-plc-peer", "target": "10.0.3.11:22"}}
	acc := func(peer *fleet, genesis []byte, mods ...any) string {
		o := Obj{"v": 1, "typ": nsAcceptance, "fleet": a.id, "serial": 1, "withdrawn": false, "peer": peer.id,
			"peer_genesis": Digest(genesis), "label": "partner-" + peer.name,
			"peer_cas":       []any{Obj{"ca": peer.issuer.Line(), "refresh_after": tNow + 30*86400}},
			"peer_enrolment": roleObj(1, peer.role["enrolment"]), "peer_egress": []string{"10.20.0.1", "[fd00:20::1]"},
			"principals": []string{"bob"}, "entry_nodes": []string{"node-1"}, "rules": []string{"ssh-plc-peer"},
			"peer_approvers": []any{Obj{"id": "approver-b-erin", "type": "fido", "subject": "erin", "key": erin.Line(), "uv": false}},
			"templates":      []any{tpl, tplOther},
			"cert_ttl_max_s": 14400, "not_before": tNow - 86400, "not_after": tNow + 60*86400}
		o = o.with(mods...)
		p := Enc(o)
		return B64(Envelope(p, SSHSig(a.role["federation"], nsAcceptance, p, SigOpt{})))
	}
	hb := func() string {
		p := Enc(Obj{"v": 1, "typ": nsHolder, "fleet": b.id, "principal": "bob", "key_fp": bobB.FP(), "kind": "native",
			"serial": 1, "enrolled": tNow - 86400, "not_after": tNow + 200*86400})
		return B64(Envelope(p, SSHSig(b.role["enrolment"], nsHolder, p, SigOpt{})))
	}()
	tombB := acc(b, gb, "serial", 2, "withdrawn", true)
	peerRule := rule("ssh-plc-peer", "partner-b/bob", "ssh", "10.0.3.10:22")
	pol := func(accs ...string) Obj {
		p := t.policy(n1, []any{rule("ssh-plc", "alice", "ssh", "10.0.3.10:22"), peerRule})
		// The peer's holder is only verifiable while an acceptance is in force (its peer_enrolment); a bundle without
		// one must not carry it, or the whole bundle is refused (section 5 step 11; red team 2026-12-06).
		holders := t.holders()
		for _, x := range accs {
			if x != tombB {
				holders = append(holders, hb)
				break
			}
		}
		p = withAccs(p, accs...).with("holders", holders)
		return p.with("limits", p["limits"].(Obj).with("cert_ttl_max_s", 86400))
	}
	ctx := "peer-node-1"
	t.context(ctx, n1, pol(acc(b, gb)))
	t.context("peer-node-1-entry-node-2", n1, pol(acc(b, gb, "entry_nodes", []string{"node-2"})))
	t.context("peer-node-1-stale-ca", n1, pol(acc(b, gb, "peer_cas", []any{Obj{"ca": b.issuer.Line(), "refresh_after": tNow - skew}})))
	t.context("peer-node-1-two-peers", n1, pol(acc(b, gb), acc(c, gc, "label", "partner-c", "principals", []string{"carl"})))

	// The ticket: segment 0 of fleet b (opaque here), segment 1 of fleet a.
	s0 := t.seg().with("fleet", b.id, "segs", 2, "home", b.id, "principal", "bob", "holder_key_fp", bobB.FP(),
		"to", Obj{"fleet": a.id, "group": "edge"})
	s1 := t.seg().with("seg", 1, "segs", 2, "home", b.id, "principal", "partner-b/bob", "holder_key_fp", bobB.FP(),
		"from", Obj{"fleet": b.id, "group": "edge"}, "to", Obj{"kind": "ssh", "rule": "ssh-plc-peer", "target": "10.0.3.10:22"})
	type pres struct {
		home    *fleet
		ca      *Key
		princ   string
		e0      []byte // segment 0 envelope override (raw bytes)
		mod1    Obj    // segment 1 changes
		signers []*Key // segment 1 signers
		opt     SigOpt
		source  string
		before  uint64
	}
	present := func(p pres) ([]byte, Obj) {
		if p.home == nil {
			p.home = b
		}
		if p.ca == nil {
			p.ca = p.home.issuer
		}
		if p.princ == "" {
			p.princ = "bob"
		}
		if p.signers == nil {
			p.signers, p.opt = []*Key{t.carol}, t.uv
		}
		if p.source == "" {
			p.source = "10.20.0.1"
		}
		if p.before == 0 {
			p.before = tT0 + 3600
		}
		x0 := s0.with("fleet", p.home.id, "home", p.home.id)
		x1 := s1.with("home", p.home.id, "from", Obj{"fleet": p.home.id, "group": "edge"})
		for k, v := range p.mod1 {
			x1[k] = v
		}
		segs, r := withRoute(x0, x1)
		e0 := t.sign(Enc(segs[0]), SigOpt{}, p.home.approv[0])
		if p.e0 != nil {
			e0 = p.e0
		}
		e1 := t.sign(Enc(segs[1]), p.opt, p.signers...)
		ctn := container([]string{p.home.id, a.id}, [][]byte{e0, e1}, r)
		cert := certBlob(bobB, p.ca, certOpt{Serial: 2001, KeyID: "jc1:" + p.home.id + ":issuer-" + p.home.name + ":" + t.tid,
			Principals: []string{p.princ}, After: tT0, Before: p.before, Ext: []certExt{{Name: "ticket-v1@" + extDom, Data: ctn}}})
		us := userSig(bobB, t.sid, p.princ, "ssh-ed25519-cert-v01@openssh.com", cert, nil)
		return cert, Obj{"sid": B64(t.sid), "user_sig": B64(us), "source": p.source, "user": p.princ}
	}
	add := func(object, class, slug, desc, cx string, p pres, code string, cases ...string) {
		in, args := present(p)
		g.add(&Vector{Object: object, Class: class, Slug: slug, Desc: desc, Context: cx, Op: "auth", Input: in, Args: args, Reason: code, Cases: cases})
	}
	tk := func(class, slug, desc string, p pres, code string, cases ...string) {
		add("ticket", class, slug, desc, ctx, p, code, cases...)
	}
	tk("valid", "peer-entry-v4", "fleet b's user at node-1 (second fleet), arriving from a peer_egress IPv4 address", pres{}, "", "F1", "T5")
	tk("valid", "peer-entry-v6", "the same, arriving from the peer_egress IPv6 address", pres{source: "[fd00:20::1]"}, "", "T5")
	tk("invalid", "peer-source-not-in-egress", "the same, arriving from an address outside peer_egress", pres{source: "10.20.0.2"}, reason.PathPredecessor, "T5")
	tk("invalid", "peer-source-v6-other-form", "arriving from [fd00:20:0:0:0:0:0:1] (not the canonical literal)", pres{source: "[fd00:20:0:0:0:0:0:1]"}, reason.PathPredecessor, "T5")
	tk("invalid", "segment-for-a-signed-by-b", "segment 1 (fleet a) signed by fleet b's own approver, no template", pres{signers: []*Key{b.approv[0]}, opt: SigOpt{}}, reason.SigKeyUnknown, "T3")
	tk("invalid", "peer-approver-without-template", "segment 1 signed by a peer approver of the acceptance, no template", pres{signers: []*Key{erin}, opt: SigOpt{}}, reason.ApprovalsInsufficient, "T3")
	tk("valid", "template-equal", "segment 1 riding the acceptance template, signed by the peer approver", pres{signers: []*Key{erin}, opt: SigOpt{}, mod1: Obj{"template": "tpl-peer"}}, "", "6.3")
	// The segment passes the rule step (its own to matches ssh-plc-peer) and differs from the named template only in
	// to.target, so the template check at step 10 decides (red team 2026-12-06: a differing path stopped at step 9).
	tk("invalid", "template-differing", "segment 1 names template tpl-peer-other, whose to.target differs", pres{signers: []*Key{erin}, opt: SigOpt{}, mod1: Obj{"template": "tpl-peer-other"}}, reason.TemplateMismatch, "6.3")
	tk("invalid", "home-ne-cert-peer", "home is fleet c, the certificate is from fleet b's CA", pres{home: c, ca: b.issuer}, reason.CertCaUnknown, "F5")
	tk("invalid", "foreign-segment-not-json", "segment 0 is not JSON: node-1 cannot hash its payload for prev", pres{e0: []byte("not json")}, reason.TicketChain, "SF-4")
	tk("invalid", "peer-principal-mismatch", "segment 1 names partner-b/carl, the certificate bob", pres{mod1: Obj{"principal": "partner-b/carl"}}, reason.TicketPrincipalMismatch, "F1")

	ac := func(class, slug, desc, cx string, p pres, code string, cases ...string) {
		add("acceptance", class, slug, desc, cx, p, code, cases...)
	}
	ac("invalid", "f1-local-looking-principal", "a peer certificate for alice, a name of the accepting fleet", ctx, pres{princ: "alice", mod1: Obj{"principal": "partner-b/alice"}}, reason.PeerPrincipalUnmapped, "F1")
	ac("invalid", "f1-unlisted-principal", "a peer certificate for a principal the acceptance does not list", ctx, pres{princ: "mallory", mod1: Obj{"principal": "partner-b/mallory"}}, reason.PeerPrincipalUnmapped, "F1")
	ac("invalid", "f2-8h-cert-under-4h-cap", "an 8 h peer certificate under a 4 h cert_ttl_max_s", ctx, pres{before: tT0 + 8*3600}, reason.LifetimeExceeded, "F2")
	ac("invalid", "f4-node-not-entry-node", "node-1 is not in entry_nodes", "peer-node-1-entry-node-2", pres{}, reason.EntryNodeNotAllowed, "F4")
	ac("invalid", "f5-ca-of-another-peer", "home fleet b, certificate from fleet c's CA (also accepted)", "peer-node-1-two-peers", pres{ca: c.issuer}, reason.CertCaUnknown, "F5")
	ac("invalid", "stale-peer-ca", "now is the CA's refresh_after + skew_s", "peer-node-1-stale-ca", pres{}, reason.PeerCaStale, "F5")

	// Withdrawal and suspension (F3, SF-8): sequences that load a new bundle between two authentications.
	in, args := present(pres{})
	authOK := Step{Op: "auth", Input: in, Args: args}
	load := func(p Obj) Step { return Step{Op: "apply", Input: t.bundleEnv(n1, p, tBIssued+3600, 2)} }
	tomb := tombB
	g.add(&Vector{Object: "acceptance", Class: "sequence", Slug: "left-out-of-next-bundle", Context: ctx, Cases: []string{"F3"},
		Desc:  "peer user accepted; the next bundle leaves the acceptance out; the same certificate is refused",
		Steps: []Step{authOK, load(pol()), {Op: "auth", Input: in, Args: args, Reason: reason.AcceptanceMissing}}})
	g.add(&Vector{Object: "acceptance", Class: "sequence", Slug: "certificate-after-tombstone", Context: ctx, Cases: []string{"F3", "SF-8"},
		Desc:  "peer user accepted; the next bundle carries the tombstone; the same certificate is refused",
		Steps: []Step{authOK, load(pol(tomb)), {Op: "auth", Input: in, Args: args, Reason: reason.AcceptanceMissing}}})
	g.question("After an acceptance is left out or withdrawn the node still knows the peer's CA from its persisted " +
		"acceptance state, so a later certificate from it is acceptance_missing rather than cert_ca_unknown (step 4).")

	// Bundle open-time rows: the auth succeeds, the open is decided by the bundle's time policy.
	ok := rule("ssh-plc", "alice", "ssh", "10.0.3.10:22")
	segs, r := withRoute(t.seg())
	c1 := container([]string{a.id}, [][]byte{t.sign(Enc(segs[0]), t.uv, t.carol)}, r)
	ain, aargs := t.auth(t.alice, "alice", c1, "10.30.0.5")
	authA := Step{Op: "auth", Input: ain, Args: aargs}
	open := func(code string, synced *bool) Step {
		s := Step{Op: "open", Input: []byte{}, Args: Obj{"open_target": "10.0.3.10:22"}, Reason: code}
		if synced != nil {
			s.Args["synced"] = *synced
		}
		return s
	}
	base := t.policy(n1, []any{ok})
	stale := int64(tNow - 6*86400) // warn_after (issued + 5 d) is a day ago, not_after (issued + 7 d) a day ahead
	t.contextAt("bundle-stale-serve", n1, base, stale)
	t.contextAt("bundle-stale-refuse", n1, base.with("on_stale", "refuse"), stale)
	// not_after is issued + 7 d: tNow is one second before not_after + skew_s (N8, S3)
	t.contextAt("bundle-last-second", n1, base, int64(tNow-7*86400-skew+1))
	t.context("bundle-unsynced-refuse", n1, base.with("on_unsynced", "refuse"))
	t.context("bundle-unsynced-serve", n1, base)
	t.context("bundle-deny-past-until", n1, base.with("deny", []any{Obj{"t": "cert", "ca": a.issuer.FP(), "serial": 1001, "until": tNow - 30*86400}}))
	f, tr := false, true
	bs := func(slug, desc, cx string, cases []string, steps ...Step) {
		g.add(&Vector{Object: "bundle", Class: "sequence", Slug: slug, Desc: desc, Context: cx, Cases: cases, Steps: steps})
	}
	bs("past-warn-after-serve", "past warn_after with on_stale serve: the open continues", "bundle-stale-serve", []string{"S3"}, authA, open("", nil))
	bs("past-warn-after-stale-refuse", "past warn_after with on_stale refuse: the open is refused", "bundle-stale-refuse", []string{"S3"}, authA, open(reason.BundleStale, nil))
	expired := open(reason.BundleExpired, nil)
	expired.Now = tNow + 1
	bs("past-not-after-expired", "at the bundle's not_after + skew_s a ticketed open is refused "+
		"(only break-glass works past not_after)", "bundle-last-second", []string{"S3", "N8"}, authA, expired)
	bs("not-after-last-second", "one second before the bundle's not_after + skew_s the open continues",
		"bundle-last-second", []string{"S3", "N8"}, authA, open("", nil))
	bs("unsynced-refuse", "on_unsynced refuse with an unsynchronised clock", "bundle-unsynced-refuse", []string{"SF-18"}, authA, open(reason.TimeUnsynced, &f))
	bs("unsynced-serve", "on_unsynced serve with an unsynchronised clock", "bundle-unsynced-serve", []string{"SF-18"}, authA, open("", &f))
	bs("synced-refuse-policy", "on_unsynced refuse with a synchronised clock", "bundle-unsynced-refuse", []string{"SF-18"}, authA, open("", &tr))
	g.add(&Vector{Object: "bundle", Class: "sequence", Slug: "deny-past-until-still-enforced", Context: "bundle-deny-past-until", Cases: []string{"SF-29"},
		Desc: "a deny entry whose until is a month past still refuses the certificate it names", Steps: []Step{
			{Op: "auth", Input: ain, Args: aargs, Reason: reason.DenyListed}, {Op: "auth", Input: ain, Args: aargs, Now: tNow + 60, Reason: reason.DenyListed}}})
	bs("floor-clock-regress", "bundle issued T; synced clock at T + 5 d; then a clock at T + 1 d: refused", "bundle-unsynced-serve", []string{"SF-18"},
		Step{Op: "set_clock", Input: []byte{}, Args: Obj{"synced": true}, Now: tBIssued + 5*86400},
		Step{Op: "auth", Input: ain, Args: aargs, Now: tBIssued + 86400, Reason: reason.ClockRegress})
	g.question("The SF-18 floor sequence uses op `set_clock` with `args.synced` and the step's `now`; a later step whose " +
		"`now` is below the floor is clock_regress, whatever the certificate's own window says.")
}
