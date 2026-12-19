package vecgen

import (
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const nsTimeReset = "jumpcheck-timereset-v1"

// tGlitch is the floor of a node whose clock jumped to 2099 and then came back (case S6).
const tGlitch = 4070908800 // 2099-01-01

// timeresetVectors: the time reset of section 9, judged as node-1 judges it (op reset), and the follow-up bundle
// (op apply). The context is node-1 after a forward clock glitch: its floor is in 2099, its clock in 2026.
func (g *Gen) timeresetVectors() {
	t := g.newTicketKit()
	a := t.a
	n1 := t.ns[0]
	plc := rule("ssh-plc", "alice", "ssh", "10.0.3.10:22")
	pol := t.policy(n1, []any{plc})
	nonce := B64(sum("reset-nonce:node-1")[:16])
	// ctx writes a context of node-1 holding a serial-1 bundle around pol and returns that bundle's digest.
	ctx := func(name string, pol Obj, manifests ...[]byte) string {
		ms := []string{B64(t.g1), B64(t.p2)}
		for _, m := range manifests {
			ms = append(ms, B64(m))
		}
		benv := t.bundleEnv(n1, pol, tBIssued, 1)
		be, err := envelope.Parse(benv, 1<<21)
		if err != nil {
			panic(err)
		}
		g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(t.g1), "manifests": ms,
			"topologies": []string{B64(t.t1)}, "node": n1.id, "version": "1.1.0", "bundle": B64(benv),
			"reset_nonce": nonce, "build_time": tG1Issued, "floor": tGlitch})
		return Digest(be.Payload)
	}
	bd := ctx("timereset-a", pol)
	// A fleet with a second person: manifest 3 sets the timereset role to k = 2 of two keys.
	tr2 := g.kr.Ed("timereset-a2", "timereset")
	m3 := Enc(a.manifest(3, Digest(t.p2), tBIssued-3600, tBIssued+300*86400).with("approvers", []any{
		Obj{"id": "agent-node-1", "type": "agent", "subject": "node:node-1", "key": t.agent.Line(), "uv": false},
		Obj{"id": "approver-alice", "type": "fido", "subject": "alice", "key": t.aliceAp.Line(), "uv": false},
		Obj{"id": "approver-carol", "type": "fido", "subject": "carol", "key": t.carol.Line(), "uv": true},
		Obj{"id": "approver-dave", "type": "fido", "subject": "dave", "key": t.dave.Line(), "uv": false},
	}, "timereset", roleObj(2, a.role["timereset"], tr2)))
	bd2 := ctx("timereset-a-k2", pol.with("manifest", Obj{"serial": 3, "digest": Digest(m3)}), m3)
	base := Obj{"v": 1, "typ": nsTimeReset, "fleet": a.id, "node": "node-1", "nonce": nonce,
		"bundle": Obj{"serial": 1, "digest": bd}, "new_floor": tBIssued, "max_issued": tNow + 3600,
		"reason": "clock_glitch", "issued": tNow - 60}
	k2 := base.with("bundle", Obj{"serial": 1, "digest": bd2})
	sign := func(p Obj, keys ...*Key) []byte {
		pb := Enc(p)
		var sigs [][]byte
		for _, k := range keys {
			sigs = append(sigs, SSHSig(k, nsTimeReset, pb, SigOpt{}))
		}
		return Envelope(pb, sigs...)
	}
	tr := a.role["timereset"]
	add := func(ctxName, class, slug, desc string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "timereset", Class: class, Slug: slug, Desc: desc, Context: ctxName, Op: "reset", Input: in,
			Reason: code, Cases: cases})
	}
	add("timereset-a", "valid", "year-2099-glitch", "lowers node-1's 2099 floor to its bundle's issued time", sign(base, tr), "", "S6", "W1")
	add("timereset-a", "valid", "at-build-time", "new_floor exactly the build time", sign(base.with("new_floor", tG1Issued), tr), "", "S6")
	add("timereset-a", "valid", "restore", "reason restore, max_issued equal to new_floor",
		sign(base.with("reason", "restore", "max_issued", tBIssued), tr), "", "S6")
	add("timereset-a-k2", "valid", "two-of-two", "k = 2: both timereset keys sign", sign(k2, tr, tr2), "", "S6", "S8")
	add("timereset-a", "invalid", "root-signed", "signed by a root key, not the timereset role", sign(base, a.roots[0]),
		reason.SigKeyUnknown, "S6", "W1")
	add("timereset-a", "invalid", "bundle-key", "signed by the bundle key", sign(base, a.role["bundle"]), reason.SigKeyUnknown, "S6")
	add("timereset-a", "invalid", "wrong-namespace", "signed in the heartbeat namespace",
		Envelope(Enc(base), SSHSig(tr, nsHeartbeat, Enc(base), SigOpt{})), reason.SigNamespace, "W2")
	add("timereset-a", "invalid", "wrong-fleet", "fleet b's id", sign(base.with("fleet", t.b.id), tr), reason.WrongFleet, "W1")
	add("timereset-a", "invalid", "unknown-critical", "crit names an unknown member", sign(base.with("crit", set("group"),
		"group", "edge"), tr), reason.UnknownCritical, "W3")
	for _, c := range critCases()[1:] {
		add("timereset-a", "invalid", c.slug, "a time reset with "+c.desc, sign(c.mod(base), tr), c.code, "W3")
	}
	add("timereset-a", "invalid", "other-node", "a reset for node-3", sign(base.with("node", "node-3"), tr), reason.WrongNode, "S6")
	add("timereset-a", "invalid", "stale-nonce", "a nonce that is not the latest heartbeat's",
		sign(base.with("nonce", B64(sum("reset-nonce:old")[:16])), tr), reason.ResetNonce, "S6")
	add("timereset-a", "invalid", "other-bundle", "names bundle serial 2, which node-1 does not hold",
		sign(base.with("bundle", Obj{"serial": 2, "digest": bd}), tr), reason.ManifestMismatch, "S6")
	add("timereset-a", "invalid", "other-digest", "names serial 1 with another digest",
		sign(base.with("bundle", Obj{"serial": 1, "digest": Digest([]byte("other"))}), tr), reason.ManifestMismatch, "S6")
	add("timereset-a", "invalid", "below-build-time", "new_floor one second before the build time",
		sign(base.with("new_floor", tG1Issued-1), tr), reason.ResetFloor, "S6")
	add("timereset-a", "invalid", "raises-floor", "new_floor at the current floor: a reset only lowers it",
		sign(base.with("new_floor", tGlitch, "max_issued", tGlitch), tr), reason.ResetFloor, "S6")
	add("timereset-a", "invalid", "max-below-floor", "max_issued below new_floor",
		sign(base.with("max_issued", tBIssued-1), tr), reason.ResetFloor, "S6")
	add("timereset-a-k2", "invalid", "one-of-two", "k = 2 with one signature", sign(k2, tr), reason.SigThreshold, "S6", "S8")
	add("timereset-a", "invalid", "nonce-long", "a nonce of 17 bytes (over its fixed length)", sign(base.with("nonce", B64(sum("n")[:17])), tr),
		reason.SizeExceeded, "S6")
	add("timereset-a", "invalid", "reason-unknown", "reason outside the enum", sign(base.with("reason", "operator"), tr),
		reason.FieldInvalid, "S6")
	add("timereset-a", "invalid", "no-max-issued", "max_issued missing", sign(base.with("max_issued", nil), tr),
		reason.FieldMissing, "S6")
	reset := sign(base, tr)
	follow := func(issued int64) []byte { return t.bundleEnv(n1, pol, issued, 2) }
	seq := func(slug, desc string, steps []Step, cases ...string) {
		g.add(&Vector{Object: "timereset", Class: "sequence", Slug: slug, Desc: desc, Context: "timereset-a", Cases: cases,
			Steps: steps})
	}
	seq("then-follow-up", "the reset, then a serial-2 bundle issued inside its bounds", []Step{{Op: "reset", Input: reset},
		{Op: "apply", Input: follow(tNow - 600)}}, "S6")
	seq("glitched-bundle-refused", "the reset, then a bundle pre-signed under the 2099 clock", []Step{{Op: "reset", Input: reset},
		{Op: "apply", Input: follow(tGlitch), Reason: reason.ResetFloor}}, "S6")
	seq("bundle-below-new-floor", "the reset, then a bundle issued before new_floor", []Step{{Op: "reset", Input: reset},
		{Op: "apply", Input: follow(tBIssued - 600), Reason: reason.ResetFloor}}, "S6")
	seq("replayed", "the same reset twice: the first replaced the nonce", []Step{{Op: "reset", Input: reset},
		{Op: "reset", Input: reset, Reason: reason.ResetNonce}}, "S6")
	g.question("Time reset contexts add `reset_nonce` (the node's current nonce), `build_time` (the binary's build " +
		"time) and `floor` (the persisted floor before the context bundle is applied); section 9 names the values, not " +
		"the context members. A follow-up bundle outside the reset's bounds is refused with reset_floor before the " +
		"bundle's own window (step 9), so a bundle pre-signed under the glitched clock gets the reset's code.")
}
