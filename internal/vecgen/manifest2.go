package vecgen

import (
	"bytes"
	"sort"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// manifestSpecific emits the manifest row of section 17.4 beyond the generic matrix.
func (g *Gen) manifestSpecific(a, b *fleet, g1 []byte, m2 Obj) {
	r1, r2 := a.roots[0], a.roots[1]
	p2 := Enc(m2)
	sign := func(p []byte, keys ...*Key) []byte {
		sigs := make([][]byte, len(keys))
		for i, k := range keys {
			sigs[i] = SSHSig(k, nsManifest, p, SigOpt{})
		}
		return Envelope(p, sigs...)
	}
	add := func(class, slug, desc, ctx string, in []byte, code string, cases ...string) *Vector {
		v := &Vector{Object: "manifest", Class: class, Slug: slug, Desc: desc, Context: ctx, Op: "load", Input: in, Reason: code, Cases: cases}
		g.add(v)
		return v
	}
	ctx := "fleet-a-m1"
	ok := func(slug, desc string, m Obj, warn []string, cases ...string) {
		v := add("valid", slug, desc, ctx, sign(Enc(m), r1, r2), "", cases...)
		v.Warnings = warn
	}
	bad := func(slug, desc string, m Obj, code string, cases ...string) {
		add("invalid", slug, desc, ctx, sign(Enc(m), r1, r2), code, cases...)
	}

	// Genesis attacks (SF-1): the forged genesis claims fleet a's id.
	lowest := append([]*Key(nil), a.roots...)
	sort.Slice(lowest, func(i, j int) bool { return bytes.Compare(lowest[i].Blob(), lowest[j].Blob()) < 0 })
	attacker := g.kr.Ed("attacker-root", "attacker")
	forged := a.manifest(1, "", tG1Issued, tG1After).with("root", roleObj(1, lowest[0], attacker))
	fp := Enc(forged)
	kchg := a.manifest(1, "", tG1Issued, tG1After).with("root", roleObj(1, a.roots...))
	kp := Enc(kchg)
	g.context("fleet-a-forged-pin", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(fp)})
	g.context("fleet-a-kchanged-pin", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(kp)})
	add("invalid", "genesis-extra-root", "victim's lowest root plus an attacker key under the victim's id, true pin", "fleet-a-genesis", sign(fp, attacker), reason.GenesisMismatch, "W1")
	add("invalid", "genesis-extra-root-forged-pin", "the same forged genesis when the context pins its digest", "fleet-a-forged-pin", sign(fp, attacker), reason.FleetIDMismatch, "W1")
	add("invalid", "genesis-k-changed", "the victim's roots with k changed to 1 under the victim's id, true pin", "fleet-a-genesis", sign(kp, r1), reason.GenesisMismatch, "W1")
	add("invalid", "genesis-k-changed-forged-pin", "the same k-changed genesis when the context pins its digest", "fleet-a-kchanged-pin", sign(kp, r1), reason.FleetIDMismatch, "W1")

	// Rotation and the chain.
	n1, n2, n3 := g.kr.Ed("root-a-new1", "root"), g.kr.Ed("root-a-new2", "root"), g.kr.Ed("root-a-new3", "root")
	rot := Enc(m2.with("root", roleObj(2, n1, n2, n3)))
	add("valid", "rotation-old-and-new", "new root set, signed by two old and two new roots", ctx, sign(rot, r1, r2, n1, n2), "", "U2")
	add("invalid", "rotation-new-only", "new root set signed by the new roots only", ctx, sign(rot, n1, n2), reason.SigKeyUnknown, "U2")
	add("invalid", "rotation-new-plus-one-old", "new root set signed by two new roots and one old root", ctx, sign(rot, r1, n1, n2), reason.SigThreshold, "U2")
	add("invalid", "rotation-new-k-short", "old roots meet k but only one of the new roots signs (new k is 2)", ctx, sign(rot, r1, r2, n1), reason.SigThreshold, "U2")
	g.question("Decided 2026-12-06 (VQ14): the step-3 key set of a manifest is the stored root set, so a rotation " +
		"signed by the new roots only is sig_key_unknown; step 11 checks both the stored root.k and the payload's own " +
		"root.k against its own root set (sig_threshold when either is short).")
	bad("serial-skipped", "serial 3 directly after serial 1", m2.with("serial", 3), reason.ManifestChain, "U2")
	bad("prev-wrong", "prev is not the digest of the stored manifest", m2.with("prev", Digest([]byte("other"))), reason.ManifestChain, "U2")
	m3 := a.manifest(3, Digest(p2), tM2Issued+30*86400, tM2After+30*86400)
	g.context("fleet-a-m2", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1), "manifests": []string{B64(g1), B64(p2)}})
	add("invalid", "serial-rollback", "the serial 1 manifest presented after serial 2", "fleet-a-m2", sign(g1, r1, r2), reason.SerialRollback, "U2")
	add("invalid", "serial-conflict", "serial 2 again with other bytes", "fleet-a-m2", sign(Enc(m2.with("checkpoint_interval_s", 7200)), r1, r2), reason.SerialConflict, "U2")
	g.question("Section 4.1 lists 'serial not above the stored high-water' (serial_rollback) before 'same serial, " +
		"different digest' (serial_conflict), which makes the second unreachable. The generator reads rollback as " +
		"strictly below the high-water and gives an equal serial with other bytes serial_conflict.")
	add("invalid", "log-origin-changed-at-serial-2", "serial 2 with another log_origin host", ctx,
		sign(Enc(a.atOrigin(m2, "logs2.a.example/jumpcheck/"+a.id)), r1, r2), reason.ManifestChain, "U2")

	// Sequences.
	g.add(&Vector{Object: "manifest", Class: "sequence", Slug: "chain-of-three-applied-in-order", Context: "fleet-a-genesis",
		Desc: "genesis, serial 2 and serial 3 applied in order", Cases: []string{"U2"}, Steps: []Step{
			{Op: "load", Input: sign(g1, r1, r2)}, {Op: "load", Input: sign(p2, r1, r2)}, {Op: "load", Input: sign(Enc(m3), r1, r2)}}})
	g.add(&Vector{Object: "manifest", Class: "sequence", Slug: "chain-middle-withheld", Context: "fleet-a-genesis",
		Desc: "genesis then serial 3 without serial 2", Cases: []string{"U2"}, Steps: []Step{
			{Op: "load", Input: sign(g1, r1, r2)}, {Op: "load", Input: sign(Enc(m3), r1, r2), Reason: reason.ManifestChain}}})

	// Key slots (SF-31): one raw key in two slots.
	bad("key-in-two-roles", "the bundle key also listed as the federation key", m2.with("federation", roleObj(1, a.role["bundle"])), reason.FieldInvalid, "C1")
	ap := g.kr.Ed("approver-a-plain", "approver")
	bad("ca-equals-approver-key", "the issuer CA key is also an approver key", m2.with(
		"issuers", []any{Obj{"id": "issuer-a", "ca": ap.Line()}},
		"approvers", []any{Obj{"id": "approver-a1", "type": "fido", "subject": "alice", "key": ap.Line(), "uv": true}}), reason.FieldInvalid, "C1")
	r1sk := &Key{Name: r1.Name, Kind: KindSK, App: "ssh:", Pub: r1.Pub} // r1's raw key as an sk key (not a new test key)
	bad("root-key-two-encodings", "one root key as ssh-ed25519 and as sk-ssh-ed25519 (same raw key)", m2.with("root", Obj{"k": 2, "keys": set(r1.Line(), r1sk.Line(), r2.Line())}), reason.FieldInvalid, "C1")
	g.question("'The same root key twice under two encodings' is generated as one raw Ed25519 key written once as " +
		"ssh-ed25519 and once as sk-ssh-ed25519 (rule 1 leaves an Ed25519 key a single encoding per type).")

	// Witness quorum (OD-12, H7).
	wk := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			w := g.kr.Ed("witness-a-q"+itoa(i+1), "witness")
			out[i] = VKey(w.Name+".example", 0x04, w.Pub)
		}
		return set(out...)
	}
	warn := []string{reason.QuorumBelowMajority}
	ok("witness-k-1-of-2", "witness k 1 of 2: accepted with a warning", m2.with("witnesses", Obj{"k": 1, "keys": wk(2)}), warn, "H7")
	ok("witness-k-2-of-4", "witness k 2 of 4: accepted with a warning", m2.with("witnesses", Obj{"k": 2, "keys": wk(4)}), warn, "H7")
	ok("witness-k-2-of-3", "witness k 2 of 3: accepted, no warning", m2.with("witnesses", Obj{"k": 2, "keys": wk(3)}), nil, "H7")
	bad("witness-k-0", "witness k 0", m2.with("witnesses", Obj{"k": 0, "keys": wk(2)}), reason.FieldInvalid, "H5")
	bad("witness-k-n-plus-1", "witness k 3 of 2", m2.with("witnesses", Obj{"k": 3, "keys": wk(2)}), reason.FieldInvalid, "H5")

	// Approver keys.
	web := g.kr.SK("approver-a-web", "approver", "https://approve.a.example")
	bad("approver-sk-app-not-ssh", "an approver sk key whose application does not start with ssh:", m2.with(
		"approvers", []any{Obj{"id": "approver-a1", "type": "fido", "subject": "alice", "key": web.Line(), "uv": true}}), reason.FieldInvalid, "J4")

	// Time-reset keys (OD-10).
	ok("timereset-software-key", "timereset role holds a plain ssh-ed25519 key", m2, nil, "S8")
	trsk := g.kr.SK("timereset-a-sk", "timereset", "ssh:")
	ok("timereset-sk-and-software-k2", "timereset k 2 with one sk and one software key", m2.with("timereset", roleObj(2, a.role["timereset"], trsk)), nil, "S8")
	bad("timereset-key-is-bundle-key", "the timereset key is the bundle key", m2.with("timereset", roleObj(1, a.role["bundle"])), reason.FieldInvalid, "S8")
	ctlAsSSH := &Key{Name: "ctl-log-a", Kind: KindEd, Pub: a.ctlLog.Pub}
	bad("timereset-key-is-ctl-log-key", "the timereset key is the ctl log key (SSH key and vkey of one raw key)", m2.with("timereset", Obj{"k": 1, "keys": []string{ctlAsSSH.Line()}}), reason.FieldInvalid, "S8")
	v := add("invalid", "timereset-key-in-keystore", "loading controller holds the timereset private key", ctx, sign(p2, r1, r2), reason.TimeresetKeyOnline, "S8")
	v.Args = Obj{"keystore": set(a.role["timereset"].Name, a.role["bundle"].Name)}
	t2, t3 := g.kr.Ed("timereset-a2", "timereset"), g.kr.Ed("timereset-a3", "timereset")
	bad("ctl-vkey-513", "a ctl_log_vkey of 513 characters", m2.with("ctl_log_vkey", a.origin+"/ctl+"+strings.Repeat("v", 508-len(a.origin))), reason.SizeExceeded, "V1")
	ok("role-uv-true", "a role with an explicit uv true", m2.with("enrolment", roleObj(1, a.role["enrolment"]).with("uv", true)), nil, "SF-2")
	bad("role-uv-not-bool", "a role with uv as a string", m2.with("enrolment", roleObj(1, a.role["enrolment"]).with("uv", "yes")), reason.FieldInvalid, "SF-2")
	bad("timereset-k-3", "timereset k 3", m2.with("timereset", roleObj(3, a.role["timereset"], t2, t3)), reason.FieldInvalid, "S8")

	// maintainer is required from draft 7, k 1 or 2 (policy approval, PA-14).
	bad("maintainer-missing", "a manifest without the maintainer role", m2.with("maintainer", nil), reason.FieldMissing, "PA")
	mk2, mk3 := g.kr.Ed("maintainer-a2", "maintainer"), g.kr.Ed("maintainer-a3", "maintainer")
	ok("maintainer-k-2", "maintainer k 2 of 3", m2.with("maintainer", roleObj(2, a.role["maintainer"], mk2, mk3)), nil, "PA")
	bad("maintainer-k-3", "maintainer k 3 of 3", m2.with("maintainer", roleObj(3, a.role["maintainer"], mk2, mk3)), reason.FieldInvalid, "PA")

	// witness_parties (draft 7, inventory 19): the root declares who runs each witness key, each exactly once.
	w2 := wk(2)
	wp := func(party, trust string, keys ...string) []any {
		out := []any{}
		for _, k := range keys {
			out = append(out, Obj{"key": k, "party": party, "trust": trust})
		}
		return out
	}
	m2w := m2.with("witnesses", Obj{"k": 2, "keys": w2})
	both := append(wp("Noordkust", "internal", w2[0]), wp("Certa Audit B.V.", "independent", w2[1])...)
	ok("witness-parties", "witness_parties declaring an internal and an independent witness", m2w.with("witness_parties", both), nil, "WP")
	bad("witness-parties-missing-one", "witness_parties declaring one of two witnesses", m2w.with("witness_parties", wp("Noordkust", "internal", w2[0])), reason.FieldInvalid, "WP")
	bad("witness-parties-twice", "witness_parties declaring one witness twice", m2w.with("witness_parties", append(both, both[0])), reason.FieldInvalid, "WP")
	bad("witness-parties-other-key", "witness_parties naming a key that is not a witness", m2w.with("witness_parties", append(wp("Noordkust", "internal", w2[0]), wp("Noordkust", "internal", wk(3)[2])...)), reason.FieldInvalid, "WP")
	bad("witness-parties-trust-unknown", "witness_parties trust partner", m2w.with("witness_parties", append(wp("Noordkust", "partner", w2[0]), both[1])), reason.FieldInvalid, "WP")
	bad("witness-parties-party-space", "witness_parties party with a trailing space", m2w.with("witness_parties", append(wp("Noordkust ", "internal", w2[0]), both[1])), reason.FieldInvalid, "WP")
	bad("witness-parties-party-65", "witness_parties party of 65 characters", m2w.with("witness_parties", append(wp(strings.Repeat("N", 65), "internal", w2[0]), both[1])), reason.SizeExceeded, "WP")

	// log_origin grammar and the ctl vkey name (OD-7).
	origin := func(slug, desc, o string) {
		bad(slug, desc, a.atOrigin(m2, o), reason.FieldInvalid, "V1")
	}
	origin("log-origin-no-jumpcheck", "log_origin without /jumpcheck/", "logs.a.example/"+a.id)
	origin("log-origin-other-fleet-id", "log_origin with another fleet's id", "logs.a.example/jumpcheck/"+b.id)
	origin("log-origin-one-label-host", "log_origin with a one-label host", "logs/jumpcheck/"+a.id)
	origin("log-origin-upper-case-host", "log_origin with an upper-case host", "Logs.a.example/jumpcheck/"+a.id)
	bad("ctl-vkey-name-ne-origin", "ctl_log_vkey named under another path than log_origin + /ctl", m2.with("ctl_log_vkey", VKey(a.origin+"/control", 0x01, a.ctlLog.Pub)), reason.FieldInvalid, "V1")

	// Custody and openers (ADR-0019 OP5).
	opener := func(id string, key, log *Key) Obj {
		return Obj{"id": id, "key": key.Line(), "log_vkey": VKey(a.origin+"/"+id, 0x01, log.Pub)}
	}
	o2, l2 := g.kr.Ed("opener-a2", "opener"), g.kr.Ed("opn-log-a2", "opener_log")
	ok("custody-single-party", "custody single_party with one opener", m2.with("custody", "single_party"), nil, "Q4")
	keyless := m2.with("custody", "keyless")
	delete(keyless, "openers")
	ok("custody-keyless", "custody keyless without openers", keyless, nil, "Q4")
	ok("openers-two", "two openers, opn and opn-b, each with its own log", m2.with("openers", []any{opener("opn", a.opener, a.opnLog), opener("opn-b", o2, l2)}), nil, "Q4")
	bad("custody-unknown", "custody customer, which is no custody value", m2.with("custody", "customer"), reason.FieldInvalid, "Q4")
	bad("custody-keyless-with-opener", "custody keyless that still names an opener", m2.with("custody", "keyless"), reason.FieldInvalid, "Q4")
	noOpeners := m2.with()
	delete(noOpeners, "openers")
	bad("custody-opener-without-openers", "custody opener with no openers member", noOpeners, reason.FieldMissing, "Q4")
	five := make([]any, 5)
	for i := range five {
		five[i] = opener("opn-"+string(rune('a'+i))+"x", g.kr.Ed("opener-a-cap"+itoa(i), "opener"), g.kr.Ed("opn-log-a-cap"+itoa(i), "opener_log"))
	}
	bad("openers-five", "five openers where the cap is 4", m2.with("openers", five), reason.SizeExceeded, "Q4")
	bad("opener-id-not-opn", "an opener id that does not start with opn", m2.with("openers", []any{opener("open-1", a.opener, a.opnLog)}), reason.FieldInvalid, "Q4")
	bad("opener-id-twice", "two openers with the id opn", m2.with("openers", []any{opener("opn", a.opener, a.opnLog), opener("opn", o2, l2)}), reason.FieldInvalid, "Q4")
	bad("opener-log-vkey-name", "an opener log key named log_origin + /ctl-2 instead of its id",
		m2.with("openers", []any{opener("opn", a.opener, a.opnLog).with("log_vkey", VKey(a.origin+"/ctl-2", 0x01, a.opnLog.Pub))}), reason.FieldInvalid, "Q4")
	osk := g.kr.SK("opener-a-sk", "opener", "ssh:")
	bad("opener-key-sk", "an opener key of type sk-ssh-ed25519 (an online service key is ssh-ed25519)", m2.with("openers", []any{opener("opn", osk, a.opnLog)}), reason.FieldInvalid, "Q4")
	bad("opener-key-is-bundle-key", "the opener key is the bundle key", m2.with("openers", []any{opener("opn", a.role["bundle"], a.opnLog)}), reason.FieldInvalid, "C1")
	bad("opener-log-key-is-ctl-log-key", "the opener log key is the ctl log key", m2.with("openers", []any{opener("opn", a.opener, a.ctlLog)}), reason.FieldInvalid, "C1")
}
