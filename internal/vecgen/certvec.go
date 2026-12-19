package vecgen

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// afterType returns the key blob without its leading type string.
func afterType(blob []byte) []byte {
	n := binary.BigEndian.Uint32(blob)
	return blob[4+n:]
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// certVectors: the certificate row of section 17.4 except the ECDSA signature set, which needs a valid
// browser-origin path through a delegation (section 12) and lands with the delegation object.
func (g *Gen) certVectors() {
	t := g.newTicketKit()
	a, b := t.a, t.b
	n1, n3 := t.ns[0], t.ns[2]
	plc := rule("ssh-plc", "alice", "ssh", "10.0.3.10:22")
	brw := rule("ssh-plc-browser", "alice", "ssh", "10.0.3.10:22").with("origins", []string{"browser", "native"})
	hop := rule("hop-inner", "alice", "hop", "inner")
	main := t.policy(n1, []any{hop, plc})
	ctx := "cert-node-1"
	t.context(ctx, n1, main)
	t.context("cert-node-1-bg-front", n1, main.with("break_glass", Obj{"max_after_s": 3600, "rules": []string{"ssh-plc"},
		"via_front": true}))
	t.context("cert-node-1-bg-front-false", n1, main.with("break_glass", Obj{"max_after_s": 3600,
		"rules": []string{"ssh-plc"}, "via_front": false}))
	t.context("cert-node-1-bg-sources", n1, main.with("break_glass", Obj{"max_after_s": 3600,
		"rules": []string{"ssh-plc"}, "via_front": true, "sources": []string{"10.30.0.0/24"}}))
	t.context("cert-node-1-browser", n1, t.policy(n1, []any{hop, plc, brw}))
	t.context("cert-node-3", n3, t.policy(n3, []any{rule("ssh-plc-inner", "alice", "ssh", "10.0.3.10:22").with("pred", []string{"edge"})}))
	const maxSerial = uint64(1)<<53 - 1
	t.context("cert-node-1-deny", n1, main.with("deny", []any{
		Obj{"t": "cert", "ca": a.issuer.FP(), "serial": 1001, "until": tNow + 86400},
		Obj{"t": "cert", "ca": a.issuer.FP(), "serial": maxSerial, "until": tNow + 86400}}))
	t.context("cert-node-1-deny-key", n1, main.with("deny", []any{Obj{"t": "key", "key": t.alice.FP(), "until": tNow + 86400}}))

	segs, r := withRoute(t.seg())
	tc := container([]string{a.id}, [][]byte{t.sign(Enc(segs[0]), t.uv, t.carol)}, r)
	base := func() certOpt {
		return certOpt{Serial: 1001, KeyID: "jc1:" + a.id + ":issuer-a:" + t.tid, Principals: []string{"alice"},
			After: tT0, Before: tT0 + 3600, Ext: []certExt{{Name: "ticket-v1@" + extDom, Data: tc}}}
	}
	type auth struct {
		key, sigKey, ca *Key
		alg, user       string
		flags           *byte
		sid             []byte
		noSig           bool
		source          string
	}
	present := func(o certOpt, au auth) ([]byte, Obj) {
		if au.key == nil {
			au.key = t.alice
		}
		if au.sigKey == nil {
			au.sigKey = au.key
		}
		if au.ca == nil {
			au.ca = a.issuer
		}
		if au.alg == "" {
			au.alg = "ssh-ed25519-cert-v01@openssh.com"
			if au.key.Kind == KindSK {
				au.alg = "sk-ssh-ed25519-cert-v01@openssh.com"
			}
		}
		if au.user == "" {
			au.user = "alice"
		}
		if au.sid == nil {
			au.sid = t.sid
		}
		if au.source == "" {
			au.source = "10.30.0.5"
		}
		cert := certBlob(au.key, au.ca, o)
		args := Obj{"sid": B64(au.sid), "source": au.source, "user": au.user}
		if !au.noSig {
			sk := au.sigKey
			if sk.Priv == nil {
				sk = t.alice // a key without a private part (malformed): sign with alice; refused earlier anyway
			}
			args["user_sig"] = B64(userSig(sk, au.sid, au.user, au.alg, cert, au.flags))
		}
		return cert, args
	}
	add := func(class, slug, desc, c string, in []byte, args Obj, code string, cases ...string) *Vector {
		v := &Vector{Object: "certificate", Class: class, Slug: slug, Desc: desc, Context: c, Op: "auth", Input: in, Args: args, Reason: code, Cases: cases}
		g.add(v)
		return v
	}
	cv := func(class, slug, desc, c string, o certOpt, au auth, code string, cases ...string) *Vector {
		in, args := present(o, au)
		return add(class, slug, desc, c, in, args, code, cases...)
	}
	mod := func(f func(*certOpt)) certOpt { o := base(); f(&o); return o }

	cv("valid", "minimal", "an Ed25519 user certificate with one principal and a ticket", ctx, base(), auth{}, "", "Z1")
	skU := g.kr.SK("holder-a-alice-sk", "holder", "ssh:")
	g.gap("certificate", "a valid sk certificate (needs a holder for the sk key in the policy; the sk rows below are refusals)")

	// Type string (step 2) and key types (X3).
	in := certBlob(t.alice, a.issuer, mod(func(o *certOpt) { o.CertType = 2 }))
	_, args := present(base(), auth{})
	add("invalid", "host-certificate", "certificate type host (2)", ctx, in, args, reason.CertType, "X3")
	add("invalid", "plain-ed25519-key", "a plain ssh-ed25519 key instead of a certificate", ctx, t.alice.Blob(), args, reason.CertType, "X3")
	add("invalid", "plain-sk-key", "a plain sk-ssh-ed25519 key instead of a certificate", ctx, skU.Blob(), args, reason.CertType, "X3")
	p256 := g.kr.P256("user-a-p256", "user")
	add("invalid", "plain-p256-key", "a plain ecdsa-sha2-nistp256 key", ctx, p256.Blob(), args, reason.CertKeyType, "X3")
	rsa := g.kr.RSA("user-a-rsa", "user")
	cv("invalid", "rsa-key", "an ssh-rsa certificate", ctx, mod(func(o *certOpt) { o.Type = "ssh-rsa-cert-v01@openssh.com"; o.KeyBody = afterType(rsa.Blob()) }), auth{}, reason.CertKeyType, "X3")
	p384body := sshString(sshString(nil, []byte("nistp384")), append([]byte{4}, make([]byte, 96)...))
	cv("invalid", "p384-certificate", "an ecdsa-sha2-nistp384 certificate", ctx, mod(func(o *certOpt) { o.Type = "ecdsa-sha2-nistp384-cert-v01@openssh.com"; o.KeyBody = p384body }), auth{}, reason.CertKeyType, "X3")
	p256body := afterType(p256.Blob())
	cv("invalid", "sk-ecdsa-certificate", "an sk-ecdsa-sha2-nistp256 certificate", ctx, mod(func(o *certOpt) {
		o.Type = "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
		o.KeyBody = append(append([]byte(nil), p256body...), sshString(nil, []byte("ssh:"))...)
	}), auth{}, reason.CertKeyType, "X3")
	cv("invalid", "p256-ca", "a certificate whose CA key is ecdsa-sha2-nistp256", ctx, mod(func(o *certOpt) { o.CABlob = p256.Blob() }), auth{}, reason.CertKeyType, "X3")
	cv("invalid", "ca-is-certificate", "a CA key that is itself a certificate", ctx, mod(func(o *certOpt) { o.CABlob = certBlob(a.issuer, a.issuer, base()) }), auth{}, reason.CertKeyType, "X3")
	cv("invalid", "ca-unknown", "a certificate from fleet b's CA on a node with no acceptance", ctx, base(), auth{ca: b.issuer}, reason.CertCaUnknown, "F5")

	// P-256 certificates without a delegation: decided before any ECDSA math (OD-6).
	p256cert := func(f func(*certOpt)) certOpt {
		return mod(func(o *certOpt) {
			o.Type = "ecdsa-sha2-nistp256-cert-v01@openssh.com"
			o.KeyBody = p256body
			if f != nil {
				f(o)
			}
		})
	}
	cv("invalid", "p256-node-without-browser-rule", "a P-256 certificate on a node with no browser rule", ctx, p256cert(nil), auth{}, reason.CertAlgOrigin, "OD-6")
	cv("invalid", "p256-node-without-browser-rule-malformed", "the same with a malformed body: the type string decides first", ctx,
		p256cert(func(o *certOpt) { o.Nonce = make([]byte, 16); o.Trailing = []byte{0} }), auth{}, reason.CertAlgOrigin, "OD-6")
	cv("invalid", "p256-no-delegation", "a P-256 certificate without the delegation extension on a browser node", "cert-node-1-browser", p256cert(nil), auth{}, reason.CertAlgOrigin, "OD-6")
	cv("invalid", "p256-no-delegation-bad-ca-sig", "the same with a bad CA signature: step 3 precedes step 5", "cert-node-1-browser",
		p256cert(func(o *certOpt) { o.BadCASig = true }), auth{}, reason.CertAlgOrigin, "OD-6")
	pP := mustHex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
	qb := p256body[4+8+4:] // string "nistp256" then string Q: Q bytes
	X, Y := qb[1:33], qb[33:65]
	yPlus := append([]byte(nil), Y...)
	yPlus[31] ^= 0x01
	pt := func(curve string, qq []byte) []byte { return sshString(sshString(nil, []byte(curve)), qq) }
	cat := func(parts ...[]byte) []byte {
		var o []byte
		for _, p := range parts {
			o = append(o, p...)
		}
		return o
	}
	for _, c := range []struct {
		slug, desc string
		body       []byte
	}{
		{"p256-key-compressed-02", "certified key as a compressed point (0x02)", pt("nistp256", cat([]byte{2}, X))},
		{"p256-key-compressed-03", "certified key as a compressed point (0x03)", pt("nistp256", cat([]byte{3}, X))},
		{"p256-key-hybrid-06", "certified key as a hybrid point (0x06)", pt("nistp256", cat([]byte{6}, X, Y))},
		{"p256-key-infinity", "certified key as the point at infinity", pt("nistp256", []byte{0})},
		{"p256-key-not-on-curve", "certified key not on the curve", pt("nistp256", cat([]byte{4}, X, yPlus))},
		{"p256-key-x-equals-p", "certified key with X = p", pt("nistp256", cat([]byte{4}, pP, Y))},
		{"p256-key-64-bytes", "certified key of 64 bytes (no prefix)", pt("nistp256", cat(X, Y))},
		{"p256-key-66-bytes", "certified key of 66 bytes", pt("nistp256", cat([]byte{4}, X, Y, []byte{0}))},
		{"p256-key-curve-nistp384", "curve identifier nistp384 under the P-256 type", pt("nistp384", cat([]byte{4}, X, Y))},
	} {
		body := c.body
		cv("invalid", c.slug, c.desc, "cert-node-1-browser", p256cert(func(o *certOpt) { o.KeyBody = body }), auth{}, reason.CertMalformed, "X6")
	}
	g.gap("certificate", "valid P-256 browser-origin certificate, p256 native ticket, p256 peer CA, the ECDSA signature edge set "+
		"and the Wycheproof cross-check (need the delegation object, section 12)")

	// Ed25519 certified keys that break rule 1 (step 3).
	ident := append([]byte{1}, make([]byte, 31)...)
	nonCanon := append([]byte{0xee}, make([]byte, 31)...)
	for i := 1; i < 31; i++ {
		nonCanon[i] = 0xff
	}
	nonCanon[31] = 0x7f
	for _, c := range []struct {
		slug, desc string
		pub        []byte
	}{
		{"ed25519-key-identity", "certified Ed25519 key is the identity point (small order)", ident},
		{"ed25519-key-noncanonical", "certified Ed25519 key with y = p + 1 (non-canonical)", nonCanon},
	} {
		k := &Key{Name: "malformed", Kind: KindEd, Pub: c.pub}
		cv("invalid", c.slug, c.desc, ctx, base(), auth{key: k}, reason.CertMalformed, "X3")
	}

	// Strict parse (step 3).
	cv("invalid", "nonce-16-bytes", "a 16-byte nonce", ctx, mod(func(o *certOpt) { o.Nonce = make([]byte, 16) }), auth{}, reason.CertMalformed, "X3")
	cv("invalid", "reserved-not-empty", "a non-empty reserved field", ctx, mod(func(o *certOpt) { o.Reserved = []byte{0} }), auth{}, reason.CertMalformed, "X3")
	cv("invalid", "trailing-bytes", "a byte after the signature", ctx, mod(func(o *certOpt) { o.Trailing = []byte{0} }), auth{}, reason.CertMalformed, "X3")

	// Signatures (steps 5, 6).
	cv("invalid", "bad-ca-sig", "one bit flipped in the CA signature", ctx, mod(func(o *certOpt) { o.BadCASig = true }), auth{}, reason.SigInvalid, "X3")
	cv("invalid", "bad-ca-sig-with-malformed-ticket", "bad CA signature and a ticket that is not JSON: no JSON before the signature", ctx,
		mod(func(o *certOpt) {
			o.BadCASig = true
			o.Ext = []certExt{{Name: "ticket-v1@" + extDom, Data: []byte("{not json")}}
		}), auth{}, reason.SigInvalid, "SF-19")
	cv("invalid", "user-sig-other-key", "the authentication signature made by another key", ctx, base(), auth{sigKey: t.bob}, reason.SigInvalid, "Z3")
	up, upOnly := byte(0x00), byte(0x01)
	cv("invalid", "no-touch-required-no-up", "sk certificate with no-touch-required, user signature without presence", ctx,
		mod(func(o *certOpt) { o.Ext = append([]certExt{{Name: "no-touch-required", Flag: true}}, o.Ext...) }), auth{key: skU, flags: &up}, reason.SigNoPresence, "SF-37")
	cv("invalid", "verify-required-no-uv", "critical option verify-required, user signature with presence only", ctx,
		mod(func(o *certOpt) { o.Crit = []certExt{{Name: "verify-required", Flag: true}} }), auth{key: skU, flags: &upOnly}, reason.SigNoPresence, "Z4")

	// Fields (step 7), in the order of the table.
	cv("invalid", "serial-0", "serial 0", ctx, mod(func(o *certOpt) { o.Serial = 0 }), auth{}, reason.FieldInvalid, "SF-12")
	cv("invalid", "serial-2pow53", "serial 2^53", ctx, mod(func(o *certOpt) { o.Serial = maxSerial + 1 }), auth{}, reason.FieldInvalid, "SF-12")
	cv("invalid", "serial-2pow53-minus-1", "serial 2^53 - 1 with a deny entry that hits", "cert-node-1-deny", mod(func(o *certOpt) { o.Serial = maxSerial }), auth{}, reason.DenyListed, "SF-12")
	cv("invalid", "no-principal", "no principal", ctx, mod(func(o *certOpt) { o.Principals = nil }), auth{}, reason.CertPrincipals, "I3")
	cv("invalid", "two-principals", "two principals", ctx, mod(func(o *certOpt) { o.Principals = []string{"alice", "carol"} }), auth{}, reason.CertPrincipals, "I3")
	cv("invalid", "principal-with-slash", "principal partner-b/alice", ctx, mod(func(o *certOpt) { o.Principals = []string{"partner-b/alice"} }), auth{user: "partner-b/alice"}, reason.CertPrincipals, "F1")
	cv("invalid", "lifetime-over-cap", "valid_before - valid_after of 3601 s where cert_ttl_max_s is 3600", ctx, mod(func(o *certOpt) { o.Before = tT0 + 3601 }), auth{}, reason.LifetimeExceeded, "Z1")
	cv("invalid", "after-above-before", "valid_after above valid_before", ctx, mod(func(o *certOpt) { o.After, o.Before = tT0+3600, tT0 }), auth{}, reason.FieldInvalid, "Z1")
	cv("invalid", "valid-forever", "valid_before 2^64 - 1 (forever)", ctx, mod(func(o *certOpt) { o.Before = ^uint64(0) }), auth{}, reason.FieldInvalid, "Z1")
	v := cv("invalid", "expired-plus-skew", "now is valid_before + skew_s", ctx, base(), auth{}, reason.CertExpired, "Z1")
	v.Now = tT0 + 3600 + skew
	cv("invalid", "force-command", "critical option force-command", ctx, mod(func(o *certOpt) { o.Crit = []certExt{{Name: "force-command", Data: []byte("true")}} }), auth{}, reason.CertCriticalOption, "SF-25")
	cv("invalid", "source-address-at-first-hop", "critical option source-address at the first hop", ctx,
		mod(func(o *certOpt) { o.Crit = []certExt{{Name: "source-address", Data: []byte("10.30.0.0/16")}} }), auth{}, reason.CertCriticalOption, "SF-25")
	in3 := func(f func(*certOpt)) certOpt {
		s3, r3 := withRoute(t.seg().with("path", []string{"edge", "inner"}, "to", Obj{"kind": "ssh", "rule": "ssh-plc-inner", "target": "10.0.3.10:22"}))
		c3 := container([]string{a.id}, [][]byte{t.sign(Enc(s3[0]), t.uv, t.carol)}, r3)
		return mod(func(o *certOpt) { o.Ext = []certExt{{Name: "ticket-v1@" + extDom, Data: c3}}; f(o) })
	}
	cv("valid", "at-hop2", "the path edge, inner certificate at node-3, connection from node-1", "cert-node-3", in3(func(*certOpt) {}), auth{source: "10.0.1.10"}, "", "SF-25")
	cv("invalid", "source-address-at-hop2", "critical option source-address at the second hop", "cert-node-3",
		in3(func(o *certOpt) { o.Crit = []certExt{{Name: "source-address", Data: []byte("10.0.1.0/24")}} }), auth{source: "10.0.1.10"}, reason.CertCriticalOption, "SF-25")
	cv("invalid", "unknown-critical-option", "an unknown critical option", ctx, mod(func(o *certOpt) { o.Crit = []certExt{{Name: "zz-option@example", Flag: true}} }), auth{}, reason.CertCriticalOption, "SF-25")
	cv("valid", "ignored-extensions", "permit-pty and permit-port-forwarding are ignored", ctx,
		mod(func(o *certOpt) {
			o.Ext = append([]certExt{{Name: "permit-port-forwarding", Flag: true}, {Name: "permit-pty", Flag: true}}, o.Ext...)
		}), auth{}, "", "SF-37")
	cv("invalid", "duplicate-ticket-extension", "the ticket extension twice", ctx, mod(func(o *certOpt) { o.Ext = append(o.Ext, o.Ext[0]) }), auth{}, reason.CertExtensionInvalid, "X3")
	cv("invalid", "extensions-out-of-order", "the ticket extension before permit-pty", ctx, mod(func(o *certOpt) { o.Ext = append(o.Ext, certExt{Name: "permit-pty", Flag: true}) }), auth{}, reason.CertExtensionInvalid, "X3")
	cv("invalid", "ticket-missing", "no ticket extension", ctx, mod(func(o *certOpt) { o.Ext = nil }), auth{}, reason.TicketMissing, "X3")

	// Deny (step 8) and F6.
	cv("invalid", "denied-ca-serial", "denied by CA fingerprint and serial", "cert-node-1-deny", base(), auth{}, reason.DenyListed, "F6")
	cv("valid", "colliding-key-id-not-denied", "same key id as a denied certificate, other serial", "cert-node-1-deny", mod(func(o *certOpt) { o.Serial = 1002 }), auth{}, "", "F6")
	cv("invalid", "denied-key", "denied by the holder key fingerprint", "cert-node-1-deny-key", base(), auth{}, reason.DenyListed, "Z2")
	cv("valid", "query-denied", "a public-key query (no signature) for a denied certificate: answered as for a valid one", "cert-node-1-deny", base(), auth{noSig: true}, "", "13.1")
	v = cv("valid", "query-expired", "a public-key query for an expired certificate: answered as for a valid one", ctx, base(), auth{noSig: true}, "", "13.1")
	v.Now = tT0 + 7200
	g.question("A public-key query is an `auth` vector without `user_sig`; it accepts whenever steps 1 to 4 pass.")

	// Break-glass (B1, B2, H6; VQ35): a certificate from a manifest issuer CA with the break-glass extension, no ticket.
	bgAt := int64(tBIssued) + 7*86400 + 1800 // bundle past not_after, inside max_after_s
	bg := func(node, rl string, nonce []byte) certOpt {
		txt := Enc(Obj{"node": node, "nonce": B64(nonce), "rule": rl, "typ": "jumpcheck-break-glass-v1", "v": 1})
		return certOpt{Serial: 7001, KeyID: "jc1:" + a.id + ":issuer-a:" + t.tid, Principals: []string{"alice"},
			After: uint64(bgAt - 600), Before: uint64(bgAt + 3000), Ext: []certExt{{Name: "break-glass-v1@" + extDom, Data: txt}}}
	}
	n16 := sha256.Sum256([]byte("jumpcheck-test-break-glass-nonce"))
	nonce := n16[:16]
	bv := func(class, slug, desc string, o certOpt, now int64, code string, au auth) *Vector {
		v := cv(class, slug, desc, ctx, o, au, code, "B1", "B2", "H6")
		v.Now = now
		return v
	}
	bv("valid", "break-glass", "break-glass certificate past the bundle's not_after, inside max_after_s", bg("node-1", "ssh-plc", nonce), bgAt, "", auth{})
	inF, aF := present(bg("node-1", "ssh-plc", nonce), auth{})
	for _, c := range []struct{ class, slug, desc, ctx, code string }{
		{"invalid", "break-glass-via-front", "break-glass on a front listener without break_glass.via_front", ctx,
			reason.FrontScope},
		{"valid", "break-glass-via-front-allowed", "break-glass on a front listener with break_glass.via_front true",
			"cert-node-1-bg-front", ""},
		{"invalid", "break-glass-via-front-false", "break-glass on a front listener with break_glass.via_front false",
			"cert-node-1-bg-front-false", reason.FrontScope},
	} {
		v := add(c.class, c.slug, c.desc+" (P3-D1)", c.ctx, inF, viaFront(aF), c.code, "H15", "B1")
		v.Now = bgAt
	}
	// break_glass.sources (draft 7, R15): the source must be in the set; a front arrival has none with authority.
	for _, c := range []struct{ class, slug, desc, src, code string }{
		{"valid", "break-glass-source-in-set", "break-glass from 10.30.0.5, inside break_glass.sources", "10.30.0.5", ""},
		{"invalid", "break-glass-source-outside-set", "break-glass from 10.31.0.5, outside break_glass.sources", "10.31.0.5",
			reason.PathPredecessor},
	} {
		in, au := present(bg("node-1", "ssh-plc", nonce), auth{source: c.src})
		v := add(c.class, c.slug, c.desc, "cert-node-1-bg-sources", in, au, c.code, "B1", "R15")
		v.Now = bgAt
	}
	vf := add("invalid", "break-glass-sources-via-front", "break-glass on a front listener where break_glass.sources is set",
		"cert-node-1-bg-sources", inF, viaFront(aF), reason.PathPredecessor, "H15", "R15")
	vf.Now = bgAt
	inM, aM := present(base(), auth{})
	add("valid", "minimal-via-front", "the minimal certificate at position 0 from client on a front listener (H15)", ctx,
		inM, viaFront(aM), "", "H15")
	bgUnknown := cv("invalid", "break-glass-ca-unknown", "break-glass certificate from a CA no manifest lists", ctx, bg("node-1", "ssh-plc", nonce), auth{ca: t.bgCA}, reason.CertCaUnknown, "B1", "VQ35")
	bgUnknown.Now = bgAt
	bv("invalid", "break-glass-other-node", "break-glass certificate naming node-2", bg("node-2", "ssh-plc", nonce), bgAt, reason.BreakGlassScope, auth{})
	other := bg("node-1", "ssh-plc", nonce)
	other.Principals = []string{"bob"}
	bv("invalid", "break-glass-other-principal", "break-glass certificate for bob naming alice's rule (H17)", other, bgAt,
		reason.BreakGlassScope, auth{}).Cases = []string{"B1", "B2", "H6", "H17"}
	bv("invalid", "break-glass-other-rule", "break-glass certificate naming a rule outside break_glass.rules", bg("node-1", "hop-inner", nonce), bgAt, reason.BreakGlassScope, auth{})
	early := bg("node-1", "ssh-plc", nonce)
	early.After, early.Before = uint64(tNow-600), uint64(tNow+3000)
	bv("invalid", "break-glass-before-not-after", "break-glass while the bundle is still valid", early, tNow, reason.BreakGlassWindow, auth{})
	late := bg("node-1", "ssh-plc", nonce)
	lateAt := int64(tBIssued) + 7*86400 + 3600 + skew + 1
	late.After, late.Before = uint64(lateAt-600), uint64(lateAt+3000)
	bv("invalid", "break-glass-past-max-after", "break-glass past not_after + max_after_s", late, lateAt, reason.BreakGlassWindow, auth{})
	in1, a1 := present(bg("node-1", "ssh-plc", nonce), auth{})
	s2 := sha256.Sum256([]byte("jumpcheck-test-sid-2"))
	in2, a2 := present(bg("node-1", "ssh-plc", nonce), auth{sid: s2[:]})
	g.add(&Vector{Object: "certificate", Class: "sequence", Slug: "break-glass-reused", Context: ctx, Cases: []string{"B1"},
		Desc: "the same break-glass nonce twice on one node (two sessions)", Steps: []Step{
			{Op: "auth", Input: in1, Args: a1, Now: bgAt}, {Op: "auth", Input: in2, Args: a2, Now: bgAt + 60, Reason: reason.BreakGlassSpent}}})
	// N7 (operator 2026-12-07): a break-glass session opens its rule's target only, and only inside the window.
	bgOpen := func(target, code string, now int64) Step {
		return Step{Op: "open", Input: []byte{}, Args: Obj{"open_target": target}, Now: now, Reason: code}
	}
	bgEnd := int64(tBIssued) + 7*86400 + 3600 // not_after + max_after_s
	g.add(&Vector{Object: "certificate", Class: "sequence", Slug: "break-glass-open", Context: ctx,
		Cases: []string{"B2", "N7"}, Desc: "a break-glass session opens the target of its rule, nothing else, " +
			"and nothing once the window has ended", Steps: []Step{
			{Op: "auth", Input: in1, Args: a1, Now: bgAt},
			bgOpen("10.0.3.10:22", "", bgAt+60),
			bgOpen("10.0.3.11:3389", reason.PathSuccessor, bgAt+61),
			bgOpen("10.0.3.10:22", "", bgEnd-1),
			bgOpen("10.0.3.10:22", reason.BreakGlassWindow, bgEnd)}})
	g.gap("certificate", "break-glass certificate from a peer CA (break_glass_scope, VQ35): needs a peer certificate kit")
	g.question("Decided 2026-12-06 (VQ35): break-glass certificates are signed by a manifest issuer CA and marked by the " +
		"break-glass-v1 extension; there is no break_glass role, and a peer CA may not issue them.")
}
