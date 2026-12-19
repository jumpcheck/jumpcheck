package vecgen

import (
	"crypto/ecdsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"math/big"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Delegation and browser-origin certificate vectors (SPEC-formats 12, 13, 17.4 rows delegation and certificate, X6).

const (
	nsDelegation = "jumpcheck-delegation-v1"
	waRP         = "jumpcheck.example"
	waOrigin     = "https://issuer-a.jumpcheck.example"
	browserRID   = "5b1c0de0c0ffee0000000000000000a1"
)

// passkeyBlob is the credential key of a webauthn entry: sk-ecdsa-sha2-nistp256@openssh.com, curve, point, rp.
func passkeyBlob(k *Key, rp string) []byte {
	q := append([]byte{4}, k.p256.PublicKey.X.FillBytes(make([]byte, 32))...)
	q = append(q, k.p256.PublicKey.Y.FillBytes(make([]byte, 32))...)
	w := sshString(nil, []byte("sk-ecdsa-sha2-nistp256@openssh.com"))
	w = sshString(w, []byte("nistp256"))
	w = sshString(w, q)
	return sshString(w, []byte(rp))
}

func passkeyFP(k *Key) string { return fpOf(passkeyBlob(k, waRP)) }

func fpOf(blob []byte) string {
	s := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// delegationChallenge is the SSHSIG to-be-signed blob of section 12.1.
func delegationChallenge(payload []byte) []byte {
	h := sha512.Sum512(payload)
	b := []byte("SSHSIG")
	b = sshString(b, []byte(nsDelegation))
	b = sshString(b, nil)
	b = sshString(b, []byte("sha512"))
	return sshString(b, h[:])
}

// assertion is one WebAuthn assertion with every part settable.
type assertion struct {
	passkey   *Key
	keyBlob   []byte // replaces the credential key blob
	authData  []byte // replaces the authenticator data
	flags     byte   // default UP | UV
	cdj       []byte // replaces the client data
	origin    string // default waOrigin
	cross     string // the text after the origin member, before the final }: default ,"crossOrigin":false
	challenge []byte // replaces the challenge
	sig       []byte // replaces the 64-byte signature
	edit      func(r, s *big.Int) (*big.Int, *big.Int)
	entryT    string // default webauthn
}

func (a assertion) envelope(payload []byte) []byte {
	if a.entryT == "sshsig" {
		e := Obj{"t": "sshsig", "sig": B64(SSHSig(a.passkey, nsDelegation, payload, SigOpt{}))}
		return Enc(Obj{"payload": B64(payload), "sigs": []any{e}})
	}
	ad, cdj := a.parts(payload)
	ch := sha256.Sum256(cdj)
	sig := a.sig
	if sig == nil {
		r, s := p256Sign(a.passkey, append(append([]byte(nil), ad...), ch[:]...))
		if a.edit != nil {
			r, s = a.edit(r, s)
		}
		sig = fixed64(r, s)
	}
	kb := a.keyBlob
	if kb == nil {
		kb = passkeyBlob(a.passkey, waRP)
	}
	entry := Obj{"t": "webauthn", "key": B64(kb), "authdata": B64(ad), "cdj": B64(cdj), "sig": B64(sig)}
	return Enc(Obj{"payload": B64(payload), "sigs": []any{entry}})
}

// parts is the authenticator data and the client data of the assertion for payload.
func (a assertion) parts(payload []byte) (ad, cdj []byte) {
	ad = a.authData
	if ad == nil {
		rpH := sha256.Sum256([]byte(waRP))
		f := a.flags
		if f == 0 {
			f = 0x05
		}
		ad = binary.BigEndian.AppendUint32(append(rpH[:], f), 0)
	}
	cdj = a.cdj
	if cdj == nil {
		ch := a.challenge
		if ch == nil {
			ch = delegationChallenge(payload)
		}
		o := a.origin
		if o == "" {
			o = waOrigin
		}
		cross := a.cross
		if cross == "" {
			cross = `,"crossOrigin":false`
		}
		if cross == "-" {
			cross = ""
		}
		cdj = []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) +
			`","origin":"` + o + `"` + cross + `}`)
	}
	return ad, cdj
}

// forgedPasskey is a passkey point for which (r, s) is a valid signature of e, built without a private key:
// Q = r^-1 (s R - e G). It gives the accept boundaries a chosen signature needs: s = (n-1)/2, and an R whose x is at
// or above n (rare and valid; SPEC-formats 3.1 rule 5). The passkey is not part of the message it signs, so this works
// in the delegation's encoding; the SSH encoding signs data that holds the key and cannot be built this way.
func forgedPasskey(name string, e *big.Int, rx, ry, s *big.Int) (*Key, []byte) {
	c := p256Curve
	r := new(big.Int).Mod(rx, p256Order)
	sRx, sRy := c.ScalarMult(rx, ry, s.FillBytes(make([]byte, 32)))
	eGx, eGy := c.ScalarBaseMult(new(big.Int).Mod(e, p256Order).FillBytes(make([]byte, 32)))
	p := c.Params().P
	qx, qy := c.Add(sRx, sRy, eGx, new(big.Int).Sub(p, eGy))
	rInv := new(big.Int).ModInverse(r, p256Order)
	qx, qy = c.ScalarMult(qx, qy, rInv.FillBytes(make([]byte, 32)))
	priv := &ecdsa.PrivateKey{}
	priv.PublicKey = ecdsa.PublicKey{Curve: c, X: qx, Y: qy}
	return &Key{Name: name, Kind: KindP, Role: "holder", p256: priv}, fixed64(r, s)
}

// pointAtOrAboveN is the first curve point whose x is n + i (i from 1) for some i: a valid R with R.x >= n.
func pointAtOrAboveN() (x, y *big.Int) {
	p := p256Curve.Params().P
	b := p256Curve.Params().B
	exp := new(big.Int).Rsh(new(big.Int).Add(p, big.NewInt(1)), 2) // p = 3 mod 4
	for i := int64(1); ; i++ {
		x = new(big.Int).Add(p256Order, big.NewInt(i))
		rhs := new(big.Int).Exp(x, big.NewInt(3), p)
		rhs.Sub(rhs, new(big.Int).Mul(big.NewInt(3), x))
		rhs.Add(rhs, b)
		rhs.Mod(rhs, p)
		y = new(big.Int).Exp(rhs, exp, p)
		if new(big.Int).Exp(y, big.NewInt(2), p).Cmp(rhs) == 0 {
			return x, y
		}
	}
}

func (g *Gen) delegationVectors() {
	t := g.newTicketKit()
	a := t.a
	n1 := t.ns[0]
	pk := g.kr.P256("passkey-a-alice", "holder")
	pkOther := g.kr.P256("passkey-a-alice-other", "holder") // registered for alice, not the ticket holder
	pkUnreg := g.kr.P256("passkey-a-unregistered", "holder")
	sessEd := g.kr.Ed("browser-session-a-ed25519", "user")
	sessP := g.kr.P256("browser-session-a-p256", "user")

	// Manifest 3: the issuer has a WebAuthn origin and the fleet a relying party.
	m3 := Enc(a.manifest(3, Digest(t.p2), tBIssued-3600, tBIssued+300*86400).with(
		"approvers", []any{
			Obj{"id": "agent-node-1", "type": "agent", "subject": "node:node-1", "key": t.agent.Line(), "uv": false},
			Obj{"id": "approver-alice", "type": "fido", "subject": "alice", "key": t.aliceAp.Line(), "uv": false},
			Obj{"id": "approver-carol", "type": "fido", "subject": "carol", "key": t.carol.Line(), "uv": true},
			Obj{"id": "approver-dave", "type": "fido", "subject": "dave", "key": t.dave.Line(), "uv": false},
		},
		"issuers", []any{Obj{"id": "issuer-a", "ca": a.issuer.Line(), "webauthn_origin": waOrigin}},
		"webauthn", Obj{"rp": waRP}))
	passkeyHolder := func(k *Key) string {
		p := Enc(Obj{"v": 1, "typ": nsHolder, "fleet": a.id, "principal": "alice", "key_fp": passkeyFP(k),
			"kind": "passkey", "rp": waRP, "serial": 1, "enrolled": tNow - 100*86400, "not_after": tNow + 200*86400})
		return B64(Envelope(p, SSHSig(a.role["enrolment"], nsHolder, p, SigOpt{})))
	}
	// The accept boundaries need a chosen signature: the passkey point is derived from it (forgedPasskey).
	pl0 := Enc(Obj{"v": 1, "typ": nsDelegation, "fleet": a.id, "request_id": browserRID, "principal": "alice",
		"session_key_fp": fpOf(sessEd.Blob()), "target": "10.0.3.10:22", "mode": "control",
		"not_before": tNB, "not_after": tNA, "issuer": "issuer-a"})
	ad0, cdj0 := assertion{}.parts(pl0)
	ch0 := sha256.Sum256(cdj0)
	e0 := sha256.Sum256(append(append([]byte(nil), ad0...), ch0[:]...))
	e := new(big.Int).SetBytes(e0[:])
	kHalf := sha256.Sum256([]byte("jumpcheck-test-k-s-half"))
	rhx, rhy := p256Curve.ScalarBaseMult(kHalf[:])
	half := new(big.Int).Rsh(new(big.Int).Sub(p256Order, big.NewInt(1)), 1)
	pkHalf, sigHalf := forgedPasskey("passkey-a-alice-s-half", e, rhx, rhy, half)
	hx, hy := pointAtOrAboveN()
	pkHighX, sigHighX := forgedPasskey("passkey-a-alice-rx-above-n", e, hx, hy, big.NewInt(0x1234567))
	brw := rule("ssh-plc-browser", "alice", "ssh", "10.0.3.10:22").with("origins", []string{"browser", "native"})
	plc := rule("ssh-plc", "alice", "ssh", "10.0.3.10:22")
	hopB := rule("hop-inner", "alice", "hop", "inner").with("origins", []string{"browser", "native"})
	pol := func(rules []any) Obj {
		p := t.policy(n1, rules).with("manifest", Obj{"serial": 3, "digest": Digest(m3)})
		hs := append(t.holders(), passkeyHolder(pk), passkeyHolder(pkOther), passkeyHolder(pkHalf), passkeyHolder(pkHighX))
		return p.with("holders", set(hs...))
	}
	ctx := func(name string, p Obj) {
		g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(t.g1),
			"manifests": []string{B64(t.g1), B64(t.p2), B64(m3)}, "topologies": []string{B64(t.t1)},
			"node": n1.id, "version": "1.1.0", "bundle": B64(t.bundleEnv(n1, p, tBIssued, 1))})
	}
	const dctx = "delegation-node-1"
	ctx(dctx, pol([]any{hopB, plc, brw}))
	longTTL := pol([]any{hopB, plc, brw})
	lim := longTTL["limits"].(Obj).with("cert_ttl_max_s", 86400)
	ctx("delegation-node-1-cert-ttl-86400", longTTL.with("limits", lim))

	// The browser ticket: one segment, origin browser, the passkey as holder.
	ticket := func(holderFP string, f func(Obj) Obj) []byte {
		s := t.seg().with("origin", "browser", "request_id", browserRID, "holder_key_fp", holderFP,
			"to", Obj{"kind": "ssh", "rule": "ssh-plc-browser", "target": "10.0.3.10:22"})
		if f != nil {
			s = f(s)
		}
		segs, r := withRoute(s)
		return container([]string{a.id}, [][]byte{t.sign(Enc(segs[0]), t.uv, t.carol)}, r)
	}
	payload := func(sess []byte) Obj {
		return Obj{"v": 1, "typ": nsDelegation, "fleet": a.id, "request_id": browserRID, "principal": "alice",
			"session_key_fp": fpOf(sess), "target": "10.0.3.10:22", "mode": "control",
			"not_before": tNB, "not_after": tNA, "issuer": "issuer-a"}
	}
	type pres struct {
		sess     *Key // session key (Ed25519 or P-256)
		holderFP string
		tf       func(Obj) Obj
		pl       func(Obj) Obj
		as       assertion
		del      []byte // replaces the extension value (nil: built); noDel leaves it out
		noDel    bool
		userSig  func(d []byte) []byte // P-256: replaces the signature over the SSH data
		sid      []byte
		before   uint64 // the certificate's valid_before (default tT0 + 3600)
	}
	build := func(p pres) ([]byte, Obj) {
		if p.sess == nil {
			p.sess = sessEd
		}
		if p.holderFP == "" {
			p.holderFP = passkeyFP(pk)
		}
		if p.as.passkey == nil {
			p.as.passkey = pk
		}
		pl := payload(p.sess.Blob())
		if p.pl != nil {
			pl = p.pl(pl)
		}
		del := p.del
		if del == nil {
			del = p.as.envelope(Enc(pl))
		}
		o := certOpt{Serial: 2001, KeyID: "jc1:" + a.id + ":issuer-a:" + t.tid, Principals: []string{"alice"},
			After: tT0, Before: tT0 + 3600, Ext: []certExt{{Name: "ticket-v1@" + extDom, Data: ticket(p.holderFP, p.tf)}}}
		if p.before != 0 {
			o.Before = p.before
		}
		if !p.noDel {
			o.Ext = append([]certExt{{Name: "delegation-v1@" + extDom, Data: del}}, o.Ext...)
		}
		alg := "ssh-ed25519-cert-v01@openssh.com"
		if p.sess.Kind == KindP {
			alg = "ecdsa-sha2-nistp256-cert-v01@openssh.com"
			o.Type = alg
			o.KeyBody = afterType(p.sess.Blob())
		}
		sid := p.sid
		if sid == nil {
			sid = t.sid
		}
		cert := certBlob(p.sess, a.issuer, o)
		args := Obj{"sid": B64(sid), "source": "10.30.0.5", "user": "alice"}
		if p.sess.Kind == KindP {
			d := sshAuthData(sid, "alice", alg, cert)
			var us []byte
			if p.userSig != nil {
				us = p.userSig(d)
			} else {
				r, s := p256Sign(p.sess, d)
				us = sshP256Sig(mpintOf(r), mpintOf(s))
			}
			args["user_sig"] = B64(us)
		} else {
			args["user_sig"] = B64(userSig(p.sess, sid, "alice", alg, cert, nil))
		}
		return cert, args
	}
	add := func(object, class, slug, desc, c string, p pres, code string, cases ...string) {
		in, args := build(p)
		g.add(&Vector{Object: object, Class: class, Slug: slug, Desc: desc, Context: c, Op: "auth", Input: in,
			Args: args, Reason: code, Cases: cases})
	}
	d := func(class, slug, desc string, p pres, code string, cases ...string) {
		add("delegation", class, slug, desc, dctx, p, code, cases...)
	}
	n := new(big.Int).Set(p256Order)
	setS := func(v *big.Int) func(r, s *big.Int) (*big.Int, *big.Int) {
		return func(r, _ *big.Int) (*big.Int, *big.Int) { return r, v }
	}
	setR := func(v *big.Int) func(r, s *big.Int) (*big.Int, *big.Int) {
		return func(_, s *big.Int) (*big.Int, *big.Int) { return v, s }
	}

	d("valid", "ed25519-session-key", "a passkey endorses an Ed25519 browser session key", pres{}, "", "R1", "R3")
	d("valid", "p256-session-key", "a passkey endorses a P-256 browser session key (OD-6)", pres{sess: sessP}, "", "R1", "X6")
	d("valid", "intermediate-node", "the first hop of a two-group path checks the same delegation", pres{tf: func(s Obj) Obj {
		return s.with("path", []string{"edge", "inner"})
	}}, "", "R1")
	d("valid", "ecdsa-s-half", "s = (n-1)/2, the largest low S, is accepted (section 3.1 rule 2)", pres{holderFP: passkeyFP(pkHalf),
		as: assertion{passkey: pkHalf, sig: sigHalf}}, "", "X6")
	d("valid", "ecdsa-rx-at-or-above-n", "a signature whose R.x is at or above n is accepted: r = R.x mod n (rule 5)",
		pres{holderFP: passkeyFP(pkHighX), as: assertion{passkey: pkHighX, sig: sigHighX}}, "", "X6")
	d("valid", "no-crossorigin", "client data without crossOrigin (older browsers)", pres{as: assertion{cross: "-"}}, "", "R1")
	d("valid", "chrome-extra-member", "a further member after crossOrigin", pres{as: assertion{
		cross: `,"crossOrigin":false,"other_keys_can_be_added_here":"do not compare clientDataJSON against a template"`}}, "", "R1")
	d("invalid", "p256-cert-fp-of-other-key", "session_key_fp names another key than the P-256 certified one", pres{sess: sessP,
		pl: func(o Obj) Obj { return o.with("session_key_fp", sessEd.FP()) }}, reason.DelegationBinding, "R3", "X6")
	for _, c := range critCases() {
		d("invalid", c.slug, "a delegation with "+c.desc, pres{pl: c.mod}, c.code, "W3")
	}
	for _, c := range []struct {
		slug, member string
		val          any
		code         string
	}{
		{"fleet", "fleet", g.fleetB.id, reason.WrongFleet},
		{"request-id", "request_id", "00000000000000000000000000000001", reason.DelegationBinding},
		{"session-key", "session_key_fp", "", reason.DelegationBinding},
		{"principal", "principal", "carol", reason.DelegationBinding},
		{"target", "target", "10.0.3.11:22", reason.DelegationBinding},
		{"mode", "mode", "view", reason.DelegationBinding},
		{"issuer", "issuer", "issuer-b", reason.DelegationBinding},
		{"window", "not_after", int64(tNA + 60), reason.DelegationBinding},
	} {
		c := c
		v := c.val
		if c.member == "session_key_fp" {
			v = sessP.FP()
		}
		d("invalid", "bound-"+c.slug, "the delegation's "+c.member+" differs from the ticket and certificate", pres{
			pl: func(o Obj) Obj { return o.with(c.member, v) }}, c.code, "R3")
	}
	d("invalid", "passkey-not-ticket-holder", "a registered passkey of alice that is not the ticket's holder signs",
		pres{as: assertion{passkey: pkOther}}, reason.DelegationHolder, "R3")
	d("invalid", "passkey-unregistered", "the ticket's holder is a passkey no holder object registers",
		pres{holderFP: passkeyFP(pkUnreg), as: assertion{passkey: pkUnreg}}, reason.HolderUnregistered, "SF-2")
	d("invalid", "relay-origin", "client data with the relay page's origin instead of the issuer's",
		pres{as: assertion{origin: "https://relay.jumpcheck.example"}}, reason.WebauthnClientData, "R4")
	d("invalid", "clientdata-origin-ne-manifest", "client data origin is not the manifest issuer's webauthn_origin",
		pres{as: assertion{origin: "https://issuer-b.jumpcheck.example"}}, reason.WebauthnClientData, "R4")
	d("invalid", "crossorigin-true", "crossOrigin true", pres{as: assertion{cross: `,"crossOrigin":true`}}, reason.WebauthnClientData, "R4")
	d("invalid", "challenge-other-payload", "the challenge of another payload", pres{as: assertion{
		challenge: delegationChallenge([]byte("{}"))}}, reason.WebauthnClientData, "R3")
	d("invalid", "client-data-whitespace", "a space after the first brace", pres{as: assertion{cdj: []byte(`{ "type":"webauthn.get"}`)}}, reason.WebauthnClientData, "R4")
	d("invalid", "uv-clear", "user verification flag clear", pres{as: assertion{flags: 0x01}}, reason.SigNoPresence, "R3")
	d("invalid", "up-clear", "user presence flag clear", pres{as: assertion{flags: 0x04}}, reason.SigNoPresence, "R3")
	rpH := sha256.Sum256([]byte(waRP))
	d("invalid", "authdata-36-bytes", "authenticator data of 36 bytes", pres{as: assertion{authData: append(append(rpH[:0:0], rpH[:]...), 0x05, 0, 0, 0)}}, reason.WebauthnAuthData)
	d("invalid", "authdata-attested-credential", "the attested-credential flag set", pres{as: assertion{flags: 0x45}}, reason.WebauthnAuthData)
	d("invalid", "authdata-38-bytes-no-ed", "38 bytes without the extension flag", pres{as: assertion{authData: append(binary.BigEndian.AppendUint32(append(rpH[:0:0], append(rpH[:], 0x05)...), 0), 0)}}, reason.WebauthnAuthData)
	otherRP := sha256.Sum256([]byte("other.example"))
	d("invalid", "other-rp-hash", "authenticator data for another relying party", pres{as: assertion{authData: binary.BigEndian.AppendUint32(append(otherRP[:], 0x05), 0)}}, reason.WebauthnRp)
	d("invalid", "key-other-rp", "a credential key whose application is another relying party", pres{as: assertion{keyBlob: passkeyBlob(pk, "other.example")}}, reason.DelegationHolder)
	d("invalid", "sshsig-entry", "an sshsig entry in the delegation envelope", pres{as: assertion{entryT: "sshsig", passkey: g.kr.Ed("sshsig-in-delegation", "none")}}, reason.SigAlgorithm)
	d("invalid", "high-s", "the high-S twin of a valid signature", pres{as: assertion{edit: func(r, s *big.Int) (*big.Int, *big.Int) {
		return r, new(big.Int).Sub(n, s)
	}}}, reason.SigInvalid, "X6")
	d("invalid", "r-zero", "r = 0", pres{as: assertion{edit: setR(big.NewInt(0))}}, reason.SigInvalid, "X6")
	d("invalid", "s-zero", "s = 0", pres{as: assertion{edit: setS(big.NewInt(0))}}, reason.SigInvalid, "X6")
	d("invalid", "r-n", "r = n", pres{as: assertion{edit: setR(n)}}, reason.SigInvalid, "X6")
	d("invalid", "s-n", "s = n", pres{as: assertion{edit: setS(n)}}, reason.SigInvalid, "X6")
	d("invalid", "r-n-plus-1", "r = n + 1", pres{as: assertion{edit: setR(new(big.Int).Add(n, big.NewInt(1)))}}, reason.SigInvalid, "X6")
	d("invalid", "s-half-plus-1", "s = (n+1)/2, the first high S", pres{as: assertion{edit: setS(new(big.Int).Add(half, big.NewInt(1)))}}, reason.SigInvalid, "X6")
	d("invalid", "sig-63-bytes", "a 63-byte signature", pres{as: assertion{sig: make([]byte, 63)}}, reason.FieldInvalid, "X6")
	d("invalid", "sig-65-bytes", "a 65-byte signature", pres{as: assertion{sig: make([]byte, 65)}}, reason.FieldInvalid, "X6")
	bad := passkeyBlob(pk, waRP)
	bad[len(bad)-len(waRP)-4-1] ^= 0x01 // the last byte of Y
	d("invalid", "point-not-on-curve", "a credential point not on the curve", pres{as: assertion{keyBlob: bad}}, reason.FieldInvalid, "X6")
	d("invalid", "client-data-641-bytes", "client data of 641 bytes", pres{as: assertion{cdj: make([]byte, 641)}}, reason.SizeExceeded)
	d("invalid", "native-ticket", "a delegation beside a native ticket", pres{tf: func(s Obj) Obj {
		return s.with("origin", "native", "request_id", nil, "holder_key_fp", sessEd.FP())
	}}, reason.DelegationUnexpected, "R5")
	add("delegation", "invalid", "node-without-browser-rule", "a delegation on a node with no browser rule", "cert-node-1", pres{},
		reason.DelegationUnexpected, "R5")
	add("delegation", "invalid", "cert-lifetime-over-3600", "a browser-origin certificate valid 3601 s on a node that allows 86400 s",
		"delegation-node-1-cert-ttl-86400", pres{before: tT0 + 3601}, reason.LifetimeExceeded, "R9")
	add("delegation", "valid", "cert-lifetime-3600", "the same node: a browser-origin certificate valid 3600 s",
		"delegation-node-1-cert-ttl-86400", pres{}, "", "R9")
	d("invalid", "chrome-extra-comma", "a comma after crossOrigin with no member", pres{as: assertion{cross: `,"crossOrigin":false,`}}, reason.WebauthnClientData, "R4")
	d("invalid", "missing", "a browser ticket without a delegation", pres{noDel: true}, reason.DelegationMissing, "R5")
	g.gap("delegation", "delegation-invalid-peer-cert (origin_refused) needs a peer context with a browser rule",
		"the mpint forms do not apply to r || s (the fixed 64-byte encoding has no other form)")

	// The certificate row: a P-256 browser-origin certificate and the ECDSA edge-case set in the SSH encoding (X6).
	c := func(class, slug, desc string, p pres, code string, cases ...string) {
		p.sess = sessP
		add("certificate", class, slug, desc, dctx, p, code, cases...)
	}
	c("valid", "p256-browser-origin", "a P-256 certificate with a delegation, a browser ticket, a node with a browser rule", pres{}, "", "X6", "OD-6")
	c("invalid", "p256-native-ticket", "a P-256 certificate with a delegation beside a native ticket", pres{tf: func(s Obj) Obj {
		return s.with("origin", "native", "request_id", nil, "holder_key_fp", sessP.FP())
	}}, reason.DelegationUnexpected, "X6")
	sig := func(f func(r, s *big.Int) ([]byte, []byte)) func(d []byte) []byte {
		return func(d []byte) []byte {
			r, s := p256Sign(sessP, d)
			rb, sb := f(r, s)
			return sshP256Sig(rb, sb)
		}
	}
	vals := func(f func(r, s *big.Int) (*big.Int, *big.Int)) func(d []byte) []byte {
		return sig(func(r, s *big.Int) ([]byte, []byte) { r, s = f(r, s); return mpintOf(r), mpintOf(s) })
	}
	for _, e := range []struct {
		slug, desc string
		f          func(d []byte) []byte
	}{
		{"ecdsa-high-s", "the high-S twin of a valid signature", vals(func(r, s *big.Int) (*big.Int, *big.Int) { return r, new(big.Int).Sub(n, s) })},
		{"ecdsa-s-half-plus-1", "s = (n+1)/2", vals(setS(new(big.Int).Add(half, big.NewInt(1))))},
		{"ecdsa-r-zero", "r = 0", vals(setR(big.NewInt(0)))},
		{"ecdsa-s-zero", "s = 0", vals(setS(big.NewInt(0)))},
		{"ecdsa-r-n", "r = n", vals(setR(n))},
		{"ecdsa-s-n", "s = n", vals(setS(n))},
		{"ecdsa-r-n-plus-1", "r = n + 1", vals(setR(new(big.Int).Add(n, big.NewInt(1))))},
		{"ecdsa-sha512", "a signature over SHA-512 of the message", func(d []byte) []byte {
			h := sha512.Sum512(d)
			r, s := p256SignDigest(sessP, h[:32])
			return sshP256Sig(mpintOf(r), mpintOf(s))
		}},
		{"ecdsa-sha1", "a signature over SHA-1 of the message", func(d []byte) []byte {
			h := sha1.Sum(d)
			r, s := p256SignDigest(sessP, h[:])
			return sshP256Sig(mpintOf(r), mpintOf(s))
		}},
		{"ecdsa-mpint-superfluous-zero", "s with a superfluous leading 0x00", sig(func(r, s *big.Int) ([]byte, []byte) {
			return mpintOf(r), append([]byte{0}, mpintOf(s)...)
		})},
		{"ecdsa-mpint-zero-length", "r as a zero-length mpint", sig(func(r, s *big.Int) ([]byte, []byte) { return nil, mpintOf(s) })},
		{"ecdsa-mpint-34-bytes", "s as a 34-byte mpint", sig(func(r, s *big.Int) ([]byte, []byte) {
			return mpintOf(r), append([]byte{0, 0}, s.FillBytes(make([]byte, 32))...)
		})},
		{"ecdsa-byte-after-s", "a byte after s", func(d []byte) []byte {
			r, s := p256Sign(sessP, d)
			inner := append(sshString(sshString(nil, mpintOf(r)), mpintOf(s)), 0)
			return sshString(sshString(nil, []byte(KindP)), inner)
		}},
		{"ecdsa-byte-after-blob", "a byte after the signature blob", func(d []byte) []byte {
			r, s := p256Sign(sessP, d)
			return append(sshP256Sig(mpintOf(r), mpintOf(s)), 0)
		}},
		{"ecdsa-format-nistp384", "the format name ecdsa-sha2-nistp384", func(d []byte) []byte {
			r, s := p256Sign(sessP, d)
			return sshString(sshString(nil, []byte("ecdsa-sha2-nistp384")), sshString(sshString(nil, mpintOf(r)), mpintOf(s)))
		}},
		{"ecdsa-format-ed25519", "the format name ssh-ed25519", func(d []byte) []byte {
			r, s := p256Sign(sessP, d)
			return sshString(sshString(nil, []byte(KindEd)), sshString(sshString(nil, mpintOf(r)), mpintOf(s)))
		}},
	} {
		c("invalid", e.slug, e.desc+" (section 3.1)", pres{userSig: e.f}, reason.SigInvalid, "X6")
	}
	// An r whose high bit is set, written without the 0x00 it needs: the session id is chosen so that r has that bit.
	for i := 0; ; i++ {
		sid := sha256.Sum256([]byte{byte(i), 's', 'i', 'd'})
		var hi bool
		c2 := pres{sid: sid[:], userSig: func(d []byte) []byte {
			r, s := p256Sign(sessP, d)
			hi = r.Bit(255) == 1
			return sshP256Sig(r.Bytes(), mpintOf(s))
		}}
		c2.sess = sessP
		in, args := build(c2)
		if hi {
			g.add(&Vector{Object: "certificate", Class: "invalid", Slug: "ecdsa-mpint-missing-zero",
				Desc: "r with its high bit set and without the leading 0x00 it needs (section 3.1)", Context: dctx, Op: "auth",
				Input: in, Args: args, Reason: reason.SigInvalid, Cases: []string{"X6"}})
			break
		}
	}
	g.gap("certificate", "ecdsa: s = (n-1)/2 accepted and R.x at or above n accepted are delegation vectors: the SSH data holds the key, so a chosen signature cannot be built in this encoding; both encodings share one verifier (p256Verify)",
		"certificate-invalid-p256-peer-ca (origin_refused) needs a peer context with a browser rule",
		"the Wycheproof P-256 SHA-256 set as a cross-check [M]")
}

// sshAuthData is the RFC 4252 section 7 data a publickey signature covers.
func sshAuthData(sid []byte, user, alg string, cert []byte) []byte {
	d := sshString(nil, sid)
	d = append(d, 50)
	d = sshString(d, []byte(user))
	d = sshString(d, []byte("ssh-connection"))
	d = sshString(d, []byte("publickey"))
	d = append(d, 1)
	d = sshString(d, []byte(alg))
	return sshString(d, cert)
}
