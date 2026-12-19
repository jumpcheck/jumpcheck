package vecgen

import (
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// objSpec describes one signed JCS-S object for the generic matrix of section 17.4 (the first table of 17.4: every
// signed object has these vectors). Member-specific variants are given as whole payload objects; a nil variant means
// the object has no such member and the vector is listed as not applicable.
type objSpec struct {
	object, ns, ctx string
	op              string
	base            Obj    // minimal valid payload
	full            Obj    // every optional member present
	signers         []*Key // a valid signer set that meets the threshold
	thresholdCode   string // code when one key signs twice where two are needed ("" when the threshold is 1)
	otherRole       *Key   // a valid key of another role of the same fleet
	otherFleet      []*Key // keys of the same role in another fleet
	payloadCap      int
	arrayOver       Obj // one element over an array cap
	arrayDesc       string
	stringOver      Obj // one character over a string cap
	stringDesc      string
	b64Over         Obj // one decoded byte over a b64 cap
	b64Desc         string
	b64Member       string // a top-level b64 member, for the unpadded vector
	setUnsorted     Obj    // a set member out of order
	setDesc         string
	wrongFleet      Obj // fleet of another fleet, signed by keys the context accepts
	wrongFleetDesc  string
	required        string // a required member to drop
	wrongType       Obj    // a member of the wrong type
	issued, after   int64  // validity window, 0 when the object has none
	cases           []string
	opt             SigOpt // options for signatures by the object's own signers (sk flags)
	// wrap turns an envelope into the presented input and its args (a ticket rides in a certificate); nil: as is.
	wrap func(env []byte) ([]byte, Obj)
}

func (s *objSpec) hashOpt(h string) SigOpt { o := s.opt; o.Hash = h; return o }

func (s *objSpec) sign(p []byte, keys ...*Key) []byte {
	sigs := make([][]byte, len(keys))
	for i, k := range keys {
		sigs[i] = SSHSig(k, s.ns, p, s.opt)
	}
	return Envelope(p, sigs...)
}

func (g *Gen) matrix(s *objSpec) {
	if s.op == "" {
		s.op = "load"
	}
	add := func(class, slug, desc string, in []byte, code string) *Vector {
		v := &Vector{Object: s.object, Class: class, Slug: slug, Desc: desc, Context: s.ctx, Op: s.op, Input: in, Reason: code, Cases: s.cases}
		if s.wrap != nil {
			v.Input, v.Args = s.wrap(in)
		}
		g.add(v)
		return v
	}
	ok := func(slug, desc string, m Obj) { add("valid", slug, desc, s.sign(Enc(m), s.signers...), "") }
	bad := func(slug, desc string, p []byte, code string) {
		add("invalid", slug, desc, s.sign(p, s.signers...), code)
	}
	na := func(item string) { g.gap(s.object, item+" (no member with that limit)") }
	p := Enc(s.base)
	j := string(p)
	rep := func(old, new string) []byte {
		if !strings.Contains(j, old) {
			panic("vecgen: " + s.object + " edit not found: " + old)
		}
		if old == new {
			panic("vecgen: " + s.object + " edit changes nothing: " + old)
		}
		return []byte(strings.Replace(j, old, new, 1))
	}

	ok("minimal", "required members only", s.base)
	if s.full != nil {
		ok("every-optional", "every optional member present", s.full)
	}
	ok("unknown-noncritical", "an unknown member not listed in crit", s.base.with("zz_ext", "x"))

	for _, ns := range namespaces {
		if ns == s.ns {
			continue
		}
		sigs := make([][]byte, len(s.signers))
		for i, k := range s.signers {
			sigs[i] = SSHSig(k, ns, p, s.opt)
		}
		add("invalid", "ns-"+strings.TrimSuffix(strings.TrimPrefix(ns, "jumpcheck-"), "-v1"), "signed by the right keys in namespace "+ns, Envelope(p, sigs...), reason.SigNamespace)
	}
	other := "jumpcheck-topology-v1"
	if s.ns == other {
		other = nsManifest
	}
	bad("typ-other-object", "right namespace, typ of another object", Enc(s.base.with("typ", other)), reason.TypeMismatch)

	bad("crit-unknown", "an unknown member listed in crit", Enc(s.base.with("crit", []string{"zz_ext"}, "zz_ext", "x")), reason.UnknownCritical)
	bad("crit-absent", "crit names a member that is absent", Enc(s.base.with("crit", []string{"zz_ext"})), reason.CritInvalid)
	bad("crit-known", "crit names a v1-known member", Enc(s.base.with("crit", []string{"fleet"})), reason.CritInvalid)

	bad("payload-over-cap", "payload over its cap", Enc(s.base.with("zz_pad", strings.Repeat("x", s.payloadCap))), reason.SizeExceeded)
	for _, c := range []struct {
		slug, desc string
		m          Obj
		item       string
	}{{"array-over-cap", s.arrayDesc, s.arrayOver, "one element over an array cap"},
		{"string-over-cap", s.stringDesc, s.stringOver, "one character over a string cap"},
		{"b64-over-cap", s.b64Desc, s.b64Over, "one decoded byte over a b64 cap"}} {
		if c.m == nil {
			na(c.item)
			continue
		}
		bad(c.slug, c.desc, Enc(c.m), reason.SizeExceeded)
	}

	bad("dup-same-value", "a duplicate member with the same value", rep(`"v":1`, `"v":1,"v":1`), reason.EncDuplicateKey)
	bad("dup-other-value", "a duplicate member with another value", rep(`"v":1`, `"v":1,"v":2`), reason.EncDuplicateKey)
	bad("nc-space-after-colon", "a space after a colon", rep(`"v":1`, `"v": 1`), reason.EncNotCanonical)
	bad("nc-unsorted", "two members out of order", rep(`"v":1`, `"zz_a":1,"v":1`), reason.EncNotCanonical)
	typ := `"typ":"` + s.ns + `"`
	bad("nc-escape", "a string character written as an escape", rep(typ, `"typ":"`+s.ns[:len(s.ns)-1]+string(rune(92))+`u0031"`), reason.EncNotCanonical)
	bad("nc-fraction", "v written 1.0", rep(`"v":1`, `"v":1.0`), reason.EncNotCanonical)
	bad("nc-leading-zero", "v written 01", rep(`"v":1`, `"v":01`), reason.EncNotCanonical)
	bad("nc-exponent", "v written 1e0", rep(`"v":1`, `"v":1e0`), reason.EncNotCanonical)
	bad("nc-trailing-newline", "a newline after the final brace", []byte(j+"\n"), reason.EncNotCanonical)
	if s.b64Member != "" {
		val := s.base[s.b64Member].(string)
		if !strings.HasSuffix(val, "=") {
			panic("vecgen: b64 member without padding: " + s.b64Member)
		}
		bad("nc-unpadded-b64", s.b64Member+" without its padding", rep(`"`+val+`"`, `"`+strings.TrimRight(val, "=")+`"`), reason.EncNotCanonical)
	} else {
		na("unpadded base64")
	}
	if s.setUnsorted != nil {
		bad("nc-set-unsorted", s.setDesc, Enc(s.setUnsorted), reason.EncNotCanonical)
	} else {
		na("a set out of order")
	}
	bad("non-ascii", "a non-ASCII byte in a string", rep(`"v":1`, `"v":1,"zz_ext":"caf`+"\xc3\xa9"+`"`), reason.EncInvalid)
	bad("control-char", "a raw control character in a string", rep(`"v":1`, `"v":1,"zz_ext":"a`+"\x01"+`b"`), reason.EncInvalid)
	bad("null", "null as a value", rep(`"v":1`, `"v":1,"zz_ext":null`), reason.EncInvalid)
	deep := Obj{}
	for i := 0; i < 5; i++ {
		deep = Obj{"a": deep}
	}
	bad("depth-7", "nesting depth 7 in an unknown member", Enc(s.base.with("zz_deep", deep)), reason.EncTooDeep)

	flip := append([]byte(nil), p...)
	flip[strings.Index(j, typ)+len(`"typ":"`)] ^= 0x01 // 'j' -> 'k'
	sigs := make([][]byte, len(s.signers))
	for i, k := range s.signers {
		sigs[i] = SSHSig(k, s.ns, p, s.opt)
	}
	add("invalid", "flip-payload", "one bit flipped in the payload after signing", Envelope(flip, sigs...), reason.SigInvalid)
	flipped := make([][]byte, len(sigs))
	for i := range sigs {
		flipped[i] = append([]byte(nil), sigs[i]...)
		flipped[i][len(flipped[i])-1] ^= 1
	}
	add("invalid", "flip-sig", "one bit flipped in every signature", Envelope(p, flipped...), reason.SigInvalid)
	add("invalid", "other-role-key", "signed by a key of another role", s.sign(p, s.otherRole), reason.SigKeyUnknown)
	add("invalid", "other-fleet-key", "signed by keys of the same role in another fleet", s.sign(p, s.otherFleet...), reason.SigKeyUnknown)
	rsa, p256 := g.kr.RSA("rsa-"+s.object, "none"), g.kr.P256("p256-"+s.object, "none")
	add("invalid", "rsa-only", "a single signature by an RSA key", Envelope(p, SSHSig(rsa, s.ns, p, s.opt)), reason.SigAlgorithm)
	add("invalid", "ecdsa-only", "a single signature by a P-256 key", Envelope(p, SSHSig(p256, s.ns, p, s.opt)), reason.SigAlgorithm)
	add("invalid", "sha256-only", "a single signature with hash sha256", Envelope(p, SSHSig(s.signers[0], s.ns, p, s.hashOpt("sha256"))), reason.SigAlgorithm)
	add("valid", "extra-rsa-sig", "valid signatures plus an RSA signature", Envelope(p, append(sigs, SSHSig(rsa, s.ns, p, s.opt))...), "")
	add("valid", "extra-unknown-key-sig", "valid signatures plus one by an unknown key", Envelope(p, append(sigs, SSHSig(s.otherFleet[0], s.ns, p, s.opt))...), "")
	badKnown := SSHSig(s.signers[0], s.ns, []byte("{}"), s.opt)
	add("valid", "extra-bad-known-sig", "valid signatures plus a failing one by a known key", Envelope(p, append(sigs, badKnown)...), "")
	add("invalid", "only-bad-known-sig", "only a failing signature by a known key", Envelope(p, badKnown), reason.SigInvalid)
	if s.thresholdCode != "" {
		add("invalid", "one-key-twice", "one key signing twice where two are needed", Envelope(p, sigs[0], sigs[0]), s.thresholdCode)
	} else {
		g.gap(s.object, "one key signing twice (threshold is 1 in the test fleet)")
	}

	bad("wrong-fleet", s.wrongFleetDesc, Enc(s.wrongFleet), reason.WrongFleet)
	bad("v-2", "v = 2", Enc(s.base.with("v", 2)), reason.VersionUnsupported)
	bad("missing-"+strings.ReplaceAll(s.required, "_", "-"), "the required member "+s.required+" is absent", Enc(s.base.with(s.required, nil)), reason.FieldMissing)
	bad("wrong-type", "a member of the wrong type", Enc(s.wrongType), reason.FieldInvalid)
	if s.after != 0 {
		in := s.sign(p, s.signers...)
		for _, t := range []struct {
			class, slug, desc string
			now               int64
			code              string
		}{{"invalid", "expired-skew-plus-1", "now is not_after + skew_s + 1", s.after + skew + 1, reason.Expired},
			{"valid", "expired-skew-minus-1", "now is not_after + skew_s - 1", s.after + skew - 1, ""},
			{"invalid", "not-yet-valid", "now is issued - skew_s - 1", s.issued - skew - 1, reason.NotYetValid}} {
			v := add(t.class, t.slug, t.desc, in, t.code)
			v.Now = t.now
		}
	}

	g.add(&Vector{Object: s.object, Class: "produce", Slug: "minimal", Desc: "envelope of the minimal object signed by " + s.signers[0].Name,
		Op: "produce", Input: p, Args: Obj{"key": s.signers[0].Name}, Output: Envelope(p, SSHSig(s.signers[0], s.ns, p, s.opt)), Cases: s.cases})
}

// critCase is one of the three critical-field refusals of section 1.3 (W3), for objects outside the matrix.
type critCase struct {
	slug, desc string
	mod        func(Obj) Obj
	code       string
}

// critCases bends a payload three ways: an unknown member listed in crit, crit naming an absent member, and crit
// naming a v1-known member.
func critCases() []critCase {
	return []critCase{
		{"crit-unknown", "an unknown member listed in crit",
			func(o Obj) Obj { return o.with("crit", set("zz_ext"), "zz_ext", "x") }, reason.UnknownCritical},
		{"crit-absent", "crit naming an absent member", func(o Obj) Obj { return o.with("crit", set("zz_ext")) }, reason.CritInvalid},
		{"crit-known", "crit naming a v1-known member", func(o Obj) Obj { return o.with("crit", set("fleet")) }, reason.CritInvalid},
	}
}
