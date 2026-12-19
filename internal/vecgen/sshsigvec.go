package vecgen

import (
	"crypto/ed25519"
	"math/big"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const nsManifest = "jumpcheck-manifest-v1"

// sshsigData is the message every standalone sshsig vector signs.
var sshsigData = []byte(`{"typ":"jumpcheck-manifest-v1","v":1}`)

// sshsigVectors covers signature blobs and armor (sections 1.2, 3, 3.1) against a fixed message and key list.
func (g *Gen) sshsigVectors() {
	ed := g.kr.Ed("sig-ed", "sshsig")
	sk := g.kr.SK("sig-sk", "sshsig", "ssh:")
	other := g.kr.Ed("sig-other", "sshsig")
	rsa := g.kr.RSA("sig-rsa", "sshsig")
	p256 := g.kr.P256("sig-p256", "sshsig")
	edSelfTest(ed)

	edge := edgeCasesOver(ed, sshsigData)
	ctxKeys := []string{ed.Line(), sk.Line(), rsa.Line(), p256.Line()}
	for _, e := range edge {
		if e.key != nil {
			ctxKeys = append(ctxKeys, KindEd+" "+B64(sshString(sshString(nil, []byte(KindEd)), e.key)))
		}
	}
	g.context("sshsig", Obj{"sshsig": Obj{"data": B64(sshsigData), "namespace": nsManifest, "keys": set(ctxKeys...), "uv": false}})
	g.context("sshsig-uv", Obj{"sshsig": Obj{"data": B64(sshsigData), "namespace": nsManifest, "keys": set(sk.Line()), "uv": true}})
	g.question("Standalone sshsig vectors use contexts `sshsig` and `sshsig-uv`, which hold the signed message, the " +
		"namespace, the key list and whether the role needs user verification; the context schema of section 17.1 " +
		"lists verifier state only. The edge-case keys are in the `sshsig` key list on purpose, so that rule 1 of " +
		"section 3.1 is what refuses them, not the key lookup.")
	g.question("An input that starts with `-----` is armor; any other input is a binary blob.")
	g.question("A key in a signature blob that breaks Ed25519 rule 1 (small order, non-canonical) is given class `bad` " +
		"(sig_invalid). Section 3.1 rule 4 says rule 1 is checked again for such a key but names no class.")

	add := func(class, slug, desc, ctx string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "sshsig", Class: class, Slug: slug, Desc: desc, Context: ctx, Input: in, Reason: code, Cases: cases})
	}
	flags := func(b byte) *byte { return &b }

	add("valid", "ssh-ed25519", "valid ssh-ed25519 signature, binary blob", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{}), "", "X3")
	add("valid", "sk-ssh-ed25519", "valid sk-ssh-ed25519 signature with user presence", "sshsig", SSHSig(sk, nsManifest, sshsigData, SigOpt{}), "", "X3", "Z4")
	add("valid", "sk-uv", "sk signature with presence and verification where the role needs uv", "sshsig-uv", SSHSig(sk, nsManifest, sshsigData, SigOpt{Flags: flags(0x05)}), "", "Z4")
	add("valid", "armor", "valid signature in armor", "sshsig", Armor(SSHSig(ed, nsManifest, sshsigData, SigOpt{})), "", "X3")

	add("invalid", "bad-magic", "magic other than SSHSIG", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{Magic: "SSHSIX"}), reason.EncInvalid, "X3")
	add("invalid", "version-2", "version 2", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{Version: 2}), reason.EncInvalid, "X3")
	add("invalid", "reserved-nonempty", "non-empty reserved field", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{Reserved: []byte("x")}), reason.EncInvalid, "X3")
	add("invalid", "trailing-bytes", "a byte after the blob", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{Trailing: []byte{0}}), reason.EncInvalid, "X3")
	add("invalid", "pubkey-trailing-bytes", "a public key string with a byte after the key", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{PubTrail: []byte{0}}), reason.EncInvalid, "X3")
	add("invalid", "format-not-key-type", "signature format other than the key type", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{Format: KindSK}), reason.SigAlgorithm, "X3")
	add("invalid", "hash-sha256", "hash sha256", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{Hash: "sha256"}), reason.SigAlgorithm, "X3")
	add("invalid", "hash-upper-sha512", "hash written SHA512", "sshsig", SSHSig(ed, nsManifest, sshsigData, SigOpt{HashName: "SHA512"}), reason.SigAlgorithm, "X3")
	add("invalid", "rsa-key", "an ssh-rsa key", "sshsig", SSHSig(rsa, nsManifest, sshsigData, SigOpt{}), reason.SigAlgorithm, "X3")
	add("invalid", "p256-key", "an ecdsa-sha2-nistp256 key on an object signature", "sshsig", SSHSig(p256, nsManifest, sshsigData, SigOpt{}), reason.SigAlgorithm, "X3", "M8")
	add("invalid", "other-namespace", "signature in the topology namespace", "sshsig", SSHSig(ed, "jumpcheck-topology-v1", sshsigData, SigOpt{}), reason.SigNamespace, "W2")
	add("invalid", "unknown-key", "a key not in the context", "sshsig", SSHSig(other, nsManifest, sshsigData, SigOpt{}), reason.SigKeyUnknown, "X3")
	add("invalid", "sk-no-presence", "sk signature without user presence", "sshsig", SSHSig(sk, nsManifest, sshsigData, SigOpt{Flags: flags(0x00)}), reason.SigNoPresence, "Z4")
	add("invalid", "sk-no-uv", "sk signature with presence but without verification where the role needs uv", "sshsig-uv", SSHSig(sk, nsManifest, sshsigData, SigOpt{}), reason.SigNoPresence, "Z4")
	add("invalid", "other-message", "a valid signature over another message", "sshsig", SSHSig(ed, nsManifest, []byte("{}"), SigOpt{}), reason.SigInvalid, "X3")

	armor := string(Armor(SSHSig(ed, nsManifest, sshsigData, SigOpt{})))
	lines := strings.Split(strings.TrimSuffix(armor, "\n"), "\n")
	add("invalid", "armor-crlf", "armor with CRLF line ends", "sshsig", []byte(strings.ReplaceAll(armor, "\n", "\r\n")), reason.EncInvalid, "X3")
	long := strings.Join(lines[1:len(lines)-1], "")
	var b strings.Builder
	b.WriteString(lines[0] + "\n" + long[:77] + "\n")
	for rest := long[77:]; len(rest) > 0; {
		n := min(70, len(rest))
		b.WriteString(rest[:n] + "\n")
		rest = rest[n:]
	}
	b.WriteString(lines[len(lines)-1] + "\n")
	add("invalid", "armor-77-line", "armor with a base64 line of 77 characters", "sshsig", []byte(b.String()), reason.EncInvalid, "X3")
	add("invalid", "armor-empty-line", "armor with an empty line", "sshsig", []byte(strings.Replace(armor, "\n", "\n\n", 1)), reason.EncInvalid, "X3")
	add("invalid", "armor-text-after-footer", "armor with text after the footer", "sshsig", []byte(armor+"x\n"), reason.EncInvalid, "X3")

	for _, e := range edge {
		add("invalid", "eddsa-"+e.slug, e.desc, "sshsig", e.blob, reason.SigInvalid, "X3")
	}
}

type edgeCase struct {
	slug, desc string
	key        []byte // a non-standard public key the case needs in the context, or nil for the real test key
	blob       []byte
	sig        []byte // R || S over the manifest-namespace message, for reuse inside objects
	byRealKey  bool
}

// edgeCases builds the Ed25519 edge-case set of section 3.1 ("Taming the many EdDSAs" categories). Each breaks
// rule 1, 2 or 3 and must be refused by a cofactorless, strict verifier. Built over data in the manifest namespace.
func edgeCasesOver(k *Key, data []byte) []edgeCase {
	sd := signedData(nsManifest, "sha512", nil, data)
	a := secretScalar(k.Seed[:])
	A := k.Pub
	good := ed25519.Sign(k.Priv, sd)
	tor := torsion()
	t8 := tor[1] // a point of order 8
	var out []edgeCase
	mk := func(slug, desc string, pub, r, s []byte, real bool) {
		sig := append(append([]byte(nil), r...), s...)
		e := edgeCase{slug: slug, desc: desc, blob: rawEdSig(pub, sig, nsManifest), sig: sig, byRealKey: real}
		if !real {
			e.key = pub
		}
		out = append(out, e)
	}
	nonce := func(label string) *big.Int { return new(big.Int).Mod(scalarLE(sha512Sum("vecgen-nonce:"+label)), edL) }

	// S at or above L.
	s := scalarLE(good[32:])
	mk("s-plus-l", "S + L: S at or above the group order", A, good[:32], scalarBytes(new(big.Int).Add(s, edL)), true)
	mk("s-equals-l", "S equal to L", A, good[:32], scalarBytes(edL), true)
	// Non-canonical R.
	idNC := encY(new(big.Int).Add(edP, big.NewInt(1)), 0) // y = p + 1: the identity, non-canonically
	mk("r-noncanonical-identity", "R is the identity written as y = p + 1", A, idNC, good[32:], true)
	sp, sy := smallYPoint()
	spNC := encY(new(big.Int).Add(edP, big.NewInt(sy)), sp.x.Bit(0))
	// No S is known for R = sp (its discrete log is unknown), so this case only proves the encoding is refused before
	// or by the equation; the identity case above is the one a lax decoder would accept.
	mk("r-noncanonical-small-y", "R is a large-order point written as y + p", A, spNC, good[32:], true)
	// Non-canonical A.
	mk("a-noncanonical", "public key is a large-order point written as y + p", spNC, good[:32], good[32:], false)
	mk("a-noncanonical-identity", "public key is the identity written as y = p + 1, R identity, S 0", idNC, edO.enc(), scalarBytes(big.NewInt(0)), false)
	// Small-order A: identity with R identity and S 0 verifies for any message under a lax cofactorless check.
	mk("a-identity-s0", "public key is the identity, R identity, S 0 (accepted by lax verifiers)", edO.enc(), edO.enc(), scalarBytes(big.NewInt(0)), false)
	// Small-order A of order 2 and order 8, with R chosen so that R + [k]A = O and S = 0.
	for _, c := range []struct {
		slug string
		pt   point
	}{{"a-order-2-s0", tor[4]}, {"a-order-8-s0", t8}} {
		found := false
		for _, R := range tor {
			k := challenge(R.enc(), c.pt.enc(), sd)
			if R.add(c.pt.mul(k)).eq(edO) {
				mk(c.slug, "small-order public key with R + [k]A = O and S 0", c.pt.enc(), R.enc(), scalarBytes(big.NewInt(0)), false)
				found = true
				break
			}
		}
		if !found { // R = O always works when [k]A = O; fall back to it so the case is never silently missing
			mk(c.slug, "small-order public key, R identity, S 0", c.pt.enc(), edO.enc(), scalarBytes(big.NewInt(0)), false)
		}
	}
	// Small-order R with an honest key: S = k*a; only a cofactored verifier accepts.
	{
		R := t8
		k := challenge(R.enc(), A, sd)
		S := new(big.Int).Mod(new(big.Int).Mul(k, a), edL)
		mk("r-small-order", "R of order 8 and S = k*a: only a cofactored verifier accepts", A, R.enc(), scalarBytes(S), true)
	}
	// Mixed R: [r]B + T8 with S = r + k*a; only a cofactored verifier accepts.
	{
		r := nonce("mixed-r")
		R := edB.mul(r).add(t8)
		k := challenge(R.enc(), A, sd)
		S := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(k, a)), edL)
		mk("r-mixed-order", "R with a torsion component: only a cofactored verifier accepts", A, R.enc(), scalarBytes(S), true)
	}
	// Mixed-order public key A + T8, signed with a: the equation holds only cofactored unless 8 divides k.
	{
		Am := edB.mul(a).add(t8).enc()
		for i := 0; ; i++ {
			r := nonce("mixed-a:" + string(rune('a'+i)))
			R := edB.mul(r)
			k := challenge(R.enc(), Am, sd)
			if new(big.Int).Mod(k, big.NewInt(8)).Sign() == 0 {
				continue
			}
			S := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(k, a)), edL)
			mk("a-mixed-order", "public key with a torsion component: only a cofactored verifier accepts", Am, R.enc(), scalarBytes(S), false)
			break
		}
	}
	return out
}
