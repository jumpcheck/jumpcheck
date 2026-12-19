package objects

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Delegation (SPEC-formats 12): the person's passkey endorses one browser session key for one request, target, mode
// and window. It rides in the certificate as the extension delegation-v1@EXTDOM; the node verifies it after the
// ticket (section 13.1 step 9).

const (
	NSDelegation    = "jumpcheck-delegation-v1"
	DelegationCap   = 1024
	DelegationTTL   = 3600
	skECDSAType     = "sk-ecdsa-sha2-nistp256@openssh.com"
	waFlagUP        = 0x01
	waFlagUV        = 0x04
	waFlagAT        = 0x40
	waFlagED        = 0x80
	waAuthDataFixed = 37
)

func delegationSchema() schema {
	return schema{
		{"request_id", true, strV(jcss.DefaultStr, reTicketID.MatchString)},
		{"principal", true, strV(jcss.DefaultStr, rePrinc.MatchString)},
		{"session_key_fp", true, fpV()},
		{"target", true, targetV},
		{"mode", true, enumV("view", "control")},
		{"not_before", true, timeV()}, {"not_after", true, timeV()},
		{"issuer", true, idV()},
	}
}

// delegationChallenge is the WebAuthn challenge of section 12.1: the SSHSIG to-be-signed blob for the payload.
func delegationChallenge(payload []byte) []byte {
	h := sha512.Sum512(payload)
	b := []byte("SSHSIG")
	b = sshStr(b, []byte(NSDelegation))
	b = sshStr(b, nil)
	b = sshStr(b, []byte("sha512"))
	return sshStr(b, h[:])
}

// issuerOf returns the manifest issuer whose CA signed c, or nil.
func issuerOf(man *Manifest, c *Cert) *jcss.Value {
	iss, _ := man.V.Get("issuers")
	for i := range iss.Arr {
		if k, _ := ParseKey(str(&iss.Arr[i], "ca")); k != nil && bytes.Equal(k.Pub.Marshal(), c.CAWire) {
			return &iss.Arr[i]
		}
	}
	return nil
}

// clientDataOK is step 7: the client data compared as bytes, never parsed as JSON.
func clientDataOK(cdj, challenge []byte, origin string) bool {
	pre := []byte(`{"type":"webauthn.get","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) +
		`","origin":"` + origin + `"`)
	if !bytes.HasPrefix(cdj, pre) {
		return false
	}
	rest := cdj[len(pre):]
	if string(rest) == "}" {
		return true
	}
	co := []byte(`,"crossOrigin":false`)
	if !bytes.HasPrefix(rest, co) {
		return false
	}
	rest = rest[len(co):]
	// Further members: a comma, then a member name (a quote), and } as the last byte.
	return string(rest) == "}" || len(rest) >= 4 && rest[0] == ',' && rest[1] == '"' && rest[len(rest)-1] == '}'
}

// passkeyKey reads the credential key blob of a webauthn entry: the sk ECDSA type, curve nistp256, the point and the
// application, nothing after. It returns the point and the application.
func passkeyKey(blob []byte) (q []byte, app string, err error) {
	w := wire{b: blob, ok: true}
	t := string(w.str())
	if !w.ok {
		return nil, "", reason.New(reason.EncInvalid)
	}
	if t != skECDSAType {
		return nil, "", reason.New(reason.SigAlgorithm)
	}
	curve := string(w.str())
	q = w.str()
	app = string(w.str())
	if !w.end() {
		return nil, "", reason.New(reason.EncInvalid)
	}
	if curve != "nistp256" {
		return nil, "", reason.New(reason.SigAlgorithm)
	}
	if _, ok := p256Key(q); !ok {
		return nil, "", reason.New(reason.FieldInvalid)
	}
	return q, app, nil
}

// delegationSteps is section 12.3 steps 1 to 10 and 12 for a browser-origin segment; step 11 (one connection per
// session key) is the node's, which alone sees its live connections. It returns the passkey fingerprint.
func delegationSteps(st *FleetState, man *Manifest, b *Bundle, c *Cert, s *Segment) (string, error) {
	// Step 1: present (a duplicate name was refused with the extension framing at 13.1 step 7).
	raw, ok := c.extValue(ExtDelegation)
	if !ok {
		return "", reason.New(reason.DelegationMissing)
	}
	// Step 2: the envelope, one webauthn entry, the key blob.
	env, err := envelope.Parse(raw, DelegationCap)
	if err != nil {
		return "", err
	}
	if len(env.Entries) != 1 {
		return "", reason.New(reason.FieldInvalid)
	}
	e := env.Entries[0]
	if e.T != envelope.TypeWebAuthn {
		return "", reason.New(reason.SigAlgorithm)
	}
	if len(e.Sig) != 64 || len(e.AuthData) < 1 {
		return "", reason.New(reason.FieldInvalid)
	}
	q, app, err := passkeyKey(e.Key)
	if err != nil {
		return "", err
	}
	// Step 3: holder.
	passkeyFP := Fingerprint(e.Key)
	if passkeyFP != s.HolderFP {
		return "", reason.New(reason.DelegationHolder)
	}
	wa, _ := man.V.Get("webauthn")
	rp := ""
	if wa != nil {
		rp = str(wa, "rp")
	}
	if rp == "" || !b.passkeyInForce(st.Fleet, s.Principal, passkeyFP, rp, st.Now, st.Skew) {
		return "", reason.New(reason.HolderUnregistered)
	}
	// Step 4: relying party.
	rpHash := sha256.Sum256([]byte(rp))
	if app != rp || len(e.AuthData) < 32 || !bytes.Equal(e.AuthData[:32], rpHash[:]) {
		return "", reason.New(reason.WebauthnRp)
	}
	// Step 5: authenticator data shape.
	if len(e.AuthData) < waAuthDataFixed {
		return "", reason.New(reason.WebauthnAuthData)
	}
	flags := e.AuthData[32]
	if flags&waFlagAT != 0 || flags&waFlagED == 0 && len(e.AuthData) != waAuthDataFixed {
		return "", reason.New(reason.WebauthnAuthData)
	}
	// Step 6: presence and verification; the counter is not enforced.
	if flags&waFlagUP == 0 || flags&waFlagUV == 0 {
		return "", reason.New(reason.SigNoPresence)
	}
	// Step 7: client data, as bytes.
	iss := issuerOf(man, c)
	if iss == nil {
		return "", reason.New(reason.DelegationBinding)
	}
	origin := str(iss, "webauthn_origin")
	if origin == "" || !clientDataOK(e.CDJ, delegationChallenge(env.Payload), origin) {
		return "", reason.New(reason.WebauthnClientData)
	}
	// Step 8: ECDSA P-256 over authdata || SHA-256(cdj).
	k, _ := p256Key(q)
	r, sv, _ := p256Fixed(e.Sig)
	ch := sha256.Sum256(e.CDJ)
	if !p256Verify(k, append(append([]byte(nil), e.AuthData...), ch[:]...), r, sv) {
		return "", reason.New(reason.SigInvalid)
	}
	// Step 9: payload, section 1.4 steps 4 to 9.
	v, err := payloadSteps(env.Payload, NSDelegation, DelegationCap, delegationSchema())
	if err != nil {
		return "", err
	}
	if str(v, "fleet") != st.Fleet {
		return "", reason.New(reason.WrongFleet)
	}
	if err := window(num(v, "not_before"), num(v, "not_after"), st.Now, st.Skew, DelegationTTL); err != nil {
		return "", err
	}
	// Step 10: bindings.
	tv := s.V
	if str(v, "session_key_fp") != c.KeyFP() || str(v, "principal") != c.Principals[0] ||
		str(v, "principal") != s.Principal || str(v, "request_id") != str(tv, "request_id") ||
		str(v, "mode") != str(tv, "scope") || str(v, "issuer") != str(iss, "id") ||
		num(v, "not_before") < num(tv, "not_before") || num(v, "not_after") > num(tv, "not_after") ||
		str(v, "target") != str(s.To, "target") {
		return "", reason.New(reason.DelegationBinding)
	}
	// Step 12: deny list (the session key and the ticket id were checked before; the passkey here).
	if b.denied("key", passkeyFP, 0) {
		return "", reason.New(reason.DenyListed)
	}
	return passkeyFP, nil
}

// passkeyInForce: a holder object in force registers fp for principal in fleet home with kind passkey for rp.
func (b *Bundle) passkeyInForce(home, principal, fp, rp string, now, skew int64) bool {
	for _, h := range b.Holders {
		if h.Fleet == home && h.Principal == principal && h.KeyFP == fp && h.Kind == "passkey" && h.RP == rp &&
			h.Enrolled <= now+skew && now < h.NotAfter+skew {
			return true
		}
	}
	return false
}
