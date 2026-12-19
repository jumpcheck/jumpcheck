package objects

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"

	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Certificate types and the extension names of section 13 (EXTDOM is spelled literally until it is chosen).
const (
	CertEd25519   = "ssh-ed25519-cert-v01@openssh.com"
	CertSKEd25519 = "sk-ssh-ed25519-cert-v01@openssh.com"
	CertP256      = "ecdsa-sha2-nistp256-cert-v01@openssh.com"
	ExtTicket     = "ticket-v1@EXTDOM"
	ExtDelegation = "delegation-v1@EXTDOM"
	ExtBreakGlass = "break-glass-v1@EXTDOM"
	CertCap       = 16384
	certForever   = 1<<64 - 1
)

// wire is a strict SSH wire reader: every read checks its bounds.
type wire struct {
	b  []byte
	ok bool
}

func (w *wire) u32() uint32 {
	if !w.ok || len(w.b) < 4 {
		w.ok = false
		return 0
	}
	v := binary.BigEndian.Uint32(w.b)
	w.b = w.b[4:]
	return v
}

func (w *wire) u64() uint64 {
	if !w.ok || len(w.b) < 8 {
		w.ok = false
		return 0
	}
	v := binary.BigEndian.Uint64(w.b)
	w.b = w.b[8:]
	return v
}

func (w *wire) str() []byte {
	n := w.u32()
	if !w.ok || uint64(len(w.b)) < uint64(n) {
		w.ok = false
		return nil
	}
	v := w.b[:n]
	w.b = w.b[n:]
	return v
}

func (w *wire) byte1() byte {
	if !w.ok || len(w.b) < 1 {
		w.ok = false
		return 0
	}
	v := w.b[0]
	w.b = w.b[1:]
	return v
}

func (w *wire) end() bool { return w.ok && len(w.b) == 0 }

// Option is one critical option or extension: name and raw data.
type Option struct {
	Name string
	Data []byte
}

// Cert is a parsed user certificate (section 13).
type Cert struct {
	Blob        []byte
	Type        string
	KeyRaw      []byte // Ed25519 point, or the 65-byte P-256 point
	App         string // sk keys
	KeyWire     []byte // the certified public key as an SSH key blob (for the fingerprint)
	Serial      uint64
	CertType    uint32
	KeyID       string
	Principals  []string
	After       uint64
	Before      uint64
	Crit, Ext   []Option
	CAWire      []byte
	CARaw       []byte
	signed, sig []byte
	listsOK     bool
}

// Ext returns the data of an extension and whether it is present.
func (c *Cert) Extension(name string) ([]byte, bool) {
	for _, e := range c.Ext {
		if e.Name == name {
			return e.Data, true
		}
	}
	return nil, false
}

// CertTypeString is step 2 of section 13.1: the first field decides before anything else is parsed.
// browserNode says whether this node's policy has a rule with browser in origins.
func CertTypeString(blob []byte, browserNode bool) (string, error) {
	w := wire{b: blob, ok: true}
	t := string(w.str())
	if !w.ok {
		return "", reason.New(reason.CertMalformed)
	}
	switch t {
	case sshsig.KeyEd25519, sshsig.KeySKEd25519:
		return t, reason.New(reason.CertType)
	case CertEd25519, CertSKEd25519:
		return t, nil
	case CertP256:
		if !browserNode {
			return t, reason.New(reason.CertAlgOrigin)
		}
		return t, nil
	}
	return t, reason.New(reason.CertKeyType)
}

func sshStr(out, b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(b))), b...)
}

// ParseCert runs steps 1 to 3 of section 13.1: size, type string, strict wire parse, key rule, user type, and for
// P-256 the delegation extension name.
func ParseCert(blob []byte, browserNode bool) (*Cert, error) {
	if len(blob) > CertCap {
		return nil, reason.New(reason.SizeExceeded)
	}
	t, err := CertTypeString(blob, browserNode)
	if err != nil {
		return nil, err
	}
	malformed := reason.New(reason.CertMalformed)
	w := wire{b: blob, ok: true}
	w.str()
	c := &Cert{Blob: blob, Type: t}
	if nonce := w.str(); len(nonce) != 32 {
		return nil, malformed
	}
	switch t {
	case CertEd25519, CertSKEd25519:
		c.KeyRaw = w.str()
		keyType := sshsig.KeyEd25519
		c.KeyWire = sshStr(sshStr(nil, []byte(keyType)), c.KeyRaw)
		if t == CertSKEd25519 {
			c.App = string(w.str())
			keyType = sshsig.KeySKEd25519
			c.KeyWire = sshStr(sshStr(sshStr(nil, []byte(keyType)), c.KeyRaw), []byte(c.App))
		}
		if !w.ok || !sshsig.KeyOK(c.KeyRaw) {
			return nil, malformed
		}
	case CertP256:
		curve := string(w.str())
		c.KeyRaw = w.str()
		if !w.ok || curve != "nistp256" {
			return nil, malformed
		}
		if _, err := ecdh.P256().NewPublicKey(c.KeyRaw); err != nil || len(c.KeyRaw) != 65 || c.KeyRaw[0] != 4 {
			return nil, malformed
		}
		c.KeyWire = sshStr(sshStr(sshStr(nil, []byte("ecdsa-sha2-nistp256")), []byte("nistp256")), c.KeyRaw)
	}
	c.Serial = w.u64()
	c.CertType = w.u32()
	c.KeyID = string(w.str())
	pw := wire{b: w.str(), ok: w.ok}
	for pw.ok && len(pw.b) > 0 {
		c.Principals = append(c.Principals, string(pw.str()))
	}
	c.After, c.Before = w.u64(), w.u64()
	crit, ext := w.str(), w.str()
	if reserved := w.str(); len(reserved) != 0 {
		return nil, malformed
	}
	c.CAWire = w.str()
	c.signed = blob[:len(blob)-len(w.b)]
	c.sig = w.str()
	if !w.end() || !pw.ok {
		return nil, malformed
	}
	c.Crit, c.listsOK = options(crit)
	var ok bool
	c.Ext, ok = options(ext)
	c.listsOK = c.listsOK && ok
	if c.CertType != 1 {
		return nil, reason.New(reason.CertType)
	}
	if t == CertP256 {
		if _, ok := c.Extension(ExtDelegation); !ok {
			return nil, reason.New(reason.CertAlgOrigin)
		}
	}
	return c, nil
}

// options reads a critical-option or extension list; ok is false on a framing error (judged at step 7).
func options(b []byte) ([]Option, bool) {
	w := wire{b: b, ok: true}
	var out []Option
	for w.ok && len(w.b) > 0 {
		name, data := w.str(), w.str()
		out = append(out, Option{Name: string(name), Data: data})
	}
	return out, w.ok
}

// optionData returns the bytes of an option's data: empty, or exactly one SSH string.
func optionData(d []byte) ([]byte, bool) {
	if len(d) == 0 {
		return nil, true
	}
	w := wire{b: d, ok: true}
	v := w.str()
	return v, w.end()
}

// caCheck is step 4 (CA key type) and step 5 (the CA signature).
func (c *Cert) caKeyType() error {
	w := wire{b: c.CAWire, ok: true}
	if string(w.str()) != sshsig.KeyEd25519 {
		return reason.New(reason.CertKeyType)
	}
	c.CARaw = w.str()
	if !w.end() || len(c.CARaw) != 32 {
		return reason.New(reason.CertKeyType)
	}
	return nil
}

func (c *Cert) caSignature() error {
	w := wire{b: c.sig, ok: true}
	alg, sig := string(w.str()), w.str()
	if !w.end() || alg != sshsig.KeyEd25519 || len(sig) != 64 || !sshsig.KeyOK(c.CARaw) ||
		!ed25519.Verify(ed25519.PublicKey(c.CARaw), c.signed, sig) || !canonicalS(sig) {
		return reason.New(reason.SigInvalid)
	}
	return nil
}

// canonicalS refuses S at or above the group order (section 3.1).
func canonicalS(sig []byte) bool {
	l := [32]byte{0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}
	s := sig[32:]
	for i := 31; i >= 0; i-- {
		if s[i] != l[i] {
			return s[i] < l[i]
		}
	}
	return false
}

// verifyUser is step 6: the RFC 4252 publickey signature by the certified key over sid, user name, algorithm and
// certificate; sk flags need presence, and verification when the certificate demands it.
func (c *Cert) verifyUser(sid []byte, user string, userSig []byte, needUV bool) error {
	d := sshStr(nil, sid)
	d = append(d, 50)
	d = sshStr(d, []byte(user))
	d = sshStr(d, []byte("ssh-connection"))
	d = sshStr(d, []byte("publickey"))
	d = append(d, 1)
	d = sshStr(d, []byte(c.Type))
	d = sshStr(d, c.Blob)
	w := wire{b: userSig, ok: true}
	alg, sig := string(w.str()), w.str()
	switch c.Type {
	case CertEd25519:
		if !w.end() || alg != sshsig.KeyEd25519 || len(sig) != 64 || !ed25519.Verify(c.KeyRaw, d, sig) || !canonicalS(sig) {
			return reason.New(reason.SigInvalid)
		}
	case CertSKEd25519:
		flags := w.byte1()
		counter := w.u32()
		if !w.end() || alg != sshsig.KeySKEd25519 || len(sig) != 64 {
			return reason.New(reason.SigInvalid)
		}
		if flags&0x01 == 0 || needUV && flags&0x04 == 0 {
			return reason.New(reason.SigNoPresence)
		}
		app := sha256.Sum256([]byte(c.App))
		dh := sha256.Sum256(d)
		msg := append(app[:], flags)
		msg = binary.BigEndian.AppendUint32(msg, counter)
		msg = append(msg, dh[:]...)
		if !ed25519.Verify(c.KeyRaw, msg, sig) || !canonicalS(sig) {
			return reason.New(reason.SigInvalid)
		}
	case CertP256:
		// The one ECDSA verification before authentication completes (13.1 step 6): the RFC 5656 encoding with
		// minimal mpints and the rules of section 3.1; any break, the encoding included, is sig_invalid. The key passed
		// rule 1 at step 3. That this key may act at all is decided by the delegation at step 9 (section 12.3).
		k, ok := p256Key(c.KeyRaw)
		r, s, okSig := p256SSH(userSig)
		if !ok || !okSig || !p256Verify(k, d, r, s) {
			return reason.New(reason.SigInvalid)
		}
	default:
		return reason.New(reason.SigInvalid)
	}
	return nil
}

func (c *Cert) principalRule() error {
	if len(c.Principals) != 1 {
		return reason.New(reason.CertPrincipals)
	}
	p := c.Principals[0]
	if !rePrinc.MatchString(p) || reserved[p] {
		return reason.New(reason.CertPrincipals)
	}
	return nil
}

func (c *Cert) validity(ttl uint64) error {
	if c.After > c.Before || c.Before == certForever {
		return invalid()
	}
	if _, browser := c.Extension(ExtDelegation); browser && ttl > DelegationTTL {
		ttl = DelegationTTL // section 13: at most 3600 for browser origin, whatever the bundle allows
	}
	if c.Before-c.After > ttl {
		return reason.New(reason.LifetimeExceeded)
	}
	return nil
}

func (c *Cert) optionRules() error {
	if !c.listsOK {
		return reason.New(reason.CertExtensionInvalid)
	}
	for _, o := range c.Crit {
		if o.Name != "verify-required" {
			return reason.New(reason.CertCriticalOption)
		}
	}
	for _, list := range [][]Option{c.Crit, c.Ext} {
		for i, o := range list {
			if i > 0 && o.Name <= list[i-1].Name {
				return reason.New(reason.CertExtensionInvalid) // a duplicate, or out of order
			}
			if _, ok := optionData(o.Data); !ok {
				return reason.New(reason.CertExtensionInvalid)
			}
		}
	}
	return nil
}

// verifyRequired reports the verify-required critical option.
func (c *Cert) verifyRequired() bool {
	for _, o := range c.Crit {
		if o.Name == "verify-required" {
			return true
		}
	}
	return false
}

// extValue returns an extension's value (the bytes inside its one SSH string).
func (c *Cert) extValue(name string) ([]byte, bool) {
	d, ok := c.Extension(name)
	if !ok {
		return nil, false
	}
	v, _ := optionData(d)
	return v, true
}

// KeyFP and CAFP are the fingerprints of section 2.
func (c *Cert) KeyFP() string { return Fingerprint(c.KeyWire) }
func (c *Cert) CAFP() string  { return Fingerprint(c.CAWire) }
