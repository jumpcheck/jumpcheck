// Package sshsig verifies SSHSIG signatures (OpenSSH PROTOCOL.sshsig) as profiled by SPEC-formats.md sections 1.2
// and 3. It implements step 3 of the verification order (section 1.4): algorithm, namespace, key in the role set,
// then the signature math; the threshold across several signatures is the caller's, counted on distinct keys.
//
// golang.org/x/crypto/ssh is used for public key and signature parsing and for the curve math only; the SSHSIG
// framing, the signed-data construction, the namespace check and the policy are here.
package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Key and hash names accepted by section 3 for object signatures: Ed25519 and sk-Ed25519 with SHA-512, nothing else.
const (
	KeyEd25519   = "ssh-ed25519"
	KeySKEd25519 = "sk-ssh-ed25519@openssh.com"

	Magic     = "SSHSIG"
	Version   = 1
	flagUP    = 0x01 // user presence (PROTOCOL.u2f)
	flagUV    = 0x04 // user verification
	maxBlob   = 512  // section 1.2: sig.sig, the binary SSHSIG blob, at most 512 bytes
	armorHead = "-----BEGIN SSH SIGNATURE-----"
	armorFoot = "-----END SSH SIGNATURE-----"
	cr        = byte(13)
	lf        = byte(10)
)

// parseableTypes are the key types golang.org/x/crypto/ssh parses. A blob of one of these types that fails to parse
// is malformed; a type outside this list cannot be parsed at all and is decided by its type string (algorithm).
var parseableTypes = map[string]bool{
	"ssh-rsa": true, "ssh-dss": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true,
	"ecdsa-sha2-nistp521": true, KeyEd25519: true, KeySKEd25519: true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// Options are policy switches. The zero value is the v1 profile of section 3.
type Options struct {
	// RequireUV demands the user-verification flag on sk signatures (roles with `uv`).
	RequireUV bool
	// UVRequired, when set, decides per signing key whether user verification is needed (a union key set mixes
	// roles with and without `uv`); it overrides RequireUV.
	UVRequired func(ssh.PublicKey) bool
}

// Verify checks the binary SSHSIG blob over data for one namespace against the keys of the expected role. It returns
// the key that signed (one of keys). The signature is checked over data exactly as received. Refusals follow the
// class order of section 1.2: malformed, algorithm, namespace, unknown, presence, bad.
func Verify(blob, data []byte, namespace string, keys []ssh.PublicKey, o Options) (ssh.PublicKey, error) {
	if len(blob) > maxBlob {
		return nil, reason.New(reason.SizeExceeded)
	}
	// Malformed: framing, the public key, and the signature wire, all before any algorithm decision.
	if !bytes.HasPrefix(blob, []byte(Magic)) {
		return nil, reason.New(reason.EncInvalid)
	}
	r := reader{b: blob[len(Magic):]}
	ver, ok := r.u32()
	pubWire, ok2 := r.str()
	ns, ok3 := r.str()
	reserved, ok4 := r.str()
	hashName, ok5 := r.str()
	sigWire, ok6 := r.str()
	if !(ok && ok2 && ok3 && ok4 && ok5 && ok6) || len(r.b) != 0 || ver != Version || len(reserved) != 0 {
		return nil, reason.New(reason.EncInvalid)
	}
	keyType, ok := peekString(pubWire)
	if !ok {
		return nil, reason.New(reason.EncInvalid)
	}
	var pub ssh.PublicKey
	if parseableTypes[string(keyType)] {
		var err error
		if pub, err = ssh.ParsePublicKey(pubWire); err != nil || !bytes.Equal(pub.Marshal(), pubWire) {
			return nil, reason.New(reason.EncInvalid) // does not parse, or has trailing bytes
		}
	}
	format, sigBlob, rest, ok := splitSignature(sigWire)
	if !ok {
		return nil, reason.New(reason.EncInvalid)
	}
	if pub == nil {
		return nil, reason.New(reason.SigAlgorithm) // a type nobody here parses: its layout is unknown, so not malformed
	}
	sk := string(keyType) == KeySKEd25519
	if sk && len(rest) != 5 || !sk && len(rest) != 0 {
		return nil, reason.New(reason.EncInvalid) // sk: flags and counter exactly; otherwise nothing after the blob
	}

	// Algorithm, decided before any signature math (section 3).
	if t := string(keyType); t != KeyEd25519 && t != KeySKEd25519 {
		return nil, reason.New(reason.SigAlgorithm)
	}
	if string(hashName) != "sha512" || string(format) != string(keyType) {
		return nil, reason.New(reason.SigAlgorithm)
	}
	sig := &ssh.Signature{Format: string(format), Blob: sigBlob}
	var flags byte
	if sk {
		sig.Rest, flags = rest, rest[0]
	}

	// Namespace (W2), then the key against the role set of the verifier's own context.
	if string(ns) != namespace {
		return nil, reason.New(reason.SigNamespace)
	}
	var signer ssh.PublicKey
	for _, k := range keys {
		if bytes.Equal(k.Marshal(), pub.Marshal()) {
			signer = k
			break
		}
	}
	if signer == nil {
		return nil, reason.New(reason.SigKeyUnknown)
	}

	// sk keys: presence (and verification where the role says so) is part of the policy, checked before the math.
	needUV := o.RequireUV
	if o.UVRequired != nil {
		needUV = o.UVRequired(signer)
	}
	if sk && (flags&flagUP == 0 || needUV && flags&flagUV == 0) {
		return nil, reason.New(reason.SigNoPresence)
	}

	// Section 3.1 rule 1 for the key taken from the blob, before the math: crypto/ed25519 accepts small-order and
	// non-canonical keys (an identity key with R = identity and S = 0 verifies for every message). Class `bad`.
	if raw, ok := edRawKey(pubWire); !ok || !ed25519KeyOK(raw) {
		return nil, reason.New(reason.SigInvalid)
	}
	if err := pub.Verify(signedData(namespace, data), sig); err != nil {
		return nil, reason.New(reason.SigInvalid)
	}
	return signer, nil
}

// Sign makes the binary SSHSIG blob of an ssh-ed25519 key over data in one namespace (hash sha512). Ed25519 is
// deterministic, so two implementations produce the same bytes (section 17.1, producer vectors).
func Sign(priv ed25519.PrivateKey, namespace string, data []byte) ([]byte, error) {
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return nil, err
	}
	str := func(out, b []byte) []byte {
		out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
		return append(out, b...)
	}
	sig := str(str(nil, []byte(KeyEd25519)), ed25519.Sign(priv, signedData(namespace, data)))
	out := binary.BigEndian.AppendUint32([]byte(Magic), Version)
	for _, f := range [][]byte{pub.Marshal(), []byte(namespace), nil, []byte("sha512"), sig} {
		out = str(out, f)
	}
	return out, nil
}

// SignSK makes the binary SSHSIG blob of a software sk-ssh-ed25519 authenticator (vectors only, section 17.5): the
// key's application, the given flags and counter, hash sha512.
func SignSK(priv ed25519.PrivateKey, app string, flags byte, counter uint32, namespace string, data []byte) ([]byte, error) {
	str := func(out, b []byte) []byte {
		out = binary.BigEndian.AppendUint32(out, uint32(len(b)))
		return append(out, b...)
	}
	pubWire := str(str(str(nil, []byte(KeySKEd25519)), priv.Public().(ed25519.PublicKey)), []byte(app))
	appHash := sha256.Sum256([]byte(app))
	dataHash := sha256.Sum256(signedData(namespace, data))
	msg := append(appHash[:], flags)
	msg = binary.BigEndian.AppendUint32(msg, counter)
	msg = append(msg, dataHash[:]...)
	sig := str(str(nil, []byte(KeySKEd25519)), ed25519.Sign(priv, msg))
	sig = append(sig, flags)
	sig = binary.BigEndian.AppendUint32(sig, counter)
	out := binary.BigEndian.AppendUint32([]byte(Magic), Version)
	for _, f := range [][]byte{pubWire, []byte(namespace), nil, []byte("sha512"), sig} {
		out = str(out, f)
	}
	return out, nil
}

// RawKey returns the 32-byte Ed25519 point of an ssh-ed25519 or sk-ssh-ed25519 key, the identity that key slots
// compare (section 4.1, SF-31).
func RawKey(k ssh.PublicKey) ([]byte, bool) {
	if t := k.Type(); t != KeyEd25519 && t != KeySKEd25519 {
		return nil, false
	}
	raw, ok := edRawKey(k.Marshal())
	return raw, ok && len(raw) == 32
}

// KeyOK applies section 3.1 rule 1 (canonical, on the curve, not of small order) to a 32-byte Ed25519 point.
func KeyOK(raw []byte) bool { return len(raw) == 32 && ed25519KeyOK(raw) }

// signedData builds the blob the signature covers (PROTOCOL.sshsig): magic, namespace, reserved, hash name
// (sha512), and the SHA-512 of the message, each a string.
func signedData(ns string, msg []byte) []byte {
	s := sha512.Sum512(msg)
	out := []byte(Magic)
	for _, f := range [][]byte{[]byte(ns), nil, []byte("sha512"), s[:]} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// splitSignature reads the SSH signature wire: string format, string blob, and returns what follows (for sk keys:
// byte flags and uint32 counter).
func splitSignature(w []byte) (format, blob, rest []byte, ok bool) {
	r := reader{b: w}
	format, ok = r.str()
	if !ok {
		return nil, nil, nil, false
	}
	blob, ok = r.str()
	return format, blob, r.b, ok
}

// DecodeArmor strips the armour of a .sig file (section 1.2): header line, base64 lines of 1 to 76 characters,
// footer line, every line ended by LF, nothing before or after. Any CR is refused: Go's base64 decoder skips CR and
// LF silently, so the check is made here on the raw bytes.
func DecodeArmor(armored []byte) ([]byte, error) {
	if bytes.IndexByte(armored, cr) >= 0 || !bytes.HasSuffix(armored, []byte{lf}) {
		return nil, reason.New(reason.EncInvalid)
	}
	lines := bytes.Split(armored[:len(armored)-1], []byte{lf})
	if len(lines) < 3 || string(lines[0]) != armorHead || string(lines[len(lines)-1]) != armorFoot {
		return nil, reason.New(reason.EncInvalid)
	}
	var body []byte
	for _, l := range lines[1 : len(lines)-1] {
		if len(l) == 0 || len(l) > 76 {
			return nil, reason.New(reason.EncInvalid)
		}
		body = append(body, l...)
	}
	if len(body) > (maxBlob+2)/3*4 {
		return nil, reason.New(reason.SizeExceeded)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(string(body))
	if err != nil || base64.StdEncoding.EncodeToString(blob) != string(body) {
		return nil, reason.New(reason.EncInvalid)
	}
	return blob, nil
}

// reader is a minimal SSH wire reader (RFC 4251 uint32 and string).
type reader struct{ b []byte }

func (r *reader) u32() (uint32, bool) {
	if len(r.b) < 4 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, true
}

func (r *reader) str() ([]byte, bool) {
	n, ok := r.u32()
	if !ok || uint64(n) > uint64(len(r.b)) {
		return nil, false
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s, true
}

func peekString(w []byte) ([]byte, bool) {
	r := reader{b: w}
	return r.str()
}

// PublicKey returns the key an SSHSIG blob names, unverified: the caller pins it (for example by fingerprint) and
// then calls Verify with it.
func PublicKey(blob []byte) (ssh.PublicKey, error) {
	if len(blob) > maxBlob || !bytes.HasPrefix(blob, []byte(Magic)) {
		return nil, reason.New(reason.EncInvalid)
	}
	r := reader{b: blob[len(Magic):]}
	if _, ok := r.u32(); !ok {
		return nil, reason.New(reason.EncInvalid)
	}
	pubWire, ok := r.str()
	if !ok {
		return nil, reason.New(reason.EncInvalid)
	}
	k, err := ssh.ParsePublicKey(pubWire)
	if err != nil {
		return nil, reason.New(reason.EncInvalid)
	}
	return k, nil
}
