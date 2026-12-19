package objects

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"math/big"
)

// The ECDSA P-256 rules of section 3.1, checked in front of the library: crypto/ecdsa accepts high-S, and SSH
// libraries read mpints leniently. P-256 is accepted in two places only: the passkey signature of a delegation
// (section 12) and the session key of a browser-origin certificate (section 13, OD-6).

var (
	p256N     = elliptic.P256().Params().N
	p256HalfN = new(big.Int).Rsh(new(big.Int).Sub(p256N, big.NewInt(1)), 1) // (n-1)/2
)

// p256Key is rule 1: exactly 65 bytes 0x04 || X || Y, X and Y below p, on the curve (cofactor 1: no subgroup check).
// Compressed and hybrid forms and the point at infinity are refused.
func p256Key(q []byte) (*ecdsa.PublicKey, bool) {
	if len(q) != 65 || q[0] != 4 {
		return nil, false
	}
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), q)
	if err != nil {
		return nil, false
	}
	return k, true
}

// p256Verify is rules 2, 4 and 5: 0 < r < n, 0 < s <= (n-1)/2 (high-S refused, never normalised), e = SHA-256 of the
// whole message, and the FIPS 186-5 equation with r compared to R.x mod n (crypto/ecdsa reduces R.x and refuses the
// point at infinity).
func p256Verify(k *ecdsa.PublicKey, msg []byte, r, s *big.Int) bool {
	if r.Sign() <= 0 || r.Cmp(p256N) >= 0 || s.Sign() <= 0 || s.Cmp(p256HalfN) > 0 {
		return false
	}
	e := sha256.Sum256(msg)
	return ecdsa.Verify(k, e[:], r, s)
}

// p256Fixed reads the delegation encoding of rule 3: 64 bytes r || s, each 32 bytes big-endian.
func p256Fixed(sig []byte) (r, s *big.Int, ok bool) {
	if len(sig) != 64 {
		return nil, nil, false
	}
	return new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]), true
}

// mpint reads one RFC 4251 mpint in its minimal form: not negative, no leading 0x00 unless the next byte has its high
// bit set, that 0x00 present when it is needed, at most 33 bytes. Zero (an empty mpint) is read, and refused later by
// the range rule.
func mpint(w *wire) (*big.Int, bool) {
	b := w.str()
	if !w.ok || len(b) > 33 {
		return nil, false
	}
	if len(b) > 0 {
		if b[0]&0x80 != 0 { // negative
			return nil, false
		}
		if b[0] == 0 && (len(b) == 1 || b[1]&0x80 == 0) { // a 0x00 that is not needed
			return nil, false
		}
	}
	return new(big.Int).SetBytes(b), true
}

// p256SSH reads the SSH user-authentication encoding of rule 3 (RFC 5656): the signature blob of the string
// ecdsa-sha2-nistp256 and one string holding mpint r and mpint s and nothing else; no byte after the blob.
func p256SSH(userSig []byte) (r, s *big.Int, ok bool) {
	w := wire{b: userSig, ok: true}
	if string(w.str()) != "ecdsa-sha2-nistp256" {
		return nil, nil, false
	}
	inner := wire{b: w.str(), ok: w.ok}
	if !w.end() {
		return nil, nil, false
	}
	r, ok1 := mpint(&inner)
	s, ok2 := mpint(&inner)
	if !ok1 || !ok2 || !inner.end() {
		return nil, nil, false
	}
	return r, s, true
}
