package vecgen

import (
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"math/big"
)

// P-256 signing for the vectors: deterministic (RFC 6979 with SHA-256), so a regenerated vector is byte-identical,
// and low-S by default (SPEC-formats 3.1 rule 2). The edge-case vectors take (r, s) and change them on purpose.

var (
	p256Curve = elliptic.P256()
	p256Order = p256Curve.Params().N
)

// rfc6979K is the deterministic nonce of RFC 6979 section 3.2 for P-256 and SHA-256 (qlen = hlen = 256).
func rfc6979K(d *big.Int, h1 []byte) *big.Int {
	x := d.FillBytes(make([]byte, 32))
	hm := new(big.Int).Mod(new(big.Int).SetBytes(h1), p256Order).FillBytes(make([]byte, 32))
	v := make([]byte, 32)
	for i := range v {
		v[i] = 1
	}
	k := make([]byte, 32)
	mac := func(key []byte, parts ...[]byte) []byte {
		m := hmac.New(sha256.New, key)
		for _, p := range parts {
			m.Write(p)
		}
		return m.Sum(nil)
	}
	k = mac(k, v, []byte{0}, x, hm)
	v = mac(k, v)
	k = mac(k, v, []byte{1}, x, hm)
	v = mac(k, v)
	for {
		v = mac(k, v)
		t := new(big.Int).SetBytes(v)
		if t.Sign() > 0 && t.Cmp(p256Order) < 0 {
			return t
		}
		k = mac(k, v, []byte{0})
		v = mac(k, v)
	}
}

// p256Sign signs SHA-256(msg) with k's private scalar and returns low-S (r, s).
func p256Sign(key *Key, msg []byte) (r, s *big.Int) {
	if key.p256 == nil {
		panic("p256Sign: not a P-256 key: " + key.Name)
	}
	h := sha256.Sum256(msg)
	return p256SignDigest(key, h[:])
}

// p256SignDigest signs a given digest (at most 32 bytes used as e), low-S: the vectors that sign another hash.
func p256SignDigest(key *Key, h []byte) (r, s *big.Int) {
	d := key.p256.D
	e := new(big.Int).SetBytes(h)
	kk := rfc6979K(d, h)
	rx, _ := p256Curve.ScalarBaseMult(kk.FillBytes(make([]byte, 32)))
	r = new(big.Int).Mod(rx, p256Order)
	s = new(big.Int).Mul(r, d)
	s.Add(s, e)
	s.Mul(s, new(big.Int).ModInverse(kk, p256Order))
	s.Mod(s, p256Order)
	if s.Cmp(new(big.Int).Rsh(p256Order, 1)) > 0 {
		s.Sub(p256Order, s)
	}
	return r, s
}

// fixed64 is the delegation encoding: r || s, each 32 bytes big-endian (a value too large for 32 bytes is cut).
func fixed64(r, s *big.Int) []byte {
	out := make([]byte, 64)
	rb, sb := r.Bytes(), s.Bytes()
	copy(out[32-min(32, len(rb)):32], rb[max(0, len(rb)-32):])
	copy(out[64-min(32, len(sb)):], sb[max(0, len(sb)-32):])
	return out
}

// mpintOf is the minimal RFC 4251 mpint body of a non-negative integer.
func mpintOf(x *big.Int) []byte {
	b := x.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

// sshP256Sig is the RFC 5656 signature blob from two mpint bodies (given raw, so the vectors can break them).
func sshP256Sig(rBody, sBody []byte) []byte {
	inner := sshString(sshString(nil, rBody), sBody)
	return sshString(sshString(nil, []byte(KindP)), inner)
}
