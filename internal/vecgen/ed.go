package vecgen

// Minimal edwards25519 arithmetic over math/big, used only to build the Ed25519 edge-case vectors of section 3.1
// (small-order points, non-canonical encodings, torsion components). It is slow and not constant time, and it is
// never used to verify anything: keeping it independent of crypto/ed25519 means the expected verdicts do not come
// from the library under test.

import (
	"crypto/ed25519"
	"crypto/sha512"
	"math/big"
)

var (
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edL = func() *big.Int {
		l, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
		return l.Add(l, new(big.Int).Lsh(big.NewInt(1), 252))
	}()
	edD = func() *big.Int { // d = -121665 / 121666 mod p
		n := new(big.Int).Sub(edP, big.NewInt(121665))
		return n.Mul(n, inv(big.NewInt(121666))).Mod(n, edP)
	}()
	edSqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(edP, big.NewInt(1)), 2), edP)
	edB      = func() point {
		y := new(big.Int).Mul(big.NewInt(4), inv(big.NewInt(5)))
		y.Mod(y, edP)
		pt, ok := recoverX(y, 0)
		if !ok {
			panic("base point")
		}
		return pt
	}()
	edO = point{big.NewInt(0), big.NewInt(1)}
)

type point struct{ x, y *big.Int }

func inv(a *big.Int) *big.Int { return new(big.Int).ModInverse(a, edP) }

func mod(a *big.Int) *big.Int { return a.Mod(a, edP) }

// recoverX returns the point with ordinate y and the given sign of x, if it is on the curve.
func recoverX(y *big.Int, sign uint) (point, bool) {
	y2 := mod(new(big.Int).Mul(y, y))
	u := mod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := mod(new(big.Int).Add(new(big.Int).Mul(edD, y2), big.NewInt(1)))
	x2 := mod(new(big.Int).Mul(u, inv(v)))
	x := new(big.Int).Exp(x2, new(big.Int).Rsh(new(big.Int).Add(edP, big.NewInt(3)), 3), edP)
	if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		x = mod(x.Mul(x, edSqrtM1))
	}
	if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		return point{}, false
	}
	if x.Sign() == 0 && sign == 1 {
		return point{}, false
	}
	if x.Bit(0) != sign {
		x = new(big.Int).Sub(edP, x)
	}
	return point{x, new(big.Int).Set(y)}, true
}

func (a point) add(b point) point {
	x1y2 := new(big.Int).Mul(a.x, b.y)
	y1x2 := new(big.Int).Mul(a.y, b.x)
	y1y2 := new(big.Int).Mul(a.y, b.y)
	x1x2 := new(big.Int).Mul(a.x, b.x)
	t := mod(new(big.Int).Mul(edD, new(big.Int).Mul(x1x2, y1y2)))
	x3 := mod(new(big.Int).Mul(new(big.Int).Add(x1y2, y1x2), inv(mod(new(big.Int).Add(big.NewInt(1), t)))))
	y3 := mod(new(big.Int).Mul(new(big.Int).Add(y1y2, x1x2), inv(mod(new(big.Int).Sub(big.NewInt(1), t)))))
	return point{x3, y3}
}

func (a point) neg() point { return point{mod(new(big.Int).Sub(edP, a.x)), new(big.Int).Set(a.y)} }

func (a point) mul(k *big.Int) point {
	r := edO
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = r.add(r)
		if k.Bit(i) == 1 {
			r = r.add(a)
		}
	}
	return r
}

func (a point) eq(b point) bool { return a.x.Cmp(b.x) == 0 && a.y.Cmp(b.y) == 0 }

// enc is the canonical 32-byte encoding: y little-endian, sign of x in the top bit.
func (a point) enc() []byte { return encY(a.y, a.x.Bit(0)) }

// encY writes any integer y (also a non-canonical y + p) little-endian with the sign bit.
func encY(y *big.Int, sign uint) []byte {
	be := y.FillBytes(make([]byte, 32))
	out := make([]byte, 32)
	for i := range be {
		out[i] = be[31-i]
	}
	out[31] |= byte(sign) << 7
	return out
}

func scalarLE(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[i] = b[len(b)-1-i]
	}
	return new(big.Int).SetBytes(be)
}

func scalarBytes(s *big.Int) []byte {
	be := s.FillBytes(make([]byte, 32))
	out := make([]byte, 32)
	for i := range be {
		out[i] = be[31-i]
	}
	return out
}

// secretScalar is the clamped scalar a of an RFC 8032 Ed25519 seed.
func secretScalar(seed []byte) *big.Int {
	h := sha512.Sum512(seed)
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return scalarLE(h[:32])
}

// challenge is k = SHA-512(R || A || M) mod L.
func challenge(r, a, m []byte) *big.Int {
	h := sha512.New()
	h.Write(r)
	h.Write(a)
	h.Write(m)
	return new(big.Int).Mod(scalarLE(h.Sum(nil)), edL)
}

func sha512Sum(s string) []byte { h := sha512.Sum512([]byte(s)); return h[:] }

// torsion returns the eight points of small order, generated from a point of order 8 (no constants copied in).
func torsion() []point {
	for y := int64(2); ; y++ {
		p, ok := recoverX(big.NewInt(y), 0)
		if !ok {
			continue
		}
		t := p.mul(edL) // the torsion component of p
		if t.mul(big.NewInt(4)).eq(edO) {
			continue // order below 8
		}
		out := make([]point, 8)
		acc := edO
		for i := range out {
			out[i] = acc
			acc = acc.add(t)
		}
		return out
	}
}

// smallYPoint returns a point of large order whose ordinate is below 19, so that y + p is a second, non-canonical
// encoding of it.
func smallYPoint() (point, int64) {
	for y := int64(2); y < 19; y++ {
		p, ok := recoverX(big.NewInt(y), 0)
		if ok && !p.mul(big.NewInt(8)).eq(edO) {
			return p, y
		}
	}
	panic("no small-y point of large order")
}

// selfTest checks the arithmetic against crypto/ed25519 once: the base point times a seed's scalar is its public key.
func edSelfTest(k *Key) {
	if string(edB.mul(secretScalar(k.Seed[:])).enc()) != string(k.Pub) {
		panic("vecgen: edwards25519 arithmetic disagrees with crypto/ed25519")
	}
	if !edB.mul(edL).eq(edO) {
		panic("vecgen: base point order")
	}
	_ = ed25519.PublicKeySize
}
func bigInt(i int64) *big.Int { return big.NewInt(i) }
