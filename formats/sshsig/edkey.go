package sshsig

import "math/big"

// Ed25519 public-key rule 1 of section 3.1: 32 bytes, canonical (y below p), on the curve, and not one of the eight
// points of small order. crypto/ed25519 accepts non-canonical and small-order keys, so the check runs in front of
// it. Public keys are public, so math/big's variable time is acceptable here; this is never used on secrets.

var (
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edD = func() *big.Int {
		n := new(big.Int).Sub(edP, big.NewInt(121665))
		n.Mul(n, new(big.Int).ModInverse(big.NewInt(121666), edP))
		return n.Mod(n, edP)
	}()
	edSqrtM1 = new(big.Int).Exp(big.NewInt(2), new(big.Int).Rsh(new(big.Int).Sub(edP, big.NewInt(1)), 2), edP)
)

// ed25519KeyOK reports whether pub satisfies rule 1.
func ed25519KeyOK(pub []byte) bool {
	if len(pub) != 32 {
		return false
	}
	be := make([]byte, 32)
	for i := range pub {
		be[i] = pub[31-i]
	}
	sign := uint(be[0] >> 7)
	be[0] &= 0x7f
	y := new(big.Int).SetBytes(be)
	if y.Cmp(edP) >= 0 {
		return false // non-canonical
	}
	x, ok := recoverX(y, sign)
	if !ok {
		return false // not on the curve
	}
	// Small order: [8]P is the identity. Three doublings.
	px, py := x, y
	for i := 0; i < 3; i++ {
		px, py = edAdd(px, py, px, py)
	}
	return !(px.Sign() == 0 && py.Cmp(big.NewInt(1)) == 0)
}

func recoverX(y *big.Int, sign uint) (*big.Int, bool) {
	m := func(a *big.Int) *big.Int { return a.Mod(a, edP) }
	y2 := m(new(big.Int).Mul(y, y))
	u := m(new(big.Int).Sub(y2, big.NewInt(1)))
	v := m(new(big.Int).Add(new(big.Int).Mul(edD, y2), big.NewInt(1)))
	x2 := m(new(big.Int).Mul(u, new(big.Int).ModInverse(v, edP)))
	x := new(big.Int).Exp(x2, new(big.Int).Rsh(new(big.Int).Add(edP, big.NewInt(3)), 3), edP)
	if m(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		x = m(x.Mul(x, edSqrtM1))
	}
	if m(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		return nil, false
	}
	if x.Sign() == 0 && sign == 1 {
		return nil, false // x = 0 has no negative: a non-canonical sign bit
	}
	if x.Bit(0) != sign {
		x.Sub(edP, x)
	}
	return x, true
}

// edAdd is the twisted Edwards addition law for a = -1 (affine).
func edAdd(x1, y1, x2, y2 *big.Int) (*big.Int, *big.Int) {
	m := func(a *big.Int) *big.Int { return a.Mod(a, edP) }
	x1y2 := new(big.Int).Mul(x1, y2)
	y1x2 := new(big.Int).Mul(y1, x2)
	y1y2 := new(big.Int).Mul(y1, y2)
	x1x2 := new(big.Int).Mul(x1, x2)
	t := m(new(big.Int).Mul(edD, new(big.Int).Mul(x1x2, y1y2)))
	x3 := m(new(big.Int).Mul(new(big.Int).Add(x1y2, y1x2), new(big.Int).ModInverse(m(new(big.Int).Add(big.NewInt(1), t)), edP)))
	y3 := m(new(big.Int).Mul(new(big.Int).Add(y1y2, x1x2), new(big.Int).ModInverse(m(new(big.Int).Sub(big.NewInt(1), t)), edP)))
	return x3, y3
}

// edRawKey returns the 32-byte point of an ssh-ed25519 or sk-ssh-ed25519 wire blob.
func edRawKey(pubWire []byte) ([]byte, bool) {
	r := reader{b: pubWire}
	if _, ok := r.str(); !ok {
		return nil, false
	}
	k, ok := r.str()
	return k, ok
}
