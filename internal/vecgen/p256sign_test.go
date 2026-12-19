package vecgen

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"testing"
)

// TestRFC6979P256 checks the nonce against RFC 6979 A.2.5 (P-256, SHA-256, message "sample").
func TestRFC6979P256(t *testing.T) {
	d, _ := new(big.Int).SetString("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16)
	h := sha256.Sum256([]byte("sample"))
	k := rfc6979K(d, h[:])
	if got := hex.EncodeToString(k.Bytes()); got != "a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60" {
		t.Fatalf("k = %s", got)
	}
	kr := newKeyring()
	key := kr.P256("rfc6979-check", "none")
	r, s := p256Sign(key, []byte("sample"))
	if !ecdsa.Verify(&key.p256.PublicKey, h[:], r, s) {
		t.Fatal("signature does not verify")
	}
	if s.Cmp(new(big.Int).Rsh(p256Order, 1)) > 0 {
		t.Fatal("high S")
	}
}

// TestForgedPasskeyBoundaries: the accept-boundary vectors really sit on the boundary. R.x is at or above n and on the
// curve; the derived passkey verifies (r, s) for e; s is exactly (n-1)/2 in the other.
func TestForgedPasskeyBoundaries(t *testing.T) {
	x, y := pointAtOrAboveN()
	if x.Cmp(p256Order) < 0 || !p256Curve.IsOnCurve(x, y) {
		t.Fatal("R is not a curve point with x >= n")
	}
	e := new(big.Int).SetBytes([]byte("some digest of thirty-two bytes!"))
	s := big.NewInt(0x1234567)
	k, sig := forgedPasskey("check", e, x, y, s)
	r := new(big.Int).SetBytes(sig[:32])
	if r.Cmp(new(big.Int).Sub(x, p256Order)) != 0 || !ecdsa.Verify(&k.p256.PublicKey, e.FillBytes(make([]byte, 32)), r, s) {
		t.Fatal("R.x >= n signature does not verify")
	}
	half := new(big.Int).Rsh(new(big.Int).Sub(p256Order, big.NewInt(1)), 1)
	rx, ry := p256Curve.ScalarBaseMult(big.NewInt(7).FillBytes(make([]byte, 32)))
	k2, sig2 := forgedPasskey("check-half", e, rx, ry, half)
	if new(big.Int).SetBytes(sig2[32:]).Cmp(half) != 0 ||
		!ecdsa.Verify(&k2.p256.PublicKey, e.FillBytes(make([]byte, 32)), new(big.Int).SetBytes(sig2[:32]), half) {
		t.Fatal("s = (n-1)/2 signature does not verify")
	}
}
