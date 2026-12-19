package objects

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"testing"
)

func TestSealedAnswerRoundTripAndBuckets(t *testing.T) {
	priv, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	var sizes []int
	for _, n := range []int{0, 10, 1012, 1013, 5000} {
		a := bytes.Repeat([]byte{'x'}, n)
		s, err := SealAnswer(pub, "a", "00112233445566778899aabbccddeeff", []byte("stmt"), a)
		if err != nil {
			t.Fatal(err)
		}
		st, got, err := OpenAnswer(priv, "a", "00112233445566778899aabbccddeeff", s)
		if err != nil || !bytes.Equal(got, a) || string(st) != "stmt" {
			t.Fatalf("round trip of %d bytes: %v", n, err)
		}
		sizes = append(sizes, len(s))
	}
	if sizes[0] != sizes[1] || sizes[1] != sizes[2] || sizes[3] == sizes[2] || sizes[4] <= sizes[3] {
		t.Fatalf("sealed sizes do not follow the buckets: %v", sizes)
	}
	s, _ := SealAnswer(pub, "a", "00112233445566778899aabbccddeeff", nil, []byte("x"))
	if _, _, err := OpenAnswer(priv, "a", "ffffffffffffffffffffffffffffffff", s); err == nil {
		t.Fatal("an answer sealed for one request id opened under another")
	}
	if _, err := SealAnswer(make([]byte, 31), "a", "00", nil, nil); err == nil {
		t.Fatal("a 31-byte answer key was accepted")
	}
}
