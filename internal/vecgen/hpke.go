package vecgen

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"

	"golang.org/x/crypto/curve25519"
)

// hpkeSeal is RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, single shot with empty AAD,
// written out here with a deterministic ephemeral key so the vectors are reproducible. The library opens with the
// standard library's crypto/hpke, so every key file is a cross-check of one against the other. Returns enc || ct.
func hpkeSeal(pkR []byte, ephemeralSeed string, info, pt []byte) []byte {
	skE := sha256.Sum256([]byte("jumpcheck-test-hpke-ephemeral-v1:" + ephemeralSeed))
	pkE, err := curve25519.X25519(skE[:], curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	dh, err := curve25519.X25519(skE[:], pkR)
	if err != nil {
		panic(err)
	}
	kemSuite := []byte{'K', 'E', 'M', 0x00, 0x20}
	kemContext := append(append([]byte{}, pkE...), pkR...)
	eaePRK := labeledExtract(kemSuite, nil, "eae_prk", dh)
	shared := labeledExpand(kemSuite, eaePRK, "shared_secret", kemContext, 32)

	suite := []byte{'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x02}
	pskIDHash := labeledExtract(suite, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(suite, nil, "info_hash", info)
	ksContext := append(append([]byte{0x00}, pskIDHash...), infoHash...)
	secret := labeledExtract(suite, shared, "secret", nil)
	key := labeledExpand(suite, secret, "key", ksContext, 32)
	nonce := labeledExpand(suite, secret, "base_nonce", ksContext, 12)

	b, _ := aes.NewCipher(key)
	a, _ := cipher.NewGCM(b)
	return append(pkE, a.Seal(nil, nonce, pt, nil)...)
}

func labeledExtract(suite, salt []byte, label string, ikm []byte) []byte {
	in := append(append(append([]byte("HPKE-v1"), suite...), label...), ikm...)
	prk, err := hkdf.Extract(sha256.New, in, salt)
	if err != nil {
		panic(err)
	}
	return prk
}

func labeledExpand(suite, prk []byte, label string, info []byte, n int) []byte {
	l := make([]byte, 2)
	binary.BigEndian.PutUint16(l, uint16(n))
	in := append(append(append(append(l, "HPKE-v1"...), suite...), label...), info...)
	out, err := hkdf.Expand(sha256.New, prk, string(in), n)
	if err != nil {
		panic(err)
	}
	return out
}
