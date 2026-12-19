package vecgen

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha3"

	"golang.org/x/crypto/curve25519"
)

// KindXW is the hybrid audit key of J11: MLKEM768-X25519 (X-Wing), draft-ietf-hpke-pq, HPKE KEM id 0x647a.
const KindXW = "mlkem768x25519"

// xwingLabel is the hybrid KEM's domain label, the six bytes \./ /^\ of draft-ietf-hpke-pq.
var xwingLabel = []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}

// Hybrid returns the MLKEM768-X25519 test audit key: its 32-byte seed is SHA-256 of the label, and the public key
// is the one crypto/hpke derives from that seed (ML-KEM-768 encapsulation key, then the X25519 point: 1216 bytes).
func (kr *keyring) Hybrid(name, role string) *Key {
	label := "jumpcheck-test-mlkem768x25519-v1:" + name
	k := &Key{Name: name, Kind: KindXW, Role: role, Label: label, Seed: sha256.Sum256([]byte(label))}
	priv, err := hpke.MLKEM768X25519().NewPrivateKey(k.Seed[:])
	if err != nil {
		panic(err)
	}
	k.Pub = priv.PublicKey().Bytes()
	return kr.put(k)
}

// hpkeSealHybrid is RFC 9180 base mode with the MLKEM768-X25519 KEM, HKDF-SHA256, AES-256-GCM, single shot with
// empty AAD, written out with a deterministic X25519 ephemeral key and ML-KEM encapsulation randomness, so the vectors
// are reproducible. The library opens with crypto/hpke, so every hybrid key file cross-checks one against the other.
// Returns enc || ct, where enc is the ML-KEM ciphertext (1088 bytes) followed by the X25519 ephemeral point.
func hpkeSealHybrid(pkR []byte, ephemeralSeed string, info, pt []byte) []byte {
	ekPQ, err := mlkem.NewEncapsulationKey768(pkR[:mlkem.EncapsulationKeySize768])
	if err != nil {
		panic(err)
	}
	pkT := pkR[mlkem.EncapsulationKeySize768:]
	random := sha256.Sum256([]byte("jumpcheck-test-mlkem-encaps-v1:" + ephemeralSeed))
	ssPQ, ctPQ, err := mlkemtest.Encapsulate768(ekPQ, random[:])
	if err != nil {
		panic(err)
	}
	skE := sha256.Sum256([]byte("jumpcheck-test-hpke-ephemeral-v1:" + ephemeralSeed))
	ctT, err := curve25519.X25519(skE[:], curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	ssT, err := curve25519.X25519(skE[:], pkT)
	if err != nil {
		panic(err)
	}
	h := sha3.New256()
	for _, b := range [][]byte{ssPQ, ssT, ctT, pkT, xwingLabel} {
		h.Write(b)
	}
	shared := h.Sum(nil)

	suite := []byte{'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02}
	pskIDHash := labeledExtract(suite, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(suite, nil, "info_hash", info)
	ksContext := append(append([]byte{0x00}, pskIDHash...), infoHash...)
	secret := labeledExtract(suite, shared, "secret", nil)
	key := labeledExpand(suite, secret, "key", ksContext, 32)
	nonce := labeledExpand(suite, secret, "base_nonce", ksContext, 12)
	b, _ := aes.NewCipher(key)
	a, _ := cipher.NewGCM(b)
	enc := append(append([]byte{}, ctPQ...), ctT...)
	return append(enc, a.Seal(nil, nonce, pt, nil)...)
}
