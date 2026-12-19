package vecgen

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"sort"

	"golang.org/x/crypto/curve25519"
)

// Key kinds.
const (
	KindEd  = "ssh-ed25519"
	KindSK  = "sk-ssh-ed25519@openssh.com"
	KindRSA = "ssh-rsa"
	KindP   = "ecdsa-sha2-nistp256"
	KindX   = "x25519" // the audit key (section 4.1 audit_key); not an SSH key
)

// Key is a test key derived from its name (section 17.1). Private keys never leave the generator.
type Key struct {
	Name  string
	Kind  string
	Role  string
	App   string // sk keys: the application string
	Label string // derivation label
	Seed  [32]byte
	Priv  ed25519.PrivateKey
	Pub   ed25519.PublicKey
	blob  []byte // RSA and P-256: the wire blob
	p256  *ecdsa.PrivateKey
}

type keyring struct{ keys map[string]*Key }

func newKeyring() *keyring { return &keyring{keys: map[string]*Key{}} }

func (kr *keyring) put(k *Key) *Key {
	if old, ok := kr.keys[k.Name]; ok {
		if old.Kind != k.Kind || old.App != k.App {
			panic("vecgen: key name reused with another kind: " + k.Name)
		}
		return old
	}
	kr.keys[k.Name] = k
	return k
}

// Ed returns the Ed25519 test key: seed = SHA-256("jumpcheck-test-key-v1:" + name).
func (kr *keyring) Ed(name, role string) *Key {
	label := "jumpcheck-test-key-v1:" + name
	k := &Key{Name: name, Kind: KindEd, Role: role, Label: label, Seed: sha256.Sum256([]byte(label))}
	k.Priv = ed25519.NewKeyFromSeed(k.Seed[:])
	k.Pub = k.Priv.Public().(ed25519.PublicKey)
	return kr.put(k)
}

// X25519 returns the X25519 test key of X25519Pub: scalar = SHA-256("jumpcheck-test-x25519-v1:" + name).
func (kr *keyring) X25519(name, role string) *Key {
	label := "jumpcheck-test-x25519-v1:" + name
	k := &Key{Name: name, Kind: KindX, Role: role, Label: label, Seed: sha256.Sum256([]byte(label))}
	k.Pub = X25519Pub(name)
	return kr.put(k)
}

// SK returns a software sk-ssh-ed25519 key with the same seed derivation and the given application.
func (kr *keyring) SK(name, role, app string) *Key {
	label := "jumpcheck-test-key-v1:" + name
	k := &Key{Name: name, Kind: KindSK, Role: role, App: app, Label: label, Seed: sha256.Sum256([]byte(label))}
	k.Priv = ed25519.NewKeyFromSeed(k.Seed[:])
	k.Pub = k.Priv.Public().(ed25519.PublicKey)
	return kr.put(k)
}

// RSA returns a public-only ssh-rsa key with a modulus derived from the name. It parses as a key; it is only ever
// used for vectors that must be refused by key type before any signature math, so no private key exists.
func (kr *keyring) RSA(name, role string) *Key {
	label := "jumpcheck-test-key-rsa-v1:" + name
	var nb []byte
	// A 1024-bit modulus: large enough to parse as an RSA key, small enough that a framed SSHSIG stays under the
	// 512-byte blob cap of section 1.2, so the vector reaches the algorithm check and not the size check.
	for i := 0; len(nb) < 128; i++ {
		h := sha512.Sum512([]byte(label + ":" + string(rune('0'+i))))
		nb = append(nb, h[:]...)
	}
	nb = nb[:128]
	nb[0] |= 0x80
	nb[127] |= 1
	w := sshString(nil, []byte(KindRSA))
	w = sshMpint(w, big.NewInt(65537))
	w = sshMpint(w, new(big.Int).SetBytes(nb))
	return kr.put(&Key{Name: name, Kind: KindRSA, Role: role, Label: label, blob: w})
}

// P256 returns the P-256 test key: scalar SHA-256("jumpcheck-test-key-p256-v1:" + name) reduced into 1 to n-1.
func (kr *keyring) P256(name, role string) *Key {
	label := "jumpcheck-test-key-p256-v1:" + name
	h := sha256.Sum256([]byte(label))
	c := elliptic.P256()
	n1 := new(big.Int).Sub(c.Params().N, big.NewInt(1))
	d := new(big.Int).Mod(new(big.Int).SetBytes(h[:]), n1)
	d.Add(d, big.NewInt(1))
	priv := &ecdsa.PrivateKey{D: d}
	priv.PublicKey.Curve = c
	priv.PublicKey.X, priv.PublicKey.Y = c.ScalarBaseMult(d.FillBytes(make([]byte, 32)))
	q := append([]byte{4}, priv.PublicKey.X.FillBytes(make([]byte, 32))...)
	q = append(q, priv.PublicKey.Y.FillBytes(make([]byte, 32))...)
	w := sshString(nil, []byte(KindP))
	w = sshString(w, []byte("nistp256"))
	w = sshString(w, q)
	return kr.put(&Key{Name: name, Kind: KindP, Role: role, Label: label, blob: w, p256: priv})
}

// Blob is the SSH wire public key.
func (k *Key) Blob() []byte {
	switch k.Kind {
	case KindEd:
		return sshString(sshString(nil, []byte(KindEd)), k.Pub)
	case KindSK:
		w := sshString(sshString(nil, []byte(KindSK)), k.Pub)
		return sshString(w, []byte(k.App))
	case KindX, KindXW:
		return k.Pub
	}
	return k.blob
}

// Line is the `key` form of section 2: type, one space, padded base64 of the blob.
func (k *Key) Line() string { return k.Kind + " " + base64.StdEncoding.EncodeToString(k.Blob()) }

// FP is the `fp` form of section 2.
func (k *Key) FP() string {
	s := sha256.Sum256(k.Blob())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// VKey is the signed-note verifier key of section 11: name+keyid+base64(type || key).
func VKey(name string, typ byte, pub []byte) string {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0x0a, typ})
	h.Write(pub)
	id := h.Sum(nil)[:4]
	return name + "+" + hex.EncodeToString(id) + "+" + base64.StdEncoding.EncodeToString(append([]byte{typ}, pub...))
}

// X25519Pub derives a test X25519 public key (for `audit_key`) from a name.
// X25519Priv is the private half of X25519Pub(name): test keys only.
func X25519Priv(name string) []byte {
	s := sha256.Sum256([]byte("jumpcheck-test-x25519-v1:" + name))
	return s[:]
}

func X25519Pub(name string) []byte {
	s := sha256.Sum256([]byte("jumpcheck-test-x25519-v1:" + name))
	pub, err := curve25519.X25519(s[:], curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	return pub
}

// FleetID is section 2: first 16 bytes of SHA-256 over the tag, k, n and the sorted root blobs.
func FleetID(k int, roots []*Key) string {
	blobs := make([][]byte, len(roots))
	for i, r := range roots {
		blobs[i] = r.Blob()
	}
	sort.Slice(blobs, func(i, j int) bool { return string(blobs[i]) < string(blobs[j]) })
	w := sshString(nil, []byte("jumpcheck-fleet-v1"))
	w = binary.BigEndian.AppendUint32(w, uint32(k))
	w = binary.BigEndian.AppendUint32(w, uint32(len(roots)))
	for _, b := range blobs {
		w = sshString(w, b)
	}
	s := sha256.Sum256(w)
	return hex.EncodeToString(s[:16])
}

// Digest is the `digest` form: sha256: + lowercase hex.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func sshString(w, b []byte) []byte {
	w = binary.BigEndian.AppendUint32(w, uint32(len(b)))
	return append(w, b...)
}

func sshMpint(w []byte, n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshString(w, b)
}
