package objects

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// seedCert is a user certificate for pub signed by a fresh Ed25519 CA, as wire bytes.
func seedCert(t testing.TB, pub any, ext map[string]string) []byte {
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	c := &ssh.Certificate{Key: k, Serial: 7, CertType: ssh.UserCert, KeyId: "seed", ValidPrincipals: []string{"alice"},
		ValidAfter: 1000, ValidBefore: 2000, Permissions: ssh.Permissions{Extensions: ext}}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c.Marshal()
}

// FuzzParseCert (X3): arbitrary bytes as a certificate. Never a panic; every refusal carries a registry code; the
// type string decides before anything else is parsed (a blob whose type is refused is refused with that code
// whatever follows); only the three certificate types are ever accepted, and P-256 only on a browser node.
func FuzzParseCert(f *testing.F) {
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ed := seedCert(f, edPub, map[string]string{ExtTicket: "x"})
	p256 := seedCert(f, &ecKey.PublicKey, nil)
	f.Add(ed, false)
	f.Add(ed, true)
	f.Add(p256, true)
	f.Add(p256, false)
	f.Add(ed[:len(ed)/2], false)
	f.Add(append(append([]byte{}, ed...), 0), false)
	f.Add([]byte{0, 0, 0, 7, 's', 's', 'h', '-', 'r', 's', 'a'}, false)
	f.Add([]byte{0xff, 0xff, 0xff, 0xff}, true)
	f.Add([]byte{}, false)
	known := map[string]bool{}
	for _, c := range reason.All {
		known[c] = true
	}
	f.Fuzz(func(t *testing.T, blob []byte, browser bool) {
		c, err := ParseCert(blob, browser)
		typ, terr := CertTypeString(blob, browser)
		if err != nil {
			if !known[reason.Of(err)] {
				t.Fatalf("refusal without a registry code: %v", err)
			}
			if terr != nil && len(blob) <= CertCap && reason.Of(err) != reason.Of(terr) {
				t.Fatalf("type refusal %s was overtaken by %s", reason.Of(terr), reason.Of(err))
			}
			return
		}
		if terr != nil {
			t.Fatalf("accepted a certificate whose type string is refused: %v", terr)
		}
		switch typ {
		case CertEd25519, CertSKEd25519:
		case CertP256:
			if !browser {
				t.Fatal("accepted a P-256 certificate on a node without a browser rule")
			}
		default:
			t.Fatalf("accepted certificate type %q", typ)
		}
		if c.Type != typ || len(c.KeyWire) == 0 {
			t.Fatalf("accepted certificate is incomplete: type %q, key %d bytes", c.Type, len(c.KeyWire))
		}
		if typ != CertP256 && !sshsig.KeyOK(c.KeyRaw) {
			t.Fatal("accepted an Ed25519 key the signature rules refuse")
		}
	})
}
