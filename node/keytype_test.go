package node

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestOnlyEd25519UserCertificatesOnTheWire (X3): a node without a browser rule offers the Ed25519 and sk-Ed25519
// publickey algorithms only, so an RSA, P-256 or P-384 user certificate is refused by its type during the SSH
// exchange: the node's key callback never sees it (no refusal record, no counter), and nothing of it is parsed. The
// certificates are well formed and signed; only the key type is wrong.
func TestOnlyEd25519UserCertificatesOnTheWire(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	if got, want := l.nodes["node-1"].authAlgos(), []string{ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519}; !slices.Equal(got, want) {
		t.Fatalf("node-1 without a browser rule offers %v, want %v", got, want)
	}
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]func() (crypto.Signer, error){
		"rsa":   func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 2048) },
		"p-256": func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) },
		"p-384": func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) },
	}
	records := func() int {
		l.mu.Lock()
		defer l.mu.Unlock()
		return len(l.records["node-1"])
	}
	for name, gen := range keys {
		priv, err := gen()
		if err != nil {
			t.Fatal(err)
		}
		user, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		cert := &ssh.Certificate{Key: user.PublicKey(), CertType: ssh.UserCert, KeyId: "x3-" + name,
			ValidPrincipals: []string{"alice"}, ValidAfter: 0, ValidBefore: ssh.CertTimeInfinity}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewCertSigner(cert, user)
		if err != nil {
			t.Fatal(err)
		}
		before := records()
		if c, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(s)); err == nil {
			c.Close()
			t.Fatalf("%s certificate (%s) admitted", name, cert.Type())
		}
		if r := records(); r != before {
			t.Errorf("%s certificate (%s) reached the node's decision: %d new records, last %v", name, cert.Type(),
				r-before, l.last("node-1", "refused"))
		}
		t.Logf("%s: %s refused on its type", name, cert.Type())
	}
	// The control: the lab's Ed25519 certificate still logs in.
	c, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(l.signer("ok")))
	if err != nil {
		t.Fatalf("ed25519 certificate refused: %v", err)
	}
	c.Close()
}
