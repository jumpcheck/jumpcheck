package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"golang.org/x/crypto/ssh"
)

// Red team 2026-12-07 (docs/decisions/2026-12-07-node-redteam-decisions.md): one test per fixed finding.

// N1: the session ends with the ticket, not the certificate (J1). "short-ticket" has a one-hour certificate and a
// ticket that ended at the kit time, so the session must end at not_after + skew, 3 s from now.
func TestSessionEndsWithTheTicket(t *testing.T) {
	l := newLab(t, time.Now().Unix()-57)
	c, err := l.reach("short-ticket")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c)
	err = within(10*time.Second, func() error { _, err := c.Read(make([]byte, 1)); return err })
	if err == nil || errors.Is(err, errTimeout) {
		t.Fatalf("stream open past the ticket's end: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if r := l.last("node-3", "close"); r == nil || r["reason"] != "ticket_expired" {
		t.Fatalf("close record %v, want reason ticket_expired", r)
	}
}

// N2: a panic inside the locked decision releases the lock: the next login still works.
func TestPanicDoesNotWedgeTheNode(t *testing.T) {
	var boom atomic.Bool
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-1" {
			c.Now = func() int64 {
				if boom.CompareAndSwap(true, false) {
					panic("injected")
				}
				return time.Now().Unix()
			}
		}
	})
	boom.Store(true)
	if _, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(l.signer("ok"))); err == nil {
		t.Fatal("login during the injected panic succeeded")
	}
	done := make(chan error, 1)
	go func() {
		c, err := l.reach("ok")
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("login after the panic: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("node wedged after a panic")
	}
	if l.nodes["node-1"].Count("panic:handle") != 1 {
		t.Fatalf("panic not counted")
	}
}

// N2b: a panic in an open (here: the dialer) kills only that channel.
func TestPanicInOpenKeepsTheNode(t *testing.T) {
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		if id == "node-3" {
			d := c.Dial
			c.Dial = func(ctx context.Context, a string) (net.Conn, error) {
				if a == "10.0.3.10:22" && ctx.Value(panicKey{}) == nil {
					panic("injected")
				}
				return d(ctx, a)
			}
		}
	})
	if _, err := l.reach("ok"); err == nil {
		t.Fatal("open succeeded through a panicking dialer")
	}
	if l.nodes["node-3"].Count("panic:open") != 1 {
		t.Fatal("panic in the open not counted")
	}
	c1, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(l.signer("ok")))
	if err != nil {
		t.Fatalf("node-1 after node-3's panic: %v", err)
	}
	c1.Close()
	if _, err := ssh.Dial("tcp", l.addr["node-3"], clientConfig(l.signer("ok"))); err == nil ||
		!strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatalf("node-3 no longer answers after the panic: %v", err)
	}
}

type panicKey struct{}

// N3: refused logins are counted, never written as records (O6).
func TestRefusalsAreCountedNotRecorded(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	for i := 0; i < 5; i++ {
		_, _ = ssh.Dial("tcp", l.addr["node-1"], clientConfig(l.signer("expired")))
	}
	l.mu.Lock()
	for _, r := range l.records["node-1"] {
		if r["kind"] != "refused" && r["kind"] != "auth_ok" {
			t.Errorf("record for a refused login: %v", r)
		}
	}
	l.mu.Unlock()
	if got := l.nodes["node-1"].Count("auth_refused:cert_expired"); got != 5 {
		t.Fatalf("counter %d, want 5", got)
	}
}

// N4: one connection holds at most Limits.Channels channels; one source at most Limits.PerSource connections.
func TestChannelAndConnectionCaps(t *testing.T) {
	l := newLab(t, time.Now().Unix(), func(_ string, c *Config) { c.Limits.Channels, c.Limits.PerSource = 4, 6 })
	c1, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(l.signer("ok")))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	var held []net.Conn
	for i := 0; i < 8; i++ {
		if c, err := c1.Dial("tcp", "10.0.2.10:22"); err == nil {
			held = append(held, c)
		}
	}
	if len(held) != 4 {
		t.Fatalf("%d channels held, want 4", len(held))
	}
	for _, c := range held {
		c.Close()
	}
	var raw []net.Conn
	for i := 0; i < 10; i++ {
		c, err := net.Dial("tcp", l.addr["node-1"])
		if err == nil {
			raw = append(raw, c)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if got := l.nodes["node-1"].Count("conn_refused:per_source"); got < 4 {
		t.Fatalf("per-source refusals %d, want at least 4 (1 logged in + 10 raw, cap 6)", got)
	}
	for _, c := range raw {
		c.Close()
	}
}

// N5: a user name the record cannot carry is refused before any decision.
func TestLongUserNameIsRefused(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	cfg := clientConfig(l.signer("ok"))
	cfg.User = strings.Repeat("a", 65)
	if _, err := ssh.Dial("tcp", l.addr["node-1"], cfg); err == nil {
		t.Fatal("65-byte user name admitted")
	}
	if r := l.last("node-1", "refused"); r == nil || r["reason"] != "field_invalid" {
		t.Fatalf("refusal %v", r)
	}
}

// N9: the node offers M6 key exchange only and AES-GCM ciphers only (M8: chacha20-poly1305 is not offered either).
func TestOnlyModernAlgorithms(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	for _, kex := range []string{"ecdh-sha2-nistp256", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1"} {
		cfg := clientConfig(l.signer("ok"))
		cfg.KeyExchanges = []string{kex}
		if _, err := ssh.Dial("tcp", l.addr["node-1"], cfg); err == nil {
			t.Errorf("key exchange %s accepted", kex)
		}
	}
	for _, ci := range []string{"aes128-ctr", "aes256-ctr", "aes128-cbc", ssh.CipherChaCha20Poly1305} {
		cfg := clientConfig(l.signer("ok"))
		cfg.Ciphers = []string{ci}
		if _, err := ssh.Dial("tcp", l.addr["node-1"], cfg); err == nil {
			t.Errorf("cipher %s accepted", ci)
		}
	}
	// M8: no password and no keyboard-interactive login, whatever the answer
	for name, auth := range map[string]ssh.AuthMethod{
		"password": ssh.Password("alice"),
		"keyboard-interactive": ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
			return []string{"alice"}, nil
		}),
	} {
		cfg := clientConfig(l.signer("ok"))
		cfg.Auth = []ssh.AuthMethod{auth}
		if c, err := ssh.Dial("tcp", l.addr["node-1"], cfg); err == nil {
			c.Close()
			t.Errorf("%s login accepted", name)
		}
	}
	cfg := clientConfig(l.signer("ok"))
	cfg.KeyExchanges = []string{ssh.KeyExchangeMLKEM768X25519}
	c, err := ssh.Dial("tcp", l.addr["node-1"], cfg)
	if err != nil {
		t.Fatalf("mlkem768x25519-sha256 refused: %v", err)
	}
	c.Close()
}

// N15 (found by the spike): every user reaches node-3 from node-1's address, so a per-source cap there let one
// holder's stalled hop channels lock everyone else out. Predecessors have their own pool; hop sessions hold at most
// Limits.HopChannels channels.
func TestOneHolderCannotStarveTheNextHop(t *testing.T) {
	l := newLab(t, time.Now().Unix(), func(_ string, c *Config) { c.Limits.PerSource = 4 })
	c1, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(l.signer("ok")))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	held := 0
	for i := 0; i < 12; i++ { // stalled handshakes at node-3: opened, never spoken on
		if c, err := c1.Dial("tcp", "10.0.2.10:22"); err == nil {
			defer c.Close()
			held++
		}
	}
	if held != 4 {
		t.Fatalf("hop session held %d channels, want 4", held)
	}
	done := make(chan error, 1)
	go func() {
		c, err := l.reach("ok")
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("another user could not get through: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("another user's login hung")
	}
}

// N16 (found by sshamble in the spike): user signatures other than Ed25519 are refused by the SSH layer before any
// signature math or decision; x/crypto's defaults advertised and verified RSA, ECDSA and ML-DSA.
func TestOnlyEd25519UserSignatures(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromKey(caPriv)
	pub, _ := ssh.NewPublicKey(&ek.PublicKey)
	c := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidPrincipals: []string{"alice"},
		ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	es, _ := ssh.NewSignerFromKey(ek)
	cs, _ := ssh.NewCertSigner(c, es)
	if _, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(cs)); err == nil {
		t.Fatal("ECDSA certificate admitted")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.records["node-1"] {
		if r["kind"] == "refused" {
			t.Fatalf("ECDSA signature reached the decision: %v", r)
		}
	}
}

// Z3: a client that offers an unauthorised key and a certificate, in either order, is logged in as the certificate
// only: the auth_ok record names the certificate's key, exactly one login is recorded, and the next hop opens under
// it. The stray key alone gets nothing.
func TestKeyThenCertificateBindsToTheCertificate(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stray, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := l.signer("ok")
	want := objects.Fingerprint(cert.PublicKey().(*ssh.Certificate).Key.Marshal())
	logins := func() (n int) {
		l.mu.Lock()
		defer l.mu.Unlock()
		for _, r := range l.records["node-1"] {
			if r["kind"] == "auth_ok" {
				n++
			}
		}
		return n
	}
	for name, order := range map[string][]ssh.Signer{"key first": {stray, cert}, "certificate first": {cert, stray}} {
		before := logins()
		cfg := clientConfig(cert)
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(order...)}
		c, err := ssh.Dial("tcp", l.addr["node-1"], cfg)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r := l.last("node-1", "auth_ok"); r == nil || r["key_fp"] != want {
			t.Errorf("%s: auth_ok %v, want key_fp %s", name, r, want)
		}
		if n := logins() - before; n != 1 {
			t.Errorf("%s: %d logins recorded, want 1", name, n)
		}
		hop, err := c.Dial("tcp", "10.0.2.10:22")
		if err != nil {
			t.Errorf("%s: the certificate's hop did not open: %v", name, err)
		} else {
			hop.Close()
		}
		c.Close()
	}
	cfg := clientConfig(stray)
	if c, err := ssh.Dial("tcp", l.addr["node-1"], cfg); err == nil {
		c.Close()
		t.Error("the stray key alone logged in")
	}
}
