package node

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// H12 (T-D9): auth_ok records the negotiated key exchange; kex_min pq_hybrid refuses classical-only clients.
func TestKexRecordedAndFloor(t *testing.T) {
	for _, c := range []struct {
		name  string
		pq    bool     // node-1's policy has kex_min pq_hybrid
		offer []string // the client's key exchanges (nil: the library's default)
		want  string   // the kex in node-1's auth_ok, "" when the handshake must fail
	}{
		{"default client", false, nil, ssh.KeyExchangeMLKEM768X25519},
		{"classical client", false, []string{ssh.KeyExchangeCurve25519}, ssh.KeyExchangeCurve25519},
		{"classical client, pq floor", true, []string{ssh.KeyExchangeCurve25519}, ""},
		{"pq client, pq floor", true, []string{ssh.KeyExchangeMLKEM768X25519}, ssh.KeyExchangeMLKEM768X25519},
	} {
		l := newLab(t, time.Now().Unix(), func(id string, cfg *Config) {
			if id == "node-1" && c.pq {
				p := cfg.State.Node.Bundle.Policy
				p.Obj = append(p.Obj, jcss.Member{Name: "kex_min", Val: jcss.Value{Kind: jcss.String, Str: "pq_hybrid"}})
			}
		})
		cc := clientConfig(l.signer("ok"))
		cc.KeyExchanges = c.offer
		cl, err := ssh.Dial("tcp", l.addr["node-1"], cc)
		if c.want == "" {
			if err == nil {
				cl.Close()
				t.Errorf("%s: a classical client connected under kex_min pq_hybrid", c.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		cl.Close()
		if r := l.last("node-1", "auth_ok"); r == nil || r["kex"] != c.want {
			t.Errorf("%s: auth_ok kex %v, want %s", c.name, r["kex"], c.want)
		}
	}
}
