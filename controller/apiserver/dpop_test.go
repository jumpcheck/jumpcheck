package apiserver

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"testing"
	"time"
)

func okpJWK(pub ed25519.PublicKey) jwk {
	return jwk{Kty: "OKP", Crv: "Ed25519", X: b64url.EncodeToString(pub)}
}

func ecJWK(pub *ecdsa.PublicKey) jwk {
	b, _ := pub.Bytes()
	return jwk{Kty: "EC", Crv: "P-256", X: b64url.EncodeToString(b[1:33]), Y: b64url.EncodeToString(b[33:])}
}

var jtiN int

// signJWT makes a compact JWS with the given header and claims, signed by an Ed25519 or ECDSA P-256 key.
func signJWT(t *testing.T, hdr, claims map[string]any, key any) string {
	t.Helper()
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(claims)
	in := b64url.EncodeToString(hb) + "." + b64url.EncodeToString(cb)
	var sig []byte
	switch k := key.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(in))
	case *ecdsa.PrivateKey:
		h := sha256.Sum256([]byte(in))
		r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	}
	return in + "." + b64url.EncodeToString(sig)
}

// proof is a DPoP proof for r and token from the kit's key; mutate may change header or claims before signing.
func (k *kit) proof(r *http.Request, token string, mutate func(hdr, claims map[string]any)) string {
	jtiN++
	ath := sha256.Sum256([]byte(token))
	hdr := map[string]any{"typ": "dpop+jwt", "alg": "EdDSA", "jwk": okpJWK(k.dpop.Public().(ed25519.PublicKey))}
	claims := map[string]any{"jti": "jti-0123456789abcdef-" + itoa(jtiN), "htm": r.Method,
		"htu": "https://controller.example" + r.URL.Path, "iat": k.srv.Now() - 2, "ath": b64url.EncodeToString(ath[:])}
	if mutate != nil {
		mutate(hdr, claims)
	}
	return signJWT(k.t, hdr, claims, k.dpop)
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

func TestDPoPProofs(t *testing.T) {
	k := newKit(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	cases := []struct {
		name   string
		mutate func(hdr, claims map[string]any)
		key    any
		want   int
	}{
		{"good", nil, nil, 200},
		{"wrong method", func(_, c map[string]any) { c["htm"] = "POST" }, nil, 401},
		{"wrong url", func(_, c map[string]any) { c["htu"] = "https://evil.example/api/v1/fleets/x/logs" }, nil, 401},
		{"stale", func(_, c map[string]any) { c["iat"] = now - dpopMaxAge - 61 }, nil, 401},
		{"from the future", func(_, c map[string]any) { c["iat"] = now + 120 }, nil, 401},
		{"no iat", func(_, c map[string]any) { delete(c, "iat") }, nil, 401},
		{"short jti", func(_, c map[string]any) { c["jti"] = "x" }, nil, 401},
		{"another token's ath", func(_, c map[string]any) { c["ath"] = b64url.EncodeToString(make([]byte, 32)) }, nil, 401},
		{"wrong typ", func(h, _ map[string]any) { h["typ"] = "JWT" }, nil, 401},
		{"alg none", func(h, _ map[string]any) { h["alg"] = "none" }, nil, 401},
		{"private key in jwk", func(h, _ map[string]any) {
			j := h["jwk"].(jwk)
			j.D = "c2VjcmV0"
			h["jwk"] = j
		}, nil, 401},
		{"signed by another key than the jwk", nil, other, 401},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, p := k.send("GET", "/logs", nil, func(r *http.Request) {
				r.Header.Set("Authorization", "DPoP t0")
				if c.key != nil {
					jtiN++
					ath := sha256.Sum256([]byte("t0"))
					r.Header.Set("DPoP", signJWT(t, map[string]any{"typ": "dpop+jwt", "alg": "EdDSA", "jwk": okpJWK(k.dpop.Public().(ed25519.PublicKey))},
						map[string]any{"jti": "jti-0123456789abcdef-" + itoa(jtiN), "htm": "GET", "htu": "https://controller.example" + r.URL.Path,
							"iat": now, "ath": b64url.EncodeToString(ath[:])}, c.key))
					return
				}
				r.Header.Set("DPoP", k.proof(r, "t0", c.mutate))
			})
			if code != c.want {
				t.Fatalf("%d, want %d (%v)", code, c.want, p["detail"])
			}
		})
	}
}

func TestDPoPReplayAndBinding(t *testing.T) {
	k := newKit(t)
	var saved string
	code, _ := k.send("GET", "/logs", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "DPoP t0")
		saved = k.proof(r, "t0", nil)
		r.Header.Set("DPoP", saved)
	})
	if code != 200 {
		t.Fatalf("first use: %d", code)
	}
	code, _ = k.send("GET", "/logs", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "DPoP t0")
		r.Header.Set("DPoP", saved)
	})
	if code != 401 {
		t.Fatalf("replayed proof: %d, want 401", code)
	}
	// A bound token without a proof, or under the Bearer scheme, is refused: a copied token is useless.
	for _, scheme := range []string{"DPoP", "Bearer"} {
		code, p := k.send("GET", "/logs", nil, func(r *http.Request) { r.Header.Set("Authorization", scheme+" t0") })
		if code != 401 {
			t.Fatalf("%s without proof: %d, want 401 (%v)", scheme, code, p["detail"])
		}
	}
	// A valid proof from a different key than the token's cnf.jkt.
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	code, p := k.send("GET", "/logs", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "DPoP t0")
		mine := k.dpop
		k.dpop = stranger
		r.Header.Set("DPoP", k.proof(r, "t0", nil))
		k.dpop = mine
	})
	if code != 401 || p["type"] != "https://jumpcheck.example/problems/token-binding" {
		t.Fatalf("proof from another key: %d %v", code, p["type"])
	}
}

func TestES256Proof(t *testing.T) {
	k := newKit(t)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	j := ecJWK(&ek.PublicKey)
	k.srv.Auth.(StaticAuth)["es"] = Token{Fleet: k.fleet, Principal: "witness-2", Scopes: []string{"read:t0"}, JKT: j.thumbprint()}
	code, p := k.send("GET", "/logs", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "DPoP es")
		ath := sha256.Sum256([]byte("es"))
		r.Header.Set("DPoP", signJWT(t, map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": j},
			map[string]any{"jti": "es-jti-0123456789abcdef", "htm": "GET", "htu": "https://controller.example" + r.URL.Path,
				"iat": now, "ath": b64url.EncodeToString(ath[:])}, ek))
	})
	if code != 200 {
		t.Fatalf("ES256 proof: %d %v", code, p["detail"])
	}
}

// RFC 8037 appendix A.3 publishes the RFC 7638 thumbprint of its Ed25519 example key.
func TestThumbprintRFC8037(t *testing.T) {
	j := jwk{Kty: "OKP", Crv: "Ed25519", X: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
	if got := j.thumbprint(); got != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Fatalf("thumbprint %s", got)
	}
}

func TestUnboundAndMTLS(t *testing.T) {
	k := newKit(t)
	code, p := k.send("GET", "/logs", nil, func(r *http.Request) { r.Header.Set("Authorization", "Bearer plain") })
	if code != 401 || p["type"] != "https://jumpcheck.example/problems/token-unbound" {
		t.Fatalf("unbound token: %d %v", code, p["type"])
	}
	k.srv.AllowBearer = true
	if code, _ := k.send("GET", "/logs", nil, func(r *http.Request) { r.Header.Set("Authorization", "Bearer plain") }); code != 200 {
		t.Fatalf("unbound token with AllowBearer: %d", code)
	}
	k.srv.AllowBearer = false

	cert := selfSigned(t)
	k.srv.Auth.(StaticAuth)["m"] = Token{Fleet: k.fleet, Principal: "monitor-1", Scopes: []string{"read:t0"}, X5T: certThumbprint(cert)}
	if code, _ := k.send("GET", "/logs", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer m")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	}); code != 200 {
		t.Fatalf("mTLS-bound token over its certificate: %d", code)
	}
	if code, _ := k.send("GET", "/logs", nil, func(r *http.Request) { r.Header.Set("Authorization", "Bearer m") }); code != 401 {
		t.Fatalf("mTLS-bound token without a certificate: %d, want 401", code)
	}
	if code, _ := k.send("GET", "/logs", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer m")
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{selfSigned(t)}}
	}); code != 401 {
		t.Fatalf("mTLS-bound token over another certificate: %d, want 401", code)
	}
}

func selfSigned(t *testing.T) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: "monitor-1"},
		NotBefore: time.Unix(now-3600, 0), NotAfter: time.Unix(now+3600, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// A proof dated before the controller's start plus skew is refused: the replay cache does not survive a restart
// (red team R7).
func TestDPoPProofFromBeforeARestart(t *testing.T) {
	k := newKit(t)
	for _, c := range []struct {
		started int64
		want    int
	}{{now, 401}, {now - k.srv.Skew - 10, 200}} {
		k.srv.Started = c.started
		code, p := k.send("GET", "/logs", nil, func(r *http.Request) {
			r.Header.Set("Authorization", "DPoP t0")
			r.Header.Set("DPoP", k.proof(r, "t0", nil))
		})
		if code != c.want {
			t.Fatalf("started %d: %d, want %d (%v)", c.started, code, c.want, p["detail"])
		}
	}
}
