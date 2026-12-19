package apiserver

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"sync"
)

// Token binding (ADR-0018 R6). A token carries either the RFC 7638 thumbprint of the client's DPoP key (cnf.jkt,
// RFC 9449) or the SHA-256 thumbprint of its TLS client certificate (cnf.x5t#S256, RFC 8705). An unbound token is
// refused unless the server runs with AllowBearer (development and tests only).

const (
	dpopProofCap = 4096
	dpopMaxAge   = 60 // seconds a proof is good for after its iat, beyond skew
	dpopAlgs     = "EdDSA ES256"
)

var b64url = base64.RawURLEncoding

// replayCache remembers proof ids until they can no longer be accepted.
type replayCache struct {
	mu   sync.Mutex
	seen map[string]int64 // jkt|jti -> expiry
}

// fresh records key and reports whether it was new. Expired entries are dropped first.
func (c *replayCache) fresh(key string, now, until int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]int64{}
	}
	for k, exp := range c.seen {
		if now >= exp {
			delete(c.seen, k)
		}
	}
	if _, ok := c.seen[key]; ok {
		return false
	}
	c.seen[key] = until
	return true
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y,omitempty"`
	D   string `json:"d,omitempty"`
}

// thumbprint is RFC 7638: SHA-256 over the required members in lexical order, base64url without padding.
func (k jwk) thumbprint() string {
	var s string
	if k.Kty == "OKP" {
		s = `{"crv":"` + k.Crv + `","kty":"OKP","x":"` + k.X + `"}`
	} else {
		s = `{"crv":"` + k.Crv + `","kty":"EC","x":"` + k.X + `","y":"` + k.Y + `"}`
	}
	h := sha256.Sum256([]byte(s))
	return b64url.EncodeToString(h[:])
}

// verify checks a JWS signature over signingInput with this key under alg.
func (k jwk) verify(alg string, signingInput, sig []byte) bool {
	switch {
	case alg == "EdDSA" && k.Kty == "OKP" && k.Crv == "Ed25519" && k.Y == "":
		x, err := b64url.DecodeString(k.X)
		return err == nil && len(x) == ed25519.PublicKeySize && ed25519.Verify(x, signingInput, sig)
	case alg == "ES256" && k.Kty == "EC" && k.Crv == "P-256":
		x, err1 := b64url.DecodeString(k.X)
		y, err2 := b64url.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 || len(sig) != 64 {
			return false
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return false
		}
		h := sha256.Sum256(signingInput)
		return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

var errDPoP = errors.New("invalid DPoP proof")

// checkDPoP verifies the proof of RFC 9449 section 4.3 for this request and access token, and returns the key's
// thumbprint. htu is the server's public origin plus the request path.
func (s *Server) checkDPoP(r *http.Request, token string, now int64) (string, error) {
	vals := r.Header.Values("DPoP")
	if len(vals) != 1 || len(vals[0]) > dpopProofCap {
		return "", errDPoP
	}
	parts := strings.Split(vals[0], ".")
	if len(parts) != 3 {
		return "", errDPoP
	}
	hb, err1 := b64url.DecodeString(parts[0])
	cb, err2 := b64url.DecodeString(parts[1])
	sig, err3 := b64url.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return "", errDPoP
	}
	var hdr struct {
		Typ string          `json:"typ"`
		Alg string          `json:"alg"`
		JWK json.RawMessage `json:"jwk"`
	}
	var key jwk
	if json.Unmarshal(hb, &hdr) != nil || hdr.Typ != "dpop+jwt" || json.Unmarshal(hdr.JWK, &key) != nil || key.D != "" {
		return "", errDPoP
	}
	if !key.verify(hdr.Alg, []byte(parts[0]+"."+parts[1]), sig) {
		return "", errDPoP
	}
	var c struct {
		JTI string `json:"jti"`
		HTM string `json:"htm"`
		HTU string `json:"htu"`
		IAT *int64 `json:"iat"`
		ATH string `json:"ath"`
	}
	if json.Unmarshal(cb, &c) != nil || c.IAT == nil || len(c.JTI) < 16 || len(c.JTI) > 128 {
		return "", errDPoP
	}
	ath := sha256.Sum256([]byte(token))
	switch {
	case c.HTM != r.Method,
		c.HTU != s.Origin+r.URL.Path,
		c.ATH != b64url.EncodeToString(ath[:]),
		*c.IAT > now+s.Skew,
		now >= *c.IAT+dpopMaxAge+s.Skew,
		s.Started != 0 && *c.IAT < s.Started+s.Skew:
		return "", errDPoP
	}
	jkt := key.thumbprint()
	if !s.replay.fresh(jkt+"|"+c.JTI, now, *c.IAT+dpopMaxAge+s.Skew+1) {
		return "", errDPoP
	}
	return jkt, nil
}

// certThumbprint is cnf.x5t#S256 of RFC 8705: SHA-256 of the DER certificate, base64url without padding.
func certThumbprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return b64url.EncodeToString(h[:])
}

// bind checks that the request proves possession of what the token is bound to. It returns a problem type and
// detail when it does not.
func (s *Server) bind(r *http.Request, scheme, token string, tok Token) (typ, detail string) {
	now := s.now()
	switch {
	case tok.JKT != "":
		if scheme != "DPoP" {
			return "token-binding", "This token is bound to a DPoP key; send it with the DPoP scheme and a proof."
		}
		jkt, err := s.checkDPoP(r, token, now)
		if err != nil {
			return "dpop-invalid", "The DPoP proof is missing, malformed, stale, replayed, dated before the " +
				"controller's last start, or not for this request."
		}
		if jkt != tok.JKT {
			return "token-binding", "The DPoP proof is signed by a key other than the one the token is bound to."
		}
		return "", ""
	case tok.X5T != "":
		if scheme != "Bearer" || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 ||
			certThumbprint(r.TLS.PeerCertificates[0]) != tok.X5T {
			return "token-binding", "This token is bound to a TLS client certificate that this connection did not present."
		}
		return "", ""
	case s.AllowBearer && scheme == "Bearer":
		return "", ""
	}
	return "token-unbound", "This controller accepts only sender-constrained tokens (DPoP or mTLS, ADR-0018 R6)."
}
