package objects

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// The audit KEM (section 4.1 audit_kem, J11): the HPKE KEM to which epoch keys are wrapped. A manifest without
// audit_kem means x25519, so logs written before J11 still open; the ceremony writes mlkem768x25519 for new fleets,
// because epoch keys protect leaf contents for as long as the logs are kept, and a log copied today must not open to
// a quantum computer later.
const (
	AuditKEMX25519 = "x25519"         // DHKEM(X25519, HKDF-SHA256), RFC 9180
	AuditKEMHybrid = "mlkem768x25519" // MLKEM768-X25519 (X-Wing), draft-ietf-hpke-pq, KEM id 0x647a
)

// auditSizes are the public key and encapsulation sizes of each audit KEM.
var auditSizes = map[string]struct{ pub, enc int }{
	AuditKEMX25519: {32, 32},
	AuditKEMHybrid: {1216, 1120},
}

func auditKEM(name string) hpke.KEM {
	if name == AuditKEMHybrid {
		return hpke.MLKEM768X25519()
	}
	return hpke.DHKEM(ecdh.X25519())
}

// AuditKEMOf is the manifest's audit KEM name: its audit_kem, or x25519 when absent.
func AuditKEMOf(man *jcss.Value) string {
	if v, ok := man.Get("audit_kem"); ok {
		return v.Str
	}
	return AuditKEMX25519
}

// AuditPublicKey is the manifest's audit_key as an HPKE public key of its audit KEM.
func AuditPublicKey(man *jcss.Value) (hpke.PublicKey, error) {
	ak, ok := man.Get("audit_key")
	if !ok {
		return nil, errors.New("the manifest has no audit_key")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(ak.Str)
	if err != nil {
		return nil, err
	}
	kem := AuditKEMOf(man)
	if len(raw) != auditSizes[kem].pub {
		return nil, errors.New("audit_key is not the size its audit_kem needs")
	}
	return auditKEM(kem).NewPublicKey(raw)
}

// ParseAuditPrivate reads an audit private key file: "mlkem768x25519:" and base64 of the 32-byte seed for the hybrid,
// or bare base64 of the 32-byte X25519 key (the form before J11). Both are 32 bytes, so the file names its KEM.
func ParseAuditPrivate(text []byte) (hpke.PrivateKey, error) {
	s := strings.TrimSpace(string(text))
	kem := AuditKEMX25519
	if rest, ok := strings.CutPrefix(s, AuditKEMHybrid+":"); ok {
		kem, s = AuditKEMHybrid, rest
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("not an audit private key: base64 of 32 bytes, prefixed \"" + AuditKEMHybrid + ":\" for the hybrid")
	}
	return auditKEM(kem).NewPrivateKey(raw)
}

// FormatAuditPrivate is the file form ParseAuditPrivate reads.
func FormatAuditPrivate(kem string, raw []byte) string {
	s := base64.StdEncoding.EncodeToString(raw)
	if kem == AuditKEMHybrid {
		s = AuditKEMHybrid + ":" + s
	}
	return s + "\n"
}

// auditKEMName is the audit KEM name of a private key, for the key file checks.
func auditKEMName(k hpke.PrivateKey) string {
	if k != nil && k.KEM().ID() == hpke.MLKEM768X25519().ID() {
		return AuditKEMHybrid
	}
	return AuditKEMX25519
}

// keyFileSchema is the epoch key file schema for an audit KEM: enc is that KEM's encapsulation.
func keyFileSchema(kem string) schema {
	n := auditSizes[kem].enc
	return schema{{"enc", true, b64V(n, n)}, {"ct", true, b64V(48, 48)},
		{"epoch", true, uintIn(1, jcss.MaxInt)}, {"log", true, sealedLogV}}
}

// keyFileCap is the largest epoch key file: the hybrid encapsulation in base64 and the rest.
const keyFileCap = 2048
