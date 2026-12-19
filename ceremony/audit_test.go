package ceremony

import (
	"bytes"
	"crypto/hpke"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// TestAuditKeyIsHybrid: the ceremony makes an MLKEM768-X25519 audit key (J11); the opener's reader takes its private
// file, the manifest reader its public key, and a seal to one opens with the other. A bare X25519 file still reads.
func TestAuditKeyIsHybrid(t *testing.T) {
	dir := t.TempDir()
	priv, pub := filepath.Join(dir, "audit.key"), filepath.Join(dir, "audit.pub")
	if err := MakeAuditKey(priv, pub); err != nil {
		t.Fatal(err)
	}
	pb, _ := os.ReadFile(pub)
	kb, _ := os.ReadFile(priv)
	if !strings.HasPrefix(string(kb), objects.AuditKEMHybrid+":") {
		t.Fatalf("private key file does not name its KEM: %.20q", kb)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(pb)))
	if err != nil || len(raw) != 1216 {
		t.Fatalf("public key: %d bytes, %v", len(raw), err)
	}
	manifest := func(kem string) *jcss.Value {
		b, err := jcss.Encode(jcss.Obj{"audit_key": strings.TrimSpace(string(pb)), "audit_kem": kem})
		if err != nil {
			t.Fatal(err)
		}
		v, err := jcss.Parse(b, jcss.Options{MaxBytes: 1 << 16})
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	pk, err := objects.AuditPublicKey(manifest(objects.AuditKEMHybrid))
	if err != nil {
		t.Fatal(err)
	}
	sk, err := objects.ParseAuditPrivate(kb)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("epoch key, 32 bytes long........")
	ct, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != 1120+48 {
		t.Fatalf("hybrid seal is %d bytes, want enc 1120 + ct 48", len(ct))
	}
	got, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("info"), ct)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("open: %v", err)
	}

	// The same 32 bytes without the prefix are an X25519 key; a manifest that pairs a key with the wrong KEM fails.
	seed := strings.TrimPrefix(strings.TrimSpace(string(kb)), objects.AuditKEMHybrid+":")
	if k, err := objects.ParseAuditPrivate([]byte(seed)); err != nil || k.KEM().ID() == hpke.MLKEM768X25519().ID() {
		t.Fatalf("bare base64 is not read as X25519: %v", err)
	}
	if _, err := objects.AuditPublicKey(manifest(objects.AuditKEMX25519)); err == nil {
		t.Fatal("a 1216-byte audit_key read as X25519")
	}
	for _, bad := range []string{"", "mlkem768x25519:", "mlkem768x25519:" + base64.StdEncoding.EncodeToString(make([]byte, 31)), "kyber:" + seed} {
		if _, err := objects.ParseAuditPrivate([]byte(bad)); err == nil {
			t.Fatalf("read %q", bad)
		}
	}
}
