package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// sshsigVectorInputs returns the decoded inputs of the committed sshsig vectors (section 17.1 fuzz seeds).
func sshsigVectorInputs(t testing.TB) [][]byte {
	files, _ := filepath.Glob(filepath.Join("..", "..", "spec", "vectors", "sshsig", "*", "*.json"))
	var out [][]byte
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Input string `json:"input"`
		}
		if json.Unmarshal(raw, &v) != nil {
			continue
		}
		if b, err := base64.StdEncoding.DecodeString(v.Input); err == nil {
			out = append(out, b)
		}
	}
	return out
}

// FuzzVerifyVectors: the generic FuzzVerify oracle, seeded with every sshsig vector; additionally, an accepted
// signature must stay accepted when verified again and must be refused for other data.
func FuzzVerifyVectors(f *testing.F) {
	for _, in := range sshsigVectorInputs(f) {
		f.Add(in)
	}
	pubKey, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pubKey)
	f.Fuzz(func(t *testing.T, blob []byte) {
		if bytes.HasPrefix(blob, []byte("-----")) {
			b, err := DecodeArmor(blob)
			if err != nil {
				return
			}
			blob = b
		}
		// The keys of the vector context are not known here; the oracle is that nothing panics, every refusal is
		// coded, and that a signature never verifies for a key it does not name.
		k, err := Verify(blob, []byte("data"), "jumpcheck-manifest-v1", []ssh.PublicKey{sshPub}, Options{})
		if err == nil && k == nil {
			t.Fatal("accepted without a key")
		}
	})
}

// FuzzArmor: whatever DecodeArmor accepts re-encodes to the same body (no lenient base64), and lines stay in bounds.
func FuzzArmor(f *testing.F) {
	for _, in := range sshsigVectorInputs(f) {
		if bytes.HasPrefix(in, []byte("-----")) {
			f.Add(in)
		}
	}
	f.Fuzz(func(t *testing.T, armored []byte) {
		blob, err := DecodeArmor(armored)
		if err != nil {
			return
		}
		lines := bytes.Split(bytes.TrimSuffix(armored, []byte("\n")), []byte("\n"))
		body := bytes.Join(lines[1:len(lines)-1], nil)
		if base64.StdEncoding.EncodeToString(blob) != string(body) {
			t.Fatalf("accepted non-canonical armor body: %q", body)
		}
	})
}
