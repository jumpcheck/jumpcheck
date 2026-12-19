package objects

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func vkeyOf(name string, kind byte, pub []byte) string {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0x0A, kind})
	h.Write(pub)
	return name + "+" + hex.EncodeToString(h.Sum(nil)[:4]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{kind}, pub...))
}

// TestVkeyPlusInBase64 is the regression for the first harness run: a vkey's base64 may contain '+', so only the
// first two '+' separate the parts.
func TestVkeyPlusInBase64(t *testing.T) {
	for i := 0; i < 256; i++ {
		seed := sha256.Sum256([]byte{byte(i)})
		pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
		s := vkeyOf("log.example/jumpcheck/x", VkeyLog, pub)
		if !strings.Contains(strings.SplitN(s, "+", 3)[2], "+") {
			continue
		}
		vk, err := ParseVkey(s, VkeyLog)
		if err != nil || vk.Name != "log.example/jumpcheck/x" {
			t.Fatalf("%s: %v", s, err)
		}
		if _, err := ParseVkey(s, VkeyWitness); err == nil {
			t.Fatal("kind byte not checked")
		}
		return
	}
	t.Fatal("no seed gave a '+' in the base64")
}

func TestHostName(t *testing.T) {
	for s, want := range map[string]bool{"a.example": true, "example": false, "A.example": false, "a-.example": false, "a..example": false} {
		if hostName(s, 2) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}
