package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const ns = "jumpcheck-manifest-v1"

var payload = []byte(`{"fleet":"00000000000000000000000000000000","typ":"jumpcheck-manifest-v1","v":1}`)

func needKeygen(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not available")
	}
	return p
}

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}

// keygen makes a throw-away key pair in a test directory (never committed) and returns the private key path and public key.
func keygen(t *testing.T, kg, dir, typ string, extra ...string) (string, ssh.PublicKey) {
	t.Helper()
	path := filepath.Join(dir, "key-"+typ)
	run(t, kg, append([]string{"-q", "-t", typ, "-N", "", "-f", path}, extra...)...)
	b, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return path, pub
}

// kgSign signs payload with ssh-keygen -Y sign and returns the binary blob.
func kgSign(t *testing.T, kg, dir, key, namespace string, extra ...string) []byte {
	t.Helper()
	f := filepath.Join(dir, "payload.json")
	if err := os.WriteFile(f, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(f + ".sig") // ssh-keygen does not replace an existing signature file
	run(t, kg, append([]string{"-Y", "sign", "-q", "-f", key, "-n", namespace}, append(extra, f)...)...)
	armored, err := os.ReadFile(f + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := DecodeArmor(armored)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func wantCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	if got := reason.Of(err); got != code {
		t.Errorf("%s: got %q (%v), want %q", name, got, err, code)
	}
}

func TestInteropVerifyKeygenSignature(t *testing.T) {
	kg := needKeygen(t)
	dir := t.TempDir()
	key, pub := keygen(t, kg, dir, "ed25519")
	blob := kgSign(t, kg, dir, key, ns)
	keys := []ssh.PublicKey{pub}

	if got, err := Verify(blob, payload, ns, keys, Options{}); err != nil || !bytes.Equal(got.Marshal(), pub.Marshal()) {
		t.Fatalf("valid signature refused: %v", err)
	}
	_, err := Verify(blob, payload, "jumpcheck-bundle-v1", keys, Options{})
	wantCode(t, "cross-namespace (W2)", err, reason.SigNamespace)

	_, other := keygen(t, kg, t.TempDir(), "ed25519")
	_, err = Verify(blob, payload, ns, []ssh.PublicKey{other}, Options{})
	wantCode(t, "key not in role set", err, reason.SigKeyUnknown)
	_, err = Verify(blob, payload, ns, nil, Options{})
	wantCode(t, "empty role set", err, reason.SigKeyUnknown)

	bad := append([]byte(nil), payload...)
	bad[3] ^= 1
	_, err = Verify(blob, bad, ns, keys, Options{})
	wantCode(t, "payload bit flipped", err, reason.SigInvalid)
	_, err = Verify(blob, append(append([]byte(nil), payload...), '\n'), ns, keys, Options{})
	wantCode(t, "payload with trailing newline", err, reason.SigInvalid)

	flipped := append([]byte(nil), blob...)
	flipped[len(flipped)-1] ^= 1 // last byte lies inside the 64-byte Ed25519 signature
	_, err = Verify(flipped, payload, ns, keys, Options{})
	wantCode(t, "signature bit flipped", err, reason.SigInvalid)
}

func TestInteropPolicy(t *testing.T) {
	kg := needKeygen(t)
	dir := t.TempDir()
	key, pub := keygen(t, kg, dir, "ed25519")

	blob256 := kgSign(t, kg, dir, key, ns, "-O", "hashalg=sha256")
	_, err := Verify(blob256, payload, ns, []ssh.PublicKey{pub}, Options{})
	os.Remove(filepath.Join(dir, "payload.json.sig"))
	wantCode(t, "hash sha256", err, reason.SigAlgorithm)

	// An RSA-2048 SSHSIG is larger than the 512-byte cap of section 1.2, so its armor is refused for size first.
	rsaKey, _ := keygen(t, kg, dir, "rsa", "-b", "2048")
	run(t, kg, "-Y", "sign", "-q", "-f", rsaKey, "-n", ns, filepath.Join(dir, "payload.json"))
	armored, err := os.ReadFile(filepath.Join(dir, "payload.json.sig"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = DecodeArmor(armored)
	wantCode(t, "rsa-2048 armor over the 512-byte cap", err, reason.SizeExceeded)

	// P-256 is not an object-signature algorithm (section 3); it has no option any more (red team 2026-12-06, S4).
	ecKey, ecPub := keygen(t, kg, dir, "ecdsa", "-b", "256")
	_, err = Verify(kgSign(t, kg, dir, ecKey, ns), payload, ns, []ssh.PublicKey{ecPub}, Options{})
	wantCode(t, "ecdsa", err, reason.SigAlgorithm)
}

// goSign is a test signer: it builds an SSHSIG blob for an Ed25519 key without ssh-keygen.
func goSign(priv ed25519.PrivateKey, namespace string, msg []byte) []byte {
	pub, _ := ssh.NewPublicKey(priv.Public())
	sig := ed25519.Sign(priv, signedData(namespace, msg))
	return frame(pub.Marshal(), namespace, "sha512", wireSig(KeyEd25519, sig, nil))
}

func str(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }

func wireSig(format string, sig, rest []byte) []byte {
	return append(append(str([]byte(format)), str(sig)...), rest...)
}

func frame(pubWire []byte, namespace, hash string, sigWire []byte) []byte {
	out := append([]byte(Magic), 0, 0, 0, 1)
	for _, f := range [][]byte{pubWire, []byte(namespace), nil, []byte(hash), sigWire} {
		out = append(out, str(f)...)
	}
	return out
}

func TestInteropKeygenVerifiesGoSignature(t *testing.T) {
	kg := needKeygen(t)
	dir := t.TempDir()
	pubKey, priv, _ := ed25519.GenerateKey(rand.Reader)
	blob := goSign(priv, ns, payload)
	sshPub, _ := ssh.NewPublicKey(pubKey)

	f := filepath.Join(dir, "payload.json")
	os.WriteFile(f, payload, 0o600)
	body := base64.StdEncoding.EncodeToString(blob)
	var armored strings.Builder
	armored.WriteString(armorHead + "\n")
	for len(body) > 70 {
		armored.WriteString(body[:70] + "\n")
		body = body[70:]
	}
	armored.WriteString(body + "\n" + armorFoot + "\n")
	os.WriteFile(f+".sig", []byte(armored.String()), 0o600)
	signers := filepath.Join(dir, "allowed_signers")
	line := "signer@fleet namespaces=\"" + ns + "\" " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + "\n"
	os.WriteFile(signers, []byte(line), 0o600)

	verify := func(namespace string) error {
		c := exec.Command(kg, "-Y", "verify", "-f", signers, "-I", "signer@fleet", "-n", namespace, "-s", f+".sig")
		c.Stdin = bytes.NewReader(payload)
		return c.Run()
	}
	if err := verify(ns); err != nil {
		t.Fatalf("ssh-keygen refuses our signature: %v", err)
	}
	if err := verify("jumpcheck-bundle-v1"); err == nil {
		t.Fatal("ssh-keygen accepted another namespace")
	}
	// Our armour parser reads the same file back.
	back, err := DecodeArmor([]byte(armored.String()))
	if err != nil || !bytes.Equal(back, blob) {
		t.Fatalf("armour round trip: %v", err)
	}
}

// skBlob builds an sk-ssh-ed25519 SSHSIG blob the way a security key does (PROTOCOL.u2f): the key signs
// SHA-256(application) || flags || counter || SHA-256(data).
func skBlob(priv ed25519.PrivateKey, namespace string, flags byte) ([]byte, ssh.PublicKey) {
	pubWire := append(append(str([]byte(KeySKEd25519)), str(priv.Public().(ed25519.PublicKey))...), str([]byte("ssh:"))...)
	pub, err := ssh.ParsePublicKey(pubWire)
	if err != nil {
		panic(err)
	}
	app := sha256.Sum256([]byte("ssh:"))
	dd := sha256.Sum256(signedData(namespace, payload))
	msg := append(append(app[:], flags, 0, 0, 0, 7), dd[:]...)
	sig := ed25519.Sign(priv, msg)
	rest := []byte{flags, 0, 0, 0, 7}
	return frame(pubWire, namespace, "sha512", wireSig(KeySKEd25519, sig, rest)), pub
}

func TestSecurityKeyFlags(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blob, pub := skBlob(priv, ns, flagUP|flagUV)
	keys := []ssh.PublicKey{pub}
	if _, err := Verify(blob, payload, ns, keys, Options{RequireUV: true}); err != nil {
		t.Fatalf("sk with UP and UV: %v", err)
	}
	blob, _ = skBlob(priv, ns, flagUP)
	if _, err := Verify(blob, payload, ns, keys, Options{}); err != nil {
		t.Errorf("sk with UP: %v", err)
	}
	_, err := Verify(blob, payload, ns, keys, Options{RequireUV: true})
	wantCode(t, "uv required, absent", err, reason.SigNoPresence)
	blob, _ = skBlob(priv, ns, flagUV)
	_, err = Verify(blob, payload, ns, keys, Options{})
	wantCode(t, "no user presence", err, reason.SigNoPresence)
	blob, _ = skBlob(priv, ns, flagUP|flagUV)
	_, err = Verify(blob, payload, "jumpcheck-bundle-v1", keys, Options{})
	wantCode(t, "sk cross-namespace", err, reason.SigNamespace)
	blob[len(blob)-5] ^= flagUV // flip a signed flag after signing: the math fails
	_, err = Verify(blob, payload, ns, keys, Options{})
	wantCode(t, "sk flags tampered", err, reason.SigInvalid)
}

func TestFraming(t *testing.T) {
	pubKey, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pubKey)
	keys := []ssh.PublicKey{sshPub}
	good := goSign(priv, ns, payload)
	if _, err := Verify(good, payload, ns, keys, Options{}); err != nil {
		t.Fatal(err)
	}
	sigWire := func() []byte { return wireSig(KeyEd25519, ed25519.Sign(priv, signedData(ns, payload)), nil) }
	mut := func(f func([]byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	cases := []struct {
		name string
		blob []byte
		code string
	}{
		{"empty", nil, reason.EncInvalid},
		{"bad magic", mut(func(b []byte) []byte { b[0] = 'X'; return b }), reason.EncInvalid},
		{"version 2", mut(func(b []byte) []byte { b[9] = 2; return b }), reason.EncInvalid},
		{"truncated", good[:len(good)-1], reason.EncInvalid},
		{"trailing byte", append(append([]byte(nil), good...), 0), reason.EncInvalid},
		{"oversized", append(append([]byte(nil), good...), make([]byte, 1100)...), reason.SizeExceeded},
		{"reserved not empty", func() []byte {
			out := append([]byte(Magic), 0, 0, 0, 1)
			for _, f := range [][]byte{sshPub.Marshal(), []byte(ns), []byte("x"), []byte("sha512"), sigWire()} {
				out = append(out, str(f)...)
			}
			return out
		}(), reason.EncInvalid},
		{"hash sha1", frame(sshPub.Marshal(), ns, "sha1", sigWire()), reason.SigAlgorithm},
		{"hash empty", frame(sshPub.Marshal(), ns, "", sigWire()), reason.SigAlgorithm},
		{"signature format differs from key", frame(sshPub.Marshal(), ns, "sha512", wireSig("ssh-rsa", make([]byte, 64), nil)), reason.SigAlgorithm},
		{"junk after signature", frame(sshPub.Marshal(), ns, "sha512", append(sigWire(), 9)), reason.EncInvalid},
		{"dss key blob that does not parse (malformed before algorithm)", frame(str([]byte("ssh-dss")), ns, "sha512", sigWire()), reason.EncInvalid},
		{"key type unknown", frame(str([]byte("ssh-foo@example")), ns, "sha512", sigWire()), reason.SigAlgorithm},
		{"key blob garbage", frame(str([]byte(KeyEd25519)), ns, "sha512", sigWire()), reason.EncInvalid},
		{"key blob trailing junk", frame(append(sshPub.Marshal(), 1), ns, "sha512", sigWire()), reason.EncInvalid},
		{"sk-ecdsa key blob that does not parse", frame(str([]byte("sk-ecdsa-sha2-nistp256@openssh.com")), ns, "sha512", sigWire()), reason.EncInvalid},
		{"webauthn key refused", frame(str([]byte("webauthn-sk-ecdsa-sha2-nistp256@openssh.com")), ns, "sha512", sigWire()), reason.SigAlgorithm},
	}
	for _, c := range cases {
		_, err := Verify(c.blob, payload, ns, keys, Options{})
		wantCode(t, c.name, err, c.code)
	}
}

func TestArmor(t *testing.T) {
	blob := []byte(Magic + "xxxx")
	enc := base64.StdEncoding.EncodeToString(blob)
	ok := armorHead + "\n" + enc + "\n" + armorFoot + "\n"
	if got, err := DecodeArmor([]byte(ok)); err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("armour: %v", err)
	}
	for name, in := range map[string]string{
		"no header":  enc + "\n" + armorFoot + "\n",
		"no footer":  armorHead + "\n" + enc + "\n",
		"empty body": armorHead + "\n" + armorFoot + "\n",
		"crlf":       armorHead + "\r\n" + enc + "\r\n" + armorFoot + "\r\n",
		"bad base64": armorHead + "\n!!!!\n" + armorFoot + "\n",
		"long line":  armorHead + "\n" + strings.Repeat("A", 80) + "\n" + armorFoot + "\n",
		"blank line": armorHead + "\n" + enc + "\n\n" + armorFoot + "\n",
	} {
		_, err := DecodeArmor([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzVerify: arbitrary blobs and data never panic, and every refusal carries a registry code. The seeds are a
// valid signature and hand-broken variants of it.
func FuzzVerify(f *testing.F) {
	pubKey, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pubKey)
	good := goSign(priv, ns, payload)
	f.Add(good, payload)
	f.Add(good[:len(good)/2], payload)
	f.Add([]byte(Magic), []byte{})
	skb, skPub := skBlob(priv, ns, flagUP)
	f.Add(skb, payload)
	keys := []ssh.PublicKey{sshPub, skPub}
	known := map[string]bool{}
	for _, c := range reason.All {
		known[c] = true
	}
	f.Fuzz(func(t *testing.T, blob, data []byte) {
		k, err := Verify(blob, data, ns, keys, Options{})
		if err != nil {
			if !known[reason.Of(err)] {
				t.Fatalf("refusal without registry code: %v", err)
			}
			return
		}
		if k == nil {
			t.Fatal("accepted without a key")
		}
	})
}
