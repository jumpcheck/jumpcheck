// Command simtoken stands in for a FIDO security key in the UX demo (tools/uxdemo): it makes a deterministic
// sk-ssh-ed25519 or ssh-ed25519 key per name and signs SSHSIG files the way ssh-keygen -Y sign does with a token
// (user presence and verification flags set). Demo only: the private key is derived from the name.
//
//	simtoken pub <name> <sk|soft> <out.pub>
//	simtoken sign <name> <sk|soft> <namespace> <file> <out.sig>
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

func str(out, b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(out, uint32(len(b))), b...)
}

func key(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("jumpcheck-uxdemo:" + name))
	return ed25519.NewKeyFromSeed(s[:])
}

func line(name string, sk bool) string {
	pub := key(name).Public().(ed25519.PublicKey)
	if sk {
		w := str(str(str(nil, []byte("sk-ssh-ed25519@openssh.com")), pub), []byte("ssh:"))
		return "sk-ssh-ed25519@openssh.com " + base64.StdEncoding.EncodeToString(w) + " " + name
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(str(str(nil, []byte("ssh-ed25519")), pub)) + " " + name
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "simtoken:", err)
	os.Exit(1)
}

func main() {
	a := os.Args[1:]
	if len(a) < 4 {
		die(fmt.Errorf("usage: pub <name> <sk|soft> <out> | sign <name> <sk|soft> <ns> <file> <out>"))
	}
	sk := a[2] == "sk"
	switch a[0] {
	case "pub":
		if err := os.WriteFile(a[3], []byte(line(a[1], sk)+"\n"), 0o644); err != nil {
			die(err)
		}
	case "sign":
		data, err := os.ReadFile(a[4])
		if err != nil {
			die(err)
		}
		var blob []byte
		if sk {
			blob, err = sshsig.SignSK(key(a[1]), "ssh:", 0x05, 1, a[3], data)
		} else {
			blob, err = sshsig.Sign(key(a[1]), a[3], data)
		}
		if err != nil {
			die(err)
		}
		s := base64.StdEncoding.EncodeToString(blob)
		var b strings.Builder
		b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
		for len(s) > 70 {
			b.WriteString(s[:70] + "\n")
			s = s[70:]
		}
		b.WriteString(s + "\n-----END SSH SIGNATURE-----\n")
		if err := os.WriteFile(a[5], []byte(b.String()), 0o644); err != nil {
			die(err)
		}
	default:
		die(fmt.Errorf("unknown %q", a[0]))
	}
}
