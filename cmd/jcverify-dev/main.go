// Command jcverify-dev is a development aid, not the product verifier: it checks a blob, its SSHSIG file and an
// allowed key file for one namespace, and prints "accept" or the reason code (SPEC-formats.md section 16).
//
//	jcverify-dev [-uv] [-parse] -n NAMESPACE -k KEYS BLOB SIG
//
// KEYS holds OpenSSH public key lines (the role's key set); SIG is armoured or the raw binary blob. With -parse
// the blob is also read as JCS-S after the signature check (verification order steps 3 and 4).
// Exit status: 0 accept, 1 refusal, 2 usage or I/O error.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("jcverify-dev", flag.ContinueOnError)
	ns := fs.String("n", "", "namespace the signature must carry")
	keyFile := fs.String("k", "", "file of allowed OpenSSH public keys, one per line")
	uv := fs.Bool("uv", false, "require the user-verification flag on sk keys")
	parse := fs.Bool("parse", false, "also parse the blob as JCS-S")
	if fs.Parse(args) != nil || *ns == "" || *keyFile == "" || fs.NArg() != 2 {
		fmt.Fprintln(os.Stderr, "usage: jcverify-dev [-uv] [-parse] -n NAMESPACE -k KEYS BLOB SIG")
		return 2
	}
	blob, err1 := os.ReadFile(fs.Arg(0))
	sig, err2 := os.ReadFile(fs.Arg(1))
	kb, err3 := os.ReadFile(*keyFile)
	for _, e := range []error{err1, err2, err3} {
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			return 2
		}
	}
	var keys []ssh.PublicKey
	for _, line := range bytes.Split(kb, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 || line[0] == '#' {
			continue
		}
		k, _, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			fmt.Fprintln(os.Stderr, "key file:", err)
			return 2
		}
		keys = append(keys, k)
	}
	if bytes.HasPrefix(sig, []byte("-----BEGIN")) {
		var err error
		if sig, err = sshsig.DecodeArmor(sig); err != nil {
			return refuse(err)
		}
	}
	k, err := sshsig.Verify(sig, blob, *ns, keys, sshsig.Options{RequireUV: *uv})
	if err != nil {
		return refuse(err)
	}
	if *parse {
		if _, err := jcss.Parse(blob, jcss.Options{}); err != nil {
			return refuse(err)
		}
	}
	fmt.Println("accept", ssh.FingerprintSHA256(k))
	return 0
}

func refuse(err error) int {
	if c := reason.Of(err); c != "" {
		fmt.Println(c)
	} else {
		fmt.Println("error:", err)
	}
	return 1
}
