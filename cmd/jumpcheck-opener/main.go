// Command jumpcheck-opener runs a fleet's opener (SPEC-opener.md): it dials the controller, claims logged reads,
// checks each one, logs its opening before it decrypts anything, and returns sealed answers.
//
//	jumpcheck-opener -controller https://controller.example -fleet <id> -genesis sha256:<hex> -id opn \
//	    -key opener.key -log-key opener-log.key -audit-key audit.key -state /var/lib/jumpcheck-opener [-ca ca.pem] [-once]
//
// -key and -log-key are unencrypted OpenSSH Ed25519 private keys; -audit-key holds the X25519 audit private key as
// base64 of its 32 bytes. Keep all three readable by the opener's user only.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/opener"
)

func main() {
	controller := flag.String("controller", "", "the controller's origin, https://...")
	fleet := flag.String("fleet", "", "the fleet id")
	genesis := flag.String("genesis", "", "the pinned genesis manifest digest, sha256:<hex>")
	id := flag.String("id", "opn", "this opener's id in the manifest")
	keyF := flag.String("key", "", "the opener key (OpenSSH Ed25519 private key)")
	logKeyF := flag.String("log-key", "", "the opener log key (OpenSSH Ed25519 private key)")
	auditF := flag.String("audit-key", "", "the audit key (base64 of the 32-byte X25519 private key)")
	state := flag.String("state", "", "state directory: the opener's own log and its pseudonym secret")
	caF := flag.String("ca", "", "PEM trust anchors for the controller's certificate (default: the system roots)")
	once := flag.Bool("once", false, "claim and answer one batch, then exit")
	wait := flag.Int("wait", 25, "long-poll seconds per claim, 0..30")
	flag.Parse()
	if err := run(*controller, *fleet, *genesis, *id, *keyF, *logKeyF, *auditF, *state, *caF, *once, *wait); err != nil {
		fmt.Fprintln(os.Stderr, "jumpcheck-opener:", err)
		os.Exit(1)
	}
}

func run(controller, fleet, genesis, id, keyF, logKeyF, auditF, state, caF string, once bool, wait int) error {
	if !strings.HasPrefix(controller, "https://") || fleet == "" || genesis == "" || state == "" {
		return errors.New("-controller (https), -fleet, -genesis and -state are required; see -h")
	}
	key, err := edKey(keyF)
	if err != nil {
		return fmt.Errorf("-key: %w", err)
	}
	logKey, err := edKey(logKeyF)
	if err != nil {
		return fmt.Errorf("-log-key: %w", err)
	}
	audit, err := auditKey(auditF)
	if err != nil {
		return fmt.Errorf("-audit-key: %w", err)
	}
	client, err := mtlsClient(key, caF)
	if err != nil {
		return err
	}
	o, err := opener.New(opener.Config{Controller: strings.TrimSuffix(controller, "/"), Fleet: fleet, Genesis: genesis,
		ID: id, Key: key, LogKey: logKey, Audit: audit, StateDir: state, Client: client, WaitS: wait})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if once {
		n, err := o.Step(ctx)
		if err == nil {
			log.Printf("answered or refused %d job(s)", n)
		}
		return err
	}
	if err := o.Run(ctx, log.Printf); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func edKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ssh.ParseRawPrivateKey(b)
	if err != nil {
		return nil, err
	}
	switch p := k.(type) {
	case ed25519.PrivateKey:
		return p, nil
	case *ed25519.PrivateKey:
		return *p, nil
	}
	return nil, errors.New("not an Ed25519 key")
}

func auditKey(path string) (hpke.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return objects.ParseAuditPrivate(b)
}

// mtlsClient is opener.Client with the -ca anchors.
func mtlsClient(key ed25519.PrivateKey, caF string) (*http.Client, error) {
	var roots *x509.CertPool
	if caF != "" {
		pem, err := os.ReadFile(caF)
		if err != nil {
			return nil, fmt.Errorf("-ca: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("-ca: no PEM certificates")
		}
	}
	return opener.Client(key, roots)
}
