// Command jumpcheck-witness runs a transparency-log witness for Jumpcheck logs (SPEC-formats 11, package witness).
// Run it on a machine the fleet's operator does not control: its value is that it refuses to cosign a log that
// contradicts what it cosigned before.
//
//	jumpcheck-witness keygen -name witness.example/w1 -out witness.key [-type mldsa44|ed25519]
//	jumpcheck-witness vkey -name witness.example/w1 -key witness.key
//	jumpcheck-witness serve -name witness.example/w1 -key witness.key -logs logs.txt -state /var/lib/jumpcheck-witness \
//	    -listen :8443 -tls-cert cert.pem -tls-key key.pem
//	jumpcheck-witness incidents -state /var/lib/jumpcheck-witness
//
// keygen writes the private key (readable by its owner only) and prints the vkey that goes into the fleet manifest's
// witnesses.keys. The key file is one line: the type, a space and base64 of the 32-byte seed. -logs lists the log
// vkeys to witness, one per line (# starts a comment): a node's log_vkey from the topology, the ctl_log_vkey and
// the openers' log_vkey from the manifest. serve speaks C2SP tlog-witness (POST /add-checkpoint); without -tls-cert
// it listens only on a loopback address, for a TLS front in the same host.
package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/witness"
)

const usage = `usage:
  jumpcheck-witness keygen -name NAME -out FILE [-type mldsa44|ed25519]
  jumpcheck-witness vkey -name NAME -key FILE
  jumpcheck-witness serve -name NAME -key FILE -logs FILE -state DIR -listen ADDR [-tls-cert PEM -tls-key PEM]
  jumpcheck-witness incidents -state DIR
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "jumpcheck-witness:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("a subcommand is required\n" + usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	name := fs.String("name", "", "the witness name: as in its vkey, at most 64 characters, no space or +")
	keyF := fs.String("key", "", "the witness private key file")
	outF := fs.String("out", "", "keygen: where to write the private key")
	typ := fs.String("type", "mldsa44", "keygen: mldsa44 (default) or ed25519")
	logsF := fs.String("logs", "", "serve: file of log vkeys to witness, one per line")
	state := fs.String("state", "", "serve, incidents: the state directory")
	listen := fs.String("listen", "127.0.0.1:8080", "serve: listen address")
	certF := fs.String("tls-cert", "", "serve: TLS certificate chain (PEM)")
	tkeyF := fs.String("tls-key", "", "serve: TLS private key (PEM)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	switch args[0] {
	case "keygen":
		return keygen(*name, *outF, *typ, out)
	case "vkey":
		if *name == "" || *keyF == "" {
			return errors.New("vkey needs -name and -key")
		}
		key, err := readKey(*keyF)
		if err != nil {
			return err
		}
		v, err := witness.VkeyFor(*name, key)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, v)
		return nil
	case "serve":
		return serve(*name, *keyF, *logsF, *state, *listen, *certF, *tkeyF)
	case "incidents":
		return incidents(*state, out)
	}
	return errors.New("unknown subcommand " + args[0] + "\n" + usage)
}

func keygen(name, outF, typ string, out io.Writer) error {
	if name == "" || outF == "" {
		return errors.New("keygen needs -name and -out")
	}
	if typ != "mldsa44" && typ != "ed25519" {
		return errors.New("-type is mldsa44 or ed25519")
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	// O_EXCL: never overwrite a key; a witness that loses its key loses its identity.
	f, err := os.OpenFile(outF, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(f, "%s %s\n", typ, base64.StdEncoding.EncodeToString(seed)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	key, err := readKey(outF)
	if err != nil {
		return err
	}
	v, err := witness.VkeyFor(name, key)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, v)
	return nil
}

// readKey reads a key file: "<type> <base64 of the 32-byte seed>".
func readKey(path string) (crypto.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	typ, s, ok := strings.Cut(strings.TrimSpace(string(b)), " ")
	seed, err := base64.StdEncoding.Strict().DecodeString(s)
	if !ok || err != nil || len(seed) != 32 {
		return nil, fmt.Errorf("%s: not a witness key file (\"<type> <base64 seed>\")", path)
	}
	switch typ {
	case "mldsa44":
		return mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	case "ed25519":
		return ed25519.NewKeyFromSeed(seed), nil
	}
	return nil, fmt.Errorf("%s: unknown key type %q", path, typ)
}

// readLogs reads log vkeys, one per line; blank lines and # comments are skipped.
func readLogs(path string) ([]*objects.Vkey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []*objects.Vkey
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		v, err := objects.ParseVkey(l, objects.VkeyLog)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: not a log vkey (type 0x01)", path, n)
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no log vkeys", path)
	}
	return out, nil
}

func open(name, keyF string, logs []*objects.Vkey, state string) (*witness.Witness, error) {
	if name == "" || keyF == "" {
		return nil, errors.New("-name and -key are required")
	}
	key, err := readKey(keyF)
	if err != nil {
		return nil, err
	}
	return witness.New(witness.Config{Name: name, Key: key, Logs: logs, Dir: state})
}

// clearOK: plain HTTP only on a loopback address, for a TLS front on the same host.
func clearOK(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func serve(name, keyF, logsF, state, listen, certF, tkeyF string) error {
	if logsF == "" || state == "" {
		return errors.New("serve needs -logs and -state")
	}
	if (certF == "") != (tkeyF == "") {
		return errors.New("-tls-cert and -tls-key go together")
	}
	if certF == "" && !clearOK(listen) {
		return errors.New("without -tls-cert the witness listens on a loopback address only")
	}
	logs, err := readLogs(logsF)
	if err != nil {
		return err
	}
	w, err := open(name, keyF, logs, state)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: listen, Handler: w.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Printf("jumpcheck-witness %s: %d log(s), listening on %s", name, len(logs), listen)
	if certF != "" {
		err = srv.ListenAndServeTLS(certF, tkeyF)
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func incidents(state string, out io.Writer) error {
	if state == "" {
		return errors.New("incidents needs -state")
	}
	in, err := witness.ReadIncidents(state)
	if err != nil {
		return err
	}
	for _, i := range in {
		fmt.Fprintf(out, "%s %s %s: cosigned size %d, offered size %d\n",
			time.Unix(i.Time, 0).UTC().Format(time.RFC3339), i.Kind, i.Origin, i.Cosigned, i.Offered)
	}
	if len(in) == 0 {
		fmt.Fprintln(out, "no incidents")
	}
	return nil
}
