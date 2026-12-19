// Command jumpcheck-controller serves one fleet's API (api/openapi.json) and the opener interface (SPEC-opener.md)
// from a fleet directory, writing the ctl log, the opener logs and the read index back into it.
//
//	jumpcheck-controller -dir /var/lib/jumpcheck/<fleet> -genesis sha256:<hex> -ctl-log-key ctl-log.key \
//	    -origin https://controller.example -tls-cert cert.pem -tls-key key.pem -dev-tokens tokens.json \
//	    [-listen :8443] [-skew 60] [-opener-cert] [-allow-bearer] [-witnesses witnesses.txt [-witness-every 1m]]
//
// The fleet directory has the auditor bundle layout (SPEC-formats 10.7); a copy of demo/auditor-bundle is one. The
// manifest and topology chains in it are verified from the pinned genesis before anything is served.
//
// Not built yet: OIDC token validation (-dev-tokens maps fixed bearer strings to tokens, for development only), the
// node ingest (node logs come from the directory).
//
// -witnesses lists the witnesses to send checkpoints to, one per line: the add-checkpoint URL, a space, and the
// witness's vkey as the manifest lists it (# starts a comment). Every -witness-every the controller signs the ctl
// log's head, takes it and the openers' pending checkpoints to all witnesses at once, and publishes each one that
// comes back with the manifest's quorum. Without -witnesses nothing is published.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/controller/ctllog"
	"github.com/jumpcheck/jumpcheck/controller/store"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/witness"
)

type config struct {
	dir, genesis, ctlKey, origin, listen, cert, key, tokens string
	skew                                                    int64
	openerCert, allowBearer                                 bool
	witnesses                                               string
	witnessEvery                                            time.Duration
}

func main() {
	var c config
	flag.StringVar(&c.dir, "dir", "", "the fleet directory (auditor bundle layout); the controller writes into it")
	flag.StringVar(&c.genesis, "genesis", "", "the pinned genesis manifest digest, sha256:<hex>")
	flag.StringVar(&c.ctlKey, "ctl-log-key", "",
		"the ctl log key (OpenSSH Ed25519 private key); the manifest's ctl_log_vkey")
	flag.StringVar(&c.origin, "origin", "", "the public origin clients and openers address, https://...")
	flag.StringVar(&c.listen, "listen", "127.0.0.1:8443", "address to listen on")
	flag.StringVar(&c.cert, "tls-cert", "", "PEM certificate chain of the origin")
	flag.StringVar(&c.key, "tls-key", "", "PEM private key of the certificate")
	flag.StringVar(&c.tokens, "dev-tokens", "", "JSON file mapping bearer strings to tokens: development only, no OIDC")
	flag.Int64Var(&c.skew, "skew", 60, "the fleet's skew_s, seconds")
	flag.BoolVar(&c.openerCert, "opener-cert", false, "require the opener's TLS client certificate (no proxy in between)")
	flag.BoolVar(&c.allowBearer, "allow-bearer", false, "accept unbound bearer tokens: development only")
	flag.StringVar(&c.witnesses, "witnesses", "", "file of witnesses, one per line: add-checkpoint URL and vkey")
	flag.DurationVar(&c.witnessEvery, "witness-every", time.Minute, "how often checkpoints go to the witnesses")
	flag.Parse()
	if err := run(c); err != nil {
		fmt.Fprintln(os.Stderr, "jumpcheck-controller:", err)
		os.Exit(1)
	}
}

func run(c config) error {
	if c.dir == "" || c.genesis == "" || c.ctlKey == "" || !strings.HasPrefix(c.origin, "https://") ||
		c.cert == "" || c.key == "" || c.tokens == "" {
		return errors.New("-dir, -genesis, -ctl-log-key, -origin (https), -tls-cert, -tls-key and -dev-tokens are " +
			"required; see -h")
	}
	if c.skew < 0 || c.skew > 300 {
		return errors.New("-skew is 0 to 300 seconds")
	}
	if c.witnesses != "" && (c.witnessEvery < 10*time.Second || c.witnessEvery > 24*time.Hour) {
		return errors.New("-witness-every is 10s to 24h")
	}
	srv, err := build(c, func() int64 { return time.Now().Unix() })
	if err != nil {
		return err
	}
	var col *witness.Collector
	if c.witnesses != "" {
		f := srv.Fleets[fleetIDs(srv)]
		if col, err = collector(c.witnesses, f.Manifests[len(f.Manifests)-1]); err != nil {
			return fmt.Errorf("-witnesses: %w", err)
		}
	}
	cert, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		return fmt.Errorf("-tls-cert/-tls-key: %w", err)
	}
	hs := &http.Server{Addr: c.listen, Handler: srv.Handler(),
		// The opener's certificate is self-signed; the handler checks its key against the manifest (RFC 8705).
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
			ClientAuth: tls.RequestClientCert},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServeTLS("", "") }()
	log.Printf("serving fleet %s at %s on %s (development tokens: no OIDC validation)", fleetIDs(srv), c.origin, c.listen)
	if col != nil {
		go witnessLoop(ctx, srv.Ledger.(*ctllog.Ledger), col, c.witnessEvery)
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}

func fleetIDs(s *apiserver.Server) string {
	for id := range s.Fleets {
		return id
	}
	return ""
}

// build loads and verifies the fleet directory and assembles the server; split from run for tests.
func build(c config, now func() int64) (*apiserver.Server, error) {
	dir, files, err := store.Open(c.dir)
	if err != nil {
		return nil, err
	}
	f, err := store.Load(files)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.dir, err)
	}
	st, err := verifyChains(f, c.genesis, c.skew)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.dir, err)
	}
	var readers []*objects.Holder
	for p, b := range store.Prefixed(files, "readers/") {
		h, err := objects.VerifyHolderKept(st, b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		readers = append(readers, h)
	}
	key, err := edKey(c.ctlKey)
	if err != nil {
		return nil, fmt.Errorf("-ctl-log-key: %w", err)
	}
	auth, err := tokens(c.tokens, f.ID)
	if err != nil {
		return nil, fmt.Errorf("-dev-tokens: %w", err)
	}
	f.Sink = dir
	led, err := ctllog.New(ctllog.Config{Fleet: f, State: st, LogKey: key, Readers: readers, Now: now,
		Reads: store.Prefixed(files, "reads/")})
	if err != nil {
		return nil, err
	}
	return &apiserver.Server{Fleets: map[string]*apiserver.Fleet{f.ID: f}, Auth: auth, Answer: &apiserver.Queue{},
		Ledger: led, Now: now, Skew: c.skew, Origin: strings.TrimSuffix(c.origin, "/"), AllowBearer: c.allowBearer,
		Started: now(), OpenerCert: c.openerCert}, nil
}

// verifyChains verifies the manifest and topology chains of the directory from the pinned genesis, each envelope
// at its own issue time, as the opener does (SPEC-opener.md section 4).
func verifyChains(f *apiserver.Fleet, genesis string, skew int64) (*objects.FleetState, error) {
	st := &objects.FleetState{Fleet: f.ID, Genesis: genesis, Skew: skew}
	at := func(env []byte) error {
		e, err := envelope.Parse(env, objects.BundleCap)
		if err != nil {
			return err
		}
		pv, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: objects.BundleCap})
		if err != nil {
			return err
		}
		if iv, ok := pv.Get("issued"); ok {
			st.Now = int64(iv.Num)
		}
		return nil
	}
	for i, env := range f.Manifests {
		if err := at(env); err != nil {
			return nil, fmt.Errorf("manifest %d: %w", i+1, err)
		}
		m, err := objects.VerifyManifest(st, env)
		if err != nil {
			return nil, fmt.Errorf("manifest %d: %w", i+1, err)
		}
		st.Manifests = append(st.Manifests, m.Payload)
	}
	for i, env := range f.Topologies {
		if err := at(env); err != nil {
			return nil, fmt.Errorf("topology %d: %w", i+1, err)
		}
		t, err := objects.VerifyTopology(st, env)
		if err != nil {
			return nil, fmt.Errorf("topology %d: %w", i+1, err)
		}
		st.Topologies = append(st.Topologies, t.Payload)
	}
	if len(st.Manifests) == 0 {
		return nil, errors.New("no manifest")
	}
	return st, nil
}

// tokens reads the development token file: {"<bearer string>": {"principal": .., "scopes": [..], "issuer": ..,
// "subject": .., "jkt": .., "x5t": ..}}, every token for the served fleet.
func tokens(path, fleet string) (apiserver.StaticAuth, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var in map[string]struct {
		Principal string   `json:"principal"`
		Scopes    []string `json:"scopes"`
		Issuer    string   `json:"issuer"`
		Subject   string   `json:"subject"`
		JKT       string   `json:"jkt"`
		X5T       string   `json:"x5t"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, err
	}
	out := apiserver.StaticAuth{}
	for k, t := range in {
		if len(k) < 16 || t.Principal == "" || t.Issuer == "" || t.Subject == "" {
			return nil, errors.New("each token is at least 16 characters, with principal, issuer and subject")
		}
		out[k] = apiserver.Token{Fleet: fleet, Principal: t.Principal, Scopes: t.Scopes, Issuer: t.Issuer,
			Subject: t.Subject, JKT: t.JKT, X5T: t.X5T}
	}
	return out, nil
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

// collector reads the witnesses file; every vkey must be one of the manifest's witnesses.keys, since only those
// count toward its quorum.
func collector(path string, manEnv []byte) (*witness.Collector, error) {
	e, err := envelope.Parse(manEnv, objects.BundleCap)
	if err != nil {
		return nil, err
	}
	man, err := objects.ParseManifest(e.Payload)
	if err != nil {
		return nil, err
	}
	listed := map[string]bool{}
	if w, ok := man.V.Get("witnesses"); ok {
		if ks, ok := w.Get("keys"); ok {
			for _, k := range ks.Arr {
				listed[k.Str] = true
			}
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var eps []witness.Endpoint
	for n, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		url, vk, ok := strings.Cut(l, " ")
		vk = strings.TrimSpace(vk)
		if !ok || !listed[vk] {
			return nil, fmt.Errorf("line %d: want \"<add-checkpoint URL> <vkey>\" with a vkey of the manifest's witnesses.keys", n+1)
		}
		eps = append(eps, witness.Endpoint{URL: url, Vkey: vk})
	}
	if len(eps) == 0 {
		return nil, errors.New("no witnesses")
	}
	return witness.NewCollector(eps)
}

// witnessLoop runs a witness round every interval until ctx ends, and logs what each witness did.
func witnessLoop(ctx context.Context, led *ctllog.Ledger, c *witness.Collector, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		for _, r := range led.Witness(ctx, c) {
			var ok []string
			var no []string
			for _, o := range r.Outcomes {
				if o.OK {
					ok = append(ok, o.Witness)
				} else {
					no = append(no, o.Witness+": "+o.Err)
				}
			}
			if r.Published {
				log.Printf("checkpoint %s size %d published; cosigned by %s", r.Log, r.Size, strings.Join(ok, ", "))
			} else {
				log.Printf("checkpoint %s size %d NOT published (%v); cosigned by [%s]; no cosignature from [%s]",
					r.Log, r.Size, r.Err, strings.Join(ok, ", "), strings.Join(no, "; "))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
