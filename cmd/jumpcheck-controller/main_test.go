package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
	"github.com/jumpcheck/jumpcheck/opener"
)

const now = vecgen.DemoCreated + 600

func testKey(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("jumpcheck-test-key-v1:" + name))
	return ed25519.NewKeyFromSeed(s[:])
}

// fleetDir writes the demo fleet as a fleet directory, the ctl log key and a token file; it returns the config.
func fleetDir(t *testing.T) config {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "fleet")
	put := func(p string, b []byte) {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for p, b := range vecgen.DemoBundle() {
		put(p, b)
	}
	for k, b := range vecgen.DemoKeyFiles() { // "<log>/<epoch>": the nodes' epoch key files, as nodes hand them over
		put("epochs/"+k+".json", b)
	}
	blk, err := ssh.MarshalPrivateKey(testKey("ctl-log-a"), "")
	if err != nil {
		t.Fatal(err)
	}
	keyF := filepath.Join(root, "ctl-log.key")
	tokF := filepath.Join(root, "tokens.json")
	if err := os.WriteFile(keyF, pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := `{"erin-dev-token-0123456789": {"principal": "erin", "scopes": ["read:t0", "read:t1"],
		"issuer": "https://idp.example", "subject": "erin"}}`
	if err := os.WriteFile(tokF, []byte(tok), 0o600); err != nil {
		t.Fatal(err)
	}
	return config{dir: dir, genesis: vecgen.DemoGenesis(), ctlKey: keyF, origin: "https://controller.example",
		tokens: tokF, skew: 60, allowBearer: true}
}

func demoCtlEpochs() []string {
	var out []string
	for k := range vecgen.DemoKeyFiles() {
		if strings.HasPrefix(k, "ctl/") {
			out = append(out, k)
		}
	}
	return out
}

type served struct {
	t   *testing.T
	srv *apiserver.Server
	ts  *httptest.Server
}

// serve builds the server from the fleet directory as run does. wait is how long a receipt waits for the opener;
// with tlsOn it serves TLS asking for a client certificate, as run does.
func serve(t *testing.T, c config, wait time.Duration, tlsOn bool) *served {
	t.Helper()
	srv, err := build(c, func() int64 { return now })
	if err != nil {
		t.Fatal(err)
	}
	srv.Answer.(*apiserver.Queue).Wait = wait
	srv.Started = now - 2*c.skew - 1 // started a while ago: the restart fence is past
	ts := httptest.NewUnstartedServer(srv.Handler())
	if tlsOn {
		ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert}
		ts.StartTLS()
	} else {
		ts.Start()
	}
	t.Cleanup(ts.Close)
	srv.Origin = ts.URL
	return &served{t: t, srv: srv, ts: ts}
}

func (s *served) do(method, path string, body []byte) (int, map[string]any) {
	s.t.Helper()
	req, _ := http.NewRequest(method, s.ts.URL+"/api/v1/fleets/"+fleetIDs(s.srv)+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer erin-dev-token-0123456789")
	resp, err := s.ts.Client().Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// read logs one T1 read as erin; it returns the request id, the answer key and the release.
func (s *served) read() (string, hpke.PrivateKey, int, map[string]any) {
	s.t.Helper()
	q := `{"v":1,"resource":"sessions","tier":"t1","logs":["node-1"],"from_idx":0,"to_idx":9}`
	code, offer := s.do("POST", "/reads", []byte(q))
	if code != 201 {
		s.t.Fatalf("open: %d %v", code, offer)
	}
	ak, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		s.t.Fatal(err)
	}
	payload := vecgen.Enc(vecgen.Obj{"v": 1, "typ": objects.NSReceipt, "fleet": fleetIDs(s.srv),
		"request_id": offer["request_id"], "reader": "erin", "tier": "t1", "surface": "api", "query": offer["query"],
		"answer_key": vecgen.B64(ak.PublicKey().Bytes()), "logs": []any{"node-1"}, "from_idx": 0, "to_idx": 9,
		"nonce": vecgen.B64(make([]byte, 16)), "time": now - 5})
	sig, err := sshsig.Sign(testKey("reader-a-erin"), objects.NSReceipt, payload)
	if err != nil {
		s.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{"envelope": vecgen.B64(envelope.Encode(payload, sig))})
	id := offer["request_id"].(string)
	code, rel := s.do("POST", "/reads/"+id+"/receipt", b)
	return id, ak, code, rel
}

// The controller writes what it logs into the fleet directory, and a restarted controller serves it again: the ctl
// log with a new epoch, and the earlier read, which it still knows (410: its leaf key went with the old epoch key;
// an unknown read is 404).
func TestRestartKeepsTheCtlLog(t *testing.T) {
	c := fleetDir(t)
	s := serve(t, c, 10*time.Millisecond, false) // no opener runs here: the receipt ends pending
	f := s.srv.Fleets[fleetIDs(s.srv)]
	before := f.Size("ctl")
	id, _, code, rel := s.read()
	if code != 202 {
		t.Fatalf("receipt: %d %v", code, rel)
	}
	if code, ev := s.do("GET", "/reads/"+id+"/evidence", nil); code != 200 || ev["leaf_key"] == nil {
		t.Fatalf("evidence before the restart: %d %v", code, ev)
	}
	eps, _ := filepath.Glob(filepath.Join(c.dir, "epochs", "ctl", "*.json"))
	if len(eps) != len(demoCtlEpochs())+1 {
		t.Fatalf("one epoch key file for this start: %v", eps)
	}
	for _, p := range []string{"reads/" + id + ".json"} {
		if _, err := os.Stat(filepath.Join(c.dir, filepath.FromSlash(p))); err != nil {
			t.Fatalf("%s not stored: %v", p, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(c.dir, "reads", id+".json")); bytes.Contains(b, []byte("erin")) {
		t.Fatalf("the read index names the reader: %s", b)
	}

	s2 := serve(t, c, 10*time.Millisecond, false)
	f2 := s2.srv.Fleets[fleetIDs(s2.srv)]
	if got := f2.Size("ctl"); got != before+2 {
		t.Fatalf("ctl log after the restart: %d leaves, want %d (the read and a new epoch leaf)", got, before+2)
	}
	code, ev := s2.do("GET", "/reads/"+id+"/evidence", nil)
	if typ, _ := ev["type"].(string); code != 410 || !strings.HasSuffix(typ, "/leaf-key-gone") {
		t.Fatalf("evidence after the restart: %d %v", code, ev)
	}
	if code, _ := s2.do("GET", "/reads/"+strings.Repeat("0", 32)+"/evidence", nil); code != 404 {
		t.Fatalf("an unknown read: %d", code)
	}
	if eps2, _ := filepath.Glob(filepath.Join(c.dir, "epochs", "ctl", "*.json")); len(eps2) != len(eps)+1 {
		t.Fatalf("the new epoch's key file: %v", eps2)
	}
}

// A fleet directory that does not verify from the pinned genesis is not served.
func TestTamperedFleetIsRefused(t *testing.T) {
	c := fleetDir(t)
	c.genesis = "sha256:" + strings.Repeat("0", 64)
	if _, err := build(c, func() int64 { return now }); err == nil {
		t.Fatal("served under another genesis")
	}
	c = fleetDir(t)
	p := filepath.Join(c.dir, "topologies", "0001.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Replace(b, []byte(`"node-1"`), []byte(`"node-9"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := build(c, func() int64 { return now }); err == nil {
		t.Fatal("served a topology whose signature does not cover it")
	}
}

// The store never replaces a stored file with other bytes: a second write of a leaf index fails.
func TestStoredFilesAreWrittenOnce(t *testing.T) {
	c := fleetDir(t)
	s := serve(t, c, 0, false)
	f := s.srv.Fleets[fleetIDs(s.srv)]
	if err := f.Sink.Put("logs/ctl/leaves/0.json", []byte("{}")); err == nil {
		t.Fatal("a stored leaf was replaced")
	}
	if err := f.Sink.Put("../outside.json", []byte("{}")); err == nil {
		t.Fatal("a path outside the fleet directory was written")
	}
}

// A read end to end against the binary's server over TLS: the opener answers, the reader opens the answer, and the
// opener's log the controller took is in the fleet directory and served again after a restart.
func TestReadThroughTheBinary(t *testing.T) {
	c := fleetDir(t)
	s := serve(t, c, 15*time.Second, true)
	pool := x509.NewCertPool()
	pool.AddCert(s.ts.Certificate())
	cl, err := opener.Client(testKey("opener-a"), pool)
	if err != nil {
		t.Fatal(err)
	}
	as := sha256.Sum256([]byte("jumpcheck-test-x25519-v1:audit-a"))
	audit, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(as[:])
	if err != nil {
		t.Fatal(err)
	}
	o, err := opener.New(opener.Config{Controller: s.ts.URL, Fleet: fleetIDs(s.srv), Genesis: c.genesis, ID: "opn",
		Key: testKey("opener-a"), LogKey: testKey("opn-log-a"), Audit: audit, StateDir: t.TempDir(), Client: cl,
		Now: func() int64 { return now }, WaitS: 10})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		n, err := o.Step(context.Background())
		if err == nil && n != 1 {
			err = errors.New("the opener took no job")
		}
		done <- err
	}()
	id, ak, code, rel := s.read()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if code != 200 {
		t.Fatalf("release: %d %v", code, rel)
	}
	sealed, err := base64.StdEncoding.DecodeString(rel["answer"].(string))
	if err != nil {
		t.Fatal(err)
	}
	_, ans, err := objects.OpenAnswer(ak, fleetIDs(s.srv), id, sealed)
	if err != nil || !bytes.Contains(ans, []byte(`"sessions"`)) {
		t.Fatalf("answer: %v %s", err, ans)
	}
	if _, err := os.Stat(filepath.Join(c.dir, "logs", "opn", "leaves", "1.json")); err != nil {
		t.Fatalf("the opener log is not in the fleet directory: %v", err)
	}
	s2 := serve(t, c, 0, false)
	if n := s2.srv.Fleets[fleetIDs(s2.srv)].Size("opn"); n != 2 {
		t.Fatalf("opener log after a restart: %d leaves, want 2", n)
	}
}
