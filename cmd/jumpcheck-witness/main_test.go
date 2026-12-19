package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

func logVkey(name string, pub ed25519.PublicKey) string {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0x0A, objects.VkeyLog})
	h.Write(pub)
	return name + "+" + hex.EncodeToString(h.Sum(nil)[:4]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{objects.VkeyLog}, pub...))
}

func TestKeygenVkeyAndServe(t *testing.T) {
	dir := t.TempDir()
	for _, typ := range []string{"mldsa44", "ed25519"} {
		keyF := filepath.Join(dir, typ+".key")
		var out bytes.Buffer
		if err := run([]string{"keygen", "-name", "w1.example", "-out", keyF, "-type", typ}, &out); err != nil {
			t.Fatal(err)
		}
		wv, err := objects.ParseWitnessVkey(strings.TrimSpace(out.String()))
		if err != nil {
			t.Fatalf("%s: printed vkey: %v", typ, err)
		}
		want := map[string]byte{"mldsa44": objects.VkeyWitnessMLDSA, "ed25519": objects.VkeyWitness}[typ]
		if wv.Kind != want || wv.Name != "w1.example" {
			t.Fatalf("%s: kind %x name %s", typ, wv.Kind, wv.Name)
		}
		var again bytes.Buffer
		if err := run([]string{"vkey", "-name", "w1.example", "-key", keyF}, &again); err != nil || again.String() != out.String() {
			t.Fatalf("%s: vkey %v %q", typ, err, again.String())
		}
		if err := run([]string{"keygen", "-name", "w1.example", "-out", keyF, "-type", typ}, &out); err == nil {
			t.Fatalf("%s: keygen overwrote a key", typ)
		}
	}
	if err := run([]string{"keygen", "-name", "w", "-out", filepath.Join(dir, "x.key"), "-type", "rsa"}, new(bytes.Buffer)); err == nil {
		t.Fatal("unknown type accepted")
	}

	// A log, its vkey in the logs file, the witness opened as serve opens it, one checkpoint over HTTP.
	seed := sha256.Sum256([]byte("log"))
	lk := ed25519.NewKeyFromSeed(seed[:])
	origin := "logs.acme.example/jumpcheck/f1/node-1"
	logsF := filepath.Join(dir, "logs.txt")
	os.WriteFile(logsF, []byte("# node-1\n\n"+logVkey(origin, lk.Public().(ed25519.PublicKey))+"\n"), 0o600)
	logs, err := readLogs(logsF)
	if err != nil || len(logs) != 1 {
		t.Fatalf("logs: %v", err)
	}
	state := filepath.Join(dir, "state")
	w, err := open("w1.example", filepath.Join(dir, "mldsa44.key"), logs, state)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(w.Handler())
	defer srv.Close()
	root := merkle.EmptyRoot()
	text := origin + "\n0\n" + base64.StdEncoding.EncodeToString(root[:]) + "\n"
	pub := lk.Public().(ed25519.PublicKey)
	vk, _ := objects.ParseVkey(logVkey(origin, pub), objects.VkeyLog)
	h := sha256.Sum256([]byte(vk.Name + "\n\x01" + string(pub)))
	line := "\u2014 " + origin + " " + base64.StdEncoding.EncodeToString(append(h[:4], ed25519.Sign(lk, []byte(text))...)) + "\n"
	resp, err := http.Post(srv.URL+"/add-checkpoint", "text/plain", strings.NewReader("old 0\n\n"+text+"\n"+line))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("add-checkpoint: %v %v", err, resp.Status)
	}
	var inc bytes.Buffer
	if err := run([]string{"incidents", "-state", state}, &inc); err != nil || inc.String() != "no incidents\n" {
		t.Fatalf("incidents: %v %q", err, inc.String())
	}
}

func TestServeRefusals(t *testing.T) {
	dir := t.TempDir()
	keyF := filepath.Join(dir, "w.key")
	run([]string{"keygen", "-name", "w", "-out", keyF}, new(bytes.Buffer))
	logsF := filepath.Join(dir, "logs.txt")
	os.WriteFile(logsF, []byte("not a vkey\n"), 0o600)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"serve", "-name", "w", "-key", keyF, "-logs", logsF, "-state", dir, "-listen", ":8080"}, "loopback"},
		{[]string{"serve", "-name", "w", "-key", keyF, "-logs", logsF, "-state", dir, "-listen", "0.0.0.0:8080"}, "loopback"},
		{[]string{"serve", "-name", "w", "-key", keyF, "-logs", logsF, "-state", dir, "-tls-cert", "c.pem"}, "go together"},
		{[]string{"serve", "-name", "w", "-key", keyF, "-logs", logsF, "-state", dir}, "not a log vkey"},
		{[]string{"serve", "-name", "w", "-key", keyF, "-state", dir}, "-logs"},
		{[]string{"nope"}, "unknown subcommand"},
		{nil, "subcommand is required"},
	} {
		err := run(tc.args, new(bytes.Buffer))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: got %v, want %q", tc.args, err, tc.want)
		}
	}
	if !clearOK("127.0.0.1:1") || !clearOK("[::1]:1") || !clearOK("localhost:1") || clearOK("10.0.0.1:1") {
		t.Fatal("clearOK")
	}
}
