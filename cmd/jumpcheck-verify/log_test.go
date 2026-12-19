package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
)

// O4, L9: `jumpcheck-verify log` accepts a node's log directory with the log_vkey alone, and after one byte is
// flipped mid-file it refuses and names the first bad line; a deleted segment is named by its indices.
func TestLogCommand(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ak, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	const fleet = "cea2865eea286e6d9e303a7064fcfde0"
	origin := "logs.a.example/jumpcheck/" + fleet + "/node-3"
	dir := t.TempDir()
	st := nodelog.State{BundleSerial: 1, BundleDigest: objects.Digest([]byte("b")), ManifestSerial: 2, TopologySerial: 1}
	l, err := nodelog.Open(nodelog.Config{Dir: dir, Fleet: fleet, Node: "node-3", Origin: origin, LogKey: priv,
		Audit: ak.PublicKey(), State: func() nodelog.State { return st }})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		rec, _ := jcss.Encode(jcss.Obj{"v": 1, "kind": "node_event", "t": int64(1790000000 + i), "event": "start",
			"detail": jcss.Obj{}})
		if _, err := l.Append(rec, nodelog.Opts{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	l.Close()
	vkey := nodelog.Vkey(origin, pub)
	check := func(code int, want ...string) {
		t.Helper()
		var out, errOut bytes.Buffer
		if got := run([]string{"log", "-vkey", vkey, dir}, &out, &errOut); got != code {
			t.Fatalf("exit %d, want %d\n%s%s", got, code, out.String(), errOut.String())
		}
		for _, w := range want {
			if !strings.Contains(out.String(), w) {
				t.Fatalf("output lacks %q:\n%s", w, out.String())
			}
		}
	}
	check(0, "accept\n", "leaves: 10 on disk, 10 under 1 checkpoint")

	path := filepath.Join(dir, "leaves.jsonl")
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(whole, []byte("\n")), []byte("\n"))
	flipped := bytes.Clone(whole)
	at := bytes.Index(flipped, lines[5]) + bytes.Index(lines[5], []byte(`"ct":"`)) + 20 // inside line 6
	flipped[at] ^= 1
	if err := os.WriteFile(path, flipped, 0o600); err != nil {
		t.Fatal(err)
	}
	check(1, "refuse leaf_changed\n", "line 6: leaf_changed: line 6 (leaf 5) was changed")

	cut := append(bytes.Join(append(append([][]byte{}, lines[:2]...), lines[4:]...), []byte("\n")), '\n')
	if err := os.WriteFile(path, cut, 0o600); err != nil {
		t.Fatal(err)
	}
	check(1, "refuse leaf_missing\n", "leaves 2 to 3 are missing")

	var out, errOut bytes.Buffer
	if run([]string{"log", "-vkey", "not-a-vkey", dir}, &out, &errOut) != 2 {
		t.Fatal("a malformed -vkey: want exit 2")
	}
}
