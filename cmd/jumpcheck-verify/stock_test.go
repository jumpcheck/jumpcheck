package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// Q2: the auditor bundle's hashes and signatures verify with sha256sum and ssh-keygen alone, no jumpcheck code in the
// check and no controller. The only step outside the two tools is listing the root keys of the first manifest as an
// allowed-signers file, which demo/README.md does with one line of Python. Both tools also refuse a changed file.
func TestDemoBundleWithStockTools(t *testing.T) {
	for _, tool := range []string{"sha256sum", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()
	for p, b := range vecgen.DemoBundle() {
		f := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(stdin []byte, name string, args ...string) (string, error) {
		c := exec.Command(name, args...)
		c.Dir = dir
		if stdin != nil {
			c.Stdin = bytes.NewReader(stdin)
		}
		out, err := c.CombinedOutput()
		return string(out), err
	}
	for _, sums := range []string{"SHA256SUMS", "release/SHA256SUMS"} {
		if out, err := run(nil, "sha256sum", "-c", "--quiet", sums); err != nil {
			t.Fatalf("sha256sum -c %s: %v\n%s", sums, err, out)
		}
	}
	var first struct {
		Root struct {
			Keys []string `json:"keys"`
		} `json:"root"`
	}
	m1, err := os.ReadFile(filepath.Join(dir, "manifests", "0001.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(m1, &first); err != nil || len(first.Root.Keys) == 0 {
		t.Fatalf("root keys of the first manifest: %v", err)
	}
	var roots strings.Builder
	for _, k := range first.Root.Keys {
		roots.WriteString(`root namespaces="jumpcheck-manifest-v1" ` + k + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "roots"), []byte(roots.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	verify := func(manifest []byte, sig string) (string, error) {
		return run(manifest, "ssh-keygen", "-Y", "verify", "-f", "roots", "-I", "root", "-n", "jumpcheck-manifest-v1",
			"-s", sig)
	}
	for _, m := range []string{"manifests/0001.json", "manifests/0002.json"} {
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(m)))
		if err != nil {
			t.Fatal(err)
		}
		for _, sig := range []string{m + ".sig", m + ".sig.2"} {
			if out, err := verify(body, sig); err != nil {
				t.Errorf("ssh-keygen -Y verify %s: %v\n%s", sig, err, out)
			}
			changed := bytes.Replace(body, []byte(`"v":1`), []byte(`"v":2`), 1)
			if bytes.Equal(changed, body) {
				t.Fatalf("%s: nothing to change", m)
			}
			if out, err := verify(changed, sig); err == nil {
				t.Errorf("ssh-keygen accepted a changed %s under %s:\n%s", m, sig, out)
			}
		}
	}
	// a file changed after the sums were written
	leaf := filepath.Join(dir, "logs", "node-3", "leaves", "1.json")
	b, err := os.ReadFile(leaf)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	if err := os.WriteFile(leaf, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(nil, "sha256sum", "-c", "--quiet", "SHA256SUMS"); err == nil ||
		!strings.Contains(out, "logs/node-3/leaves/1.json") {
		t.Errorf("sha256sum did not name the changed leaf: %v\n%s", err, out)
	}
}
