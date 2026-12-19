package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// exportParts splits the demo bundle into what a reader receives from GET reads/{id}/export: the opener's sealed
// part (statement and log files, with the answer statement) and the controller's part.
func exportParts(t *testing.T, mod func(part map[string][]byte)) (dir, key, body string) {
	t.Helper()
	files := vecgen.DemoBundle()
	var st struct {
		Fleet    string `json:"fleet"`
		ExportID string `json:"export_id"`
	}
	_ = json.Unmarshal(files["statement.json"], &st)
	sealed, part := map[string][]byte{}, map[string][]byte{}
	for p, b := range files {
		switch {
		case objects.ExportFilePath(p):
			sealed[p] = b
		case p != "SHA256SUMS" && p != "release/SHA256SUMS" && p != "release/answer.json":
			part[p] = b
		}
	}
	if mod != nil {
		mod(part)
	}
	ans, err := objects.EncodeExportFiles(st.Fleet, st.ExportID, sealed)
	if err != nil {
		t.Fatal(err)
	}
	k, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	const id = "0123456789abcdef0123456789abcdef"
	box, err := objects.SealAnswer(k.PublicKey().Bytes(), st.Fleet, id, files["release/answer.json"], ans)
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	kb, _ := k.Bytes()
	key, body = filepath.Join(dir, "answer.key"), filepath.Join(dir, "export.json")
	_ = os.WriteFile(key, []byte(base64.StdEncoding.EncodeToString(kb)+"\n"), 0o600)
	jb, _ := json.Marshal(map[string]any{"answer": box, "files": part})
	_ = os.WriteFile(body, jb, 0o600)
	return dir, key, body
}

func TestAssemble(t *testing.T) {
	var st struct {
		Fleet string `json:"fleet"`
	}
	_ = json.Unmarshal(vecgen.DemoBundle()["statement.json"], &st)
	args := func(dir, key, body string) []string {
		return []string{"assemble", "-genesis", vecgen.DemoGenesis(), "-fleet", st.Fleet,
			"-request", "0123456789abcdef0123456789abcdef", "-key", key, "-out", filepath.Join(dir, "bundle"), body}
	}
	var out, errOut bytes.Buffer
	dir, key, body := exportParts(t, nil)
	if code := run(args(dir, key, body), &out, &errOut); code != 0 || !strings.Contains(out.String(), "verified") {
		t.Fatalf("exit %d:\n%s%s", code, out.String(), errOut.String())
	}
	// A log file in the controller's part is refused by name, and nothing is written.
	out.Reset()
	dir, key, body = exportParts(t, func(p map[string][]byte) { p["logs/node-1/keys/0.key"] = []byte("AAAA\n") })
	code := run(args(dir, key, body), &out, &errOut)
	if _, err := os.Stat(filepath.Join(dir, "bundle")); code != 1 || err == nil ||
		!strings.Contains(out.String(), "logs/node-1/keys/0.key") {
		t.Fatalf("misplaced file: exit %d:\n%s", code, out.String())
	}
}
