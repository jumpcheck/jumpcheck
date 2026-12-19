package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

const assembleUsage = "usage: jumpcheck-verify assemble -genesis sha256:<hex> -fleet <fleet id> -request <request id> " +
	"-key ANSWER_KEY -out DIR EXPORT.json"

// runAssemble is the reader's tool of SPEC-formats 10.7.2: it opens the opener's sealed part with the read's answer
// key, merges it with the controller's part (the body of GET reads/{id}/export), writes the bundle to a new
// directory and verifies it. A file in the wrong part, or in both, is refused by name before anything is written.
func runAssemble(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("assemble", flag.ContinueOnError)
	fs.SetOutput(errOut)
	genesis := fs.String("genesis", "", "the genesis digest pinned out of band")
	fleet := fs.String("fleet", "", "the fleet id")
	request := fs.String("request", "", "the export's request id")
	keyFile := fs.String("key", "", "the read's answer key: base64 of the 32-byte X25519 private key")
	dir := fs.String("out", "", "a directory to create for the bundle")
	if fs.Parse(args) != nil || fs.NArg() != 1 || *genesis == "" || *fleet == "" || *request == "" || *keyFile == "" ||
		*dir == "" {
		fmt.Fprintln(errOut, assembleUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(errOut, "jumpcheck-verify assemble:", err)
		return 2
	}
	kb, err := os.ReadFile(*keyFile)
	if err != nil {
		return fail(err)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(kb)))
	if err != nil || len(raw) != 32 {
		return fail(errors.New("the answer key is not base64 of 32 bytes"))
	}
	priv, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(raw)
	if err != nil {
		return fail(err)
	}
	body, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return fail(err)
	}
	var resp struct {
		Answer []byte            `json:"answer"`
		Files  map[string][]byte `json:"files"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Answer == nil {
		return fail(errors.New("EXPORT.json is not the body of GET reads/{request_id}/export"))
	}
	stmt, ans, err := objects.OpenAnswer(priv, *fleet, *request, resp.Answer)
	if err != nil {
		return fail(fmt.Errorf("the sealed answer does not open with this key for this fleet and request: %w", err))
	}
	var head struct {
		ExportID string `json:"export_id"`
	}
	_ = json.Unmarshal(ans, &head)
	files, err := objects.AssembleExport(*fleet, head.ExportID, ans, stmt, resp.Files)
	if err != nil {
		fmt.Fprintln(out, "refused:", err)
		return 1
	}
	if err := os.Mkdir(*dir, 0o755); err != nil {
		return fail(fmt.Errorf("the output directory must not exist yet: %w", err))
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		dst := filepath.Join(*dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(dst, files[p], 0o644); err != nil {
			return fail(err)
		}
	}
	fmt.Fprintf(out, "wrote %d files to %s\n", len(paths), *dir)
	return run([]string{"bundle", "-genesis", *genesis, *dir}, out, errOut)
}
