package main

import (
	"errors"
	"sort"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// FuzzAuditorBundle replaces one file of the demo bundle with fuzzed bytes, fixes the sums (resum, main_test.go)
// and verifies: the verifier reads bundles from strangers, so it must never panic and every refusal must be located
// (JF-11). Each run verifies a whole bundle, so it is slow (about 100 runs a second on a developer machine at the start).
func FuzzAuditorBundle(f *testing.F) {
	base := vecgen.DemoBundle()
	g := vecgen.DemoGenesis()
	var paths []string
	for p := range base {
		if p != "SHA256SUMS" && p != "release/SHA256SUMS" {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for i, p := range paths {
		f.Add(uint16(i), base[p])
	}
	f.Fuzz(func(t *testing.T, which uint16, data []byte) {
		files := make(map[string][]byte, len(base))
		for p, b := range base {
			files[p] = b
		}
		files[paths[int(which)%len(paths)]] = data
		resum(files)
		_, err := objects.VerifyAuditorBundle(mapFS(files), g)
		var ae *objects.AuditError
		if err != nil && !errors.As(err, &ae) {
			t.Fatalf("refusal without a step or file: %v", err)
		}
	})
}
