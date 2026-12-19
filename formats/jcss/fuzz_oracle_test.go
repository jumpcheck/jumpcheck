package jcss

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// vectorInputs returns the decoded inputs of the committed vectors of one object (section 17.1: every vector input
// seeds the fuzz corpora). Large inputs are skipped to keep the fuzzer fast.
func vectorInputs(t testing.TB, object string) [][]byte {
	files, _ := filepath.Glob(filepath.Join("..", "..", "spec", "vectors", object, "*", "*.json"))
	var out [][]byte
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Input string `json:"input"`
		}
		if json.Unmarshal(raw, &v) != nil || v.Input == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(v.Input)
		if err == nil && len(b) <= 65536 {
			out = append(out, b)
		}
	}
	return out
}

// noDuplicateKeys walks data with encoding/json's tokenizer and reports a member name seen twice in one object.
func noDuplicateKeys(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	var stack []map[string]bool
	var expectKey []bool
	for {
		tok, err := d.Token()
		if err != nil {
			return true
		}
		switch x := tok.(type) {
		case json.Delim:
			switch x {
			case '{':
				stack = append(stack, map[string]bool{})
				expectKey = append(expectKey, true)
				continue
			case '[':
				stack = append(stack, nil)
				expectKey = append(expectKey, false)
				continue
			case '}', ']':
				stack, expectKey = stack[:len(stack)-1], expectKey[:len(expectKey)-1]
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1] != nil && expectKey[n-1] {
				if stack[n-1][x] {
					return false
				}
				stack[n-1][x] = true
				expectKey[n-1] = false
				continue
			}
		}
		if n := len(stack); n > 0 && stack[n-1] != nil {
			expectKey[n-1] = true
		}
	}
}

// FuzzParseOracle: every refusal offset lies inside the input; whatever is accepted is valid JSON to an independent
// parser (encoding/json), has no duplicate member, and parses to the same verdict a second time.
func FuzzParseOracle(f *testing.F) {
	for _, in := range vectorInputs(f, "encoding") {
		f.Add(in)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Parse(data, Options{})
		if err != nil {
			if e, ok := err.(*reason.Error); ok && (e.Offset < -1 || e.Offset > len(data)) {
				t.Fatalf("offset %d outside input of %d bytes: %q", e.Offset, len(data), data)
			}
			return
		}
		if !json.Valid(data) {
			t.Fatalf("accepted input that encoding/json refuses: %q", data)
		}
		if !noDuplicateKeys(data) {
			t.Fatalf("accepted a duplicate member: %q", data)
		}
		if _, err := Parse(append([]byte(nil), data...), Options{}); err != nil {
			t.Fatalf("second parse refused: %v", err)
		}
		_ = v
	})
}

// FuzzDecodeB64: whatever is accepted is the canonical padded encoding of what it decodes to, within the cap.
func FuzzDecodeB64(f *testing.F) {
	for _, s := range []string{"", "QQ==", "QR==", "QQ", "Q===", "QQ-_", "QUJD", "QUJDRA==", "QQ==QQ=="} {
		f.Add(s, 8)
	}
	f.Fuzz(func(t *testing.T, s string, max int) {
		if max < 0 || max > 4096 {
			return
		}
		out, err := DecodeB64(s, max)
		if err != nil {
			return
		}
		if len(out) > max {
			t.Fatalf("decoded %d bytes over cap %d", len(out), max)
		}
		if base64.StdEncoding.EncodeToString(out) != s {
			t.Fatalf("accepted non-canonical %q", s)
		}
	})
}
