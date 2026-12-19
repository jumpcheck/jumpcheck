package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// TestLibraryAgreesWithVectors runs the format library over every vector it can judge; a difference is either a
// library bug or a generator bug, and both block the push.
func TestLibraryAgreesWithVectors(t *testing.T) {
	var out bytes.Buffer
	if n := run("../../spec/vectors", &out); n > 0 {
		t.Fatalf("%d vectors differ:\n%s", n, out.String())
	}
}

// TestStepAuditLocked is the step audit's guard: every refusing vector must still be refused where it was when the
// lock was reviewed. A vector edit that also breaks an earlier step keeps its code but moves its origin. On a
// change, run `go run ./cmd/vecharness -origins spec/vector-origins.txt` and review the diff line by line.
func TestStepAuditLocked(t *testing.T) {
	reason.Trace = true
	defer func() { reason.Trace = false }()
	origins = map[string]string{}
	var out bytes.Buffer
	if n := run("../../spec/vectors", &out); n > 0 {
		t.Fatalf("%d vectors differ", n)
	}
	want, err := os.ReadFile("../../spec/vector-origins.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := originsFile()
	if !bytes.Equal(got, want) {
		wl, gl := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
		seen := map[string]bool{}
		for _, l := range wl {
			seen[l] = true
		}
		var moved []string
		for _, l := range gl {
			if !seen[l] {
				moved = append(moved, l)
			}
		}
		t.Fatalf("step audit lock differs (%d new or moved lines, first: %q); regenerate and review", len(moved), moved[0])
	}
}
