package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// H7: a witness quorum at or below half is accepted, not refused. A whole auditor bundle of a fleet with two
// witnesses and a quorum of one verifies with exit 0; the report names the warning quorum_below_majority on every
// checkpoint, states k and n, and says that a split view is possible. The same bundle of the demo fleet (one
// witness, quorum one) carries neither.
func TestQuorumAtHalfIsAcceptedWithWarning(t *testing.T) {
	verify := func(o vecgen.DemoOpts) string {
		t.Helper()
		dir := t.TempDir()
		for name, b := range vecgen.DemoBundleWith(o) {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		var out, errOut bytes.Buffer
		if code := run([]string{"bundle", "-genesis", vecgen.DemoGenesisWith(o), dir}, &out, &errOut); code != 0 {
			t.Fatalf("exit %d\n%s%s", code, out.String(), errOut.String())
		}
		return out.String()
	}
	half := verify(vecgen.DemoOpts{HalfQuorum: true})
	for _, want := range []string{"cosigned 1 of 2, quorum 1  warning: quorum_below_majority",
		"witness quorum 1 of 2 is not a strict majority: two disjoint witness sets could each have cosigned a " +
			"different history"} {
		if !strings.Contains(half, want) {
			t.Fatalf("the report lacks %q:\n%s", want, half)
		}
	}
	checkpoints := 0
	for _, line := range strings.Split(half, "\n") {
		if strings.Contains(line, ", quorum ") {
			checkpoints++
			if !strings.Contains(line, "warning: quorum_below_majority") {
				t.Fatalf("a checkpoint without the warning: %s", line)
			}
		}
	}
	if checkpoints < 2 {
		t.Fatalf("%d checkpoints in the report", checkpoints)
	}
	if !strings.HasPrefix(half, "accept") && !strings.Contains(strings.SplitN(half, "\n", 3)[0], "accept") {
		t.Fatalf("not an accept verdict:\n%s", half)
	}
	if plain := verify(vecgen.DemoOpts{}); strings.Contains(plain, "quorum_below_majority") ||
		strings.Contains(plain, "strict majority") {
		t.Fatalf("the demo fleet (1 of 1) carries the warning:\n%s", plain)
	}
}
