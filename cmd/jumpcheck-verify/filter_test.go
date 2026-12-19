package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// writeBundle writes a bundle's files under a new directory and returns it.
func writeBundle(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for p, b := range files {
		f := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// V4: a bundle filtered to alice verifies; her records are opened, the node event that belongs to no session stays
// sealed, every leaf is still under its checkpoint, and the verdict says what a filtered bundle does not show.
func TestFilteredBundle(t *testing.T) {
	g := vecgen.DemoGenesis()
	rep, err := objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundleWith(vecgen.DemoOpts{Filter: "alice"})), g)
	if err != nil {
		t.Fatalf("filtered demo refused: %v", err)
	}
	if rep.Filter != "alice" || rep.FilterOpened != 10 || rep.FilterLeaves != 14 {
		t.Errorf("filter %q: %d of %d opened, want alice: 10 of 14", rep.Filter, rep.FilterOpened, rep.FilterLeaves)
	}
	if len(rep.Accesses) != 2 || rep.Accesses[0].Principal != "alice" {
		t.Errorf("accesses: %+v", rep.Accesses)
	}
	for _, c := range []struct {
		name string
		o    vecgen.DemoOpts
		want string
		step int
	}{
		{"the key of a record of no session disclosed", vecgen.DemoOpts{Filter: "alice", FilterLeak: true},
			reason.AuditorBundleInvalid, 5},
		{"filtered to a principal whose records are not the opened ones", vecgen.DemoOpts{Filter: "carol"},
			reason.AuditorBundleInvalid, 5},
		// v1 has no federated filter: the bundle carries no acceptance to tie a partner CA to its label.
		{"filtered to a federated principal", vecgen.DemoOpts{Filter: "partner-b/alice"},
			reason.AuditorBundleInvalid, 1},
	} {
		_, err := objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundleWith(c.o)), g)
		var ae *objects.AuditError
		if err == nil || err.Error() != c.want || !errors.As(err, &ae) || ae.Step != c.step {
			t.Errorf("%s: got %v, want %s at step %d", c.name, err, c.want, c.step)
		}
	}
	// The reader receipted the export request without the filter: the release does not cover this bundle.
	stmt, err := jcss.Parse(vecgen.DemoBundleWith(vecgen.DemoOpts{Filter: "alice"})["statement.json"], jcss.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ex, _ := stmt.Get("export_id")
	lg, _ := stmt.Get("logs")
	unfiltered, err := jcss.Encode(jcss.Obj{"export_id": ex.Str, "logs": lg.Any()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundleWith(vecgen.DemoOpts{Filter: "alice", QueryOf: unfiltered})), g)
	var ae *objects.AuditError
	if err == nil || err.Error() != reason.ExportMismatch || !errors.As(err, &ae) || ae.Step != 6 {
		t.Errorf("filter not receipted: got %v, want export_mismatch at step 6", err)
	}
	// The command line states the filter and its limit.
	var out, errOut bytes.Buffer
	dir := writeBundle(t, vecgen.DemoBundleWith(vecgen.DemoOpts{Filter: "alice"}))
	if code := run([]string{"bundle", "-genesis", g, dir}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s%s", code, out.String(), errOut.String())
	}
	if s := out.String(); !strings.Contains(s, "filtered to principal alice: 10 of 14 leaves opened, the others present sealed") ||
		!strings.Contains(s, objects.FilterNote) {
		t.Errorf("verdict:\n%s", s)
	}
}

// Draft 8 J3: the statement says how many records were withheld and the newest cosigned sizes; a newest size below
// the exported one, or a list that does not follow the statement's logs, is refused.
func TestStatementWithheldAndNewest(t *testing.T) {
	g := vecgen.DemoGenesis()
	newest := func(ctl, n1, n3 int) []any {
		return []any{vecgen.Obj{"log": "ctl", "size": ctl}, vecgen.Obj{"log": "node-1", "size": n1},
			vecgen.Obj{"log": "node-3", "size": n3}}
	}
	// Filtered to alice, one record is sealed (a node_event); stating it withheld is within that (RT-5).
	rep, err := objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundleWith(vecgen.DemoOpts{Filter: "alice",
		Statement: vecgen.Obj{"withheld": 1, "newest": newest(3, 10, 5)}})), g)
	if err != nil {
		var ae *objects.AuditError
		errors.As(err, &ae)
		t.Fatalf("refused: %v at %d %s", err, ae.Step, ae.Path)
	}
	var b bytes.Buffer
	render(&b, rep)
	s := b.String()
	if rep.Withheld != 1 || !strings.Contains(s, "withheld: 1 record sealed on purpose") ||
		!strings.Contains(s, "log node-1 exported to size 6; its producer had a newer cosigned size 10") ||
		strings.Contains(s, "log node-3 exported") {
		t.Errorf("verdict:\n%s", s)
	}
	// A whole bundle that claims withheld records it does not have sealed, or more than a filtered one has sealed.
	for name, o := range map[string]vecgen.DemoOpts{
		"whole bundle, withheld 2 of 0 sealed":    {Statement: vecgen.Obj{"withheld": 2}},
		"filtered bundle, withheld 2 of 1 sealed": {Filter: "alice", Statement: vecgen.Obj{"withheld": 2}},
	} {
		_, err := objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundleWith(o)), g)
		var ae *objects.AuditError
		if err == nil || err.Error() != reason.AuditorBundleInvalid || !errors.As(err, &ae) || ae.Step != 5 {
			t.Errorf("%s: %v, want auditor_bundle_invalid at step 5", name, err)
		}
	}
	for name, n := range map[string][]any{
		"newest below the exported size": newest(3, 4, 5),
		"newest misses a log":            newest(3, 5, 5)[:2],
	} {
		_, err := objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundleWith(vecgen.DemoOpts{
			Statement: vecgen.Obj{"newest": n}})), g)
		var ae *objects.AuditError
		if err == nil || err.Error() != reason.AuditorBundleInvalid || !errors.As(err, &ae) || ae.Step != 1 {
			t.Errorf("%s: %v, want auditor_bundle_invalid at step 1", name, err)
		}
	}
}
