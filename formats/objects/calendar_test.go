package objects_test

import (
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

func TestCalendarListsEveryExpiry(t *testing.T) {
	fsys := os.DirFS("../../demo/auditor-bundle")
	ds, err := objects.Calendar(fsys, vecgen.DemoGenesis(), 0, []int{60, 30, 7})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for i, d := range ds {
		seen[d.What]++
		if i > 0 && ds[i-1].At > d.At {
			t.Fatalf("not in date order at %d: %v", i, d)
		}
		if d.At == 0 || d.Effect == "" || d.Who == "" || d.Name == "" {
			t.Fatalf("incomplete entry: %+v", d)
		}
		t.Logf("%d %-11s %-40s %v", d.At, d.What, d.Name, d.Nodes)
	}
	for _, w := range []string{"manifest", "topology", "bundle", "bundle_warn"} {
		if seen[w] == 0 {
			t.Errorf("no %s entry", w)
		}
	}
	if seen["bundle"] != 2 { // demo bundles for node-1 and node-3
		t.Errorf("bundles: %d", seen["bundle"])
	}
	// levels against a time: everything expired far in the future, nothing flagged long before
	late, _ := objects.Calendar(fsys, vecgen.DemoGenesis(), 1<<40, []int{60, 30, 7})
	for _, d := range late {
		if d.Level != "expired" {
			t.Fatalf("at the far future %s is %q", d.Name, d.Level)
		}
	}
	first := ds[0]
	at, _ := objects.Calendar(fsys, vecgen.DemoGenesis(), first.At-10*86400, []int{60, 30, 7})
	if at[0].Level != "30d" {
		t.Fatalf("ten days ahead of %s: level %q, want 30d", at[0].Name, at[0].Level)
	}
}

func TestCalendarRefusesAnotherGenesisAndTampering(t *testing.T) {
	fsys := os.DirFS("../../demo/auditor-bundle")
	other := "sha256:" + strings.Repeat("0", 64)
	_, err := objects.Calendar(fsys, other, 0, nil)
	if err == nil || !strings.Contains(err.Error(), reason.GenesisMismatch) {
		t.Fatalf("other genesis: %v", err)
	}
	m := fstest.MapFS{}
	if err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !(strings.HasPrefix(p, "manifests/") || strings.HasPrefix(p, "topologies/") ||
			strings.HasPrefix(p, "bundles/")) {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		m[p] = &fstest.MapFile{Data: b}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := objects.Calendar(m, vecgen.DemoGenesis(), 0, nil); err != nil {
		t.Fatalf("subset: %v", err)
	}
	b := append([]byte(nil), m["bundles/node-1/1.json"].Data...)
	for i := len(b) / 2; i < len(b); i++ { // flip a byte inside the bundle payload
		if b[i] >= 'a' && b[i] <= 'y' {
			b[i]++
			break
		}
	}
	m["bundles/node-1/1.json"] = &fstest.MapFile{Data: b}
	if _, err := objects.Calendar(m, vecgen.DemoGenesis(), 0, nil); err == nil {
		t.Fatal("tampered bundle accepted")
	}
}

func TestCalendarCoversFederation(t *testing.T) {
	m := fstest.MapFS{}
	for p, b := range vecgen.CalendarFleet() {
		m[p] = &fstest.MapFile{Data: b}
	}
	now := vecgen.CalendarNow()
	ds, err := objects.Calendar(m, vecgen.DemoGenesis(), now, []int{60, 30, 7})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]objects.Due{}
	for _, d := range ds {
		got[d.What+" "+d.Name] = d
	}
	want := map[string]struct {
		days  int64
		level string
	}{
		"acceptance acceptance of partner-b":   {60, "60d"},
		"holder holder partner-b/bob (native)": {200, ""},
	}
	for k, w := range want {
		d, ok := got[k]
		if !ok {
			t.Fatalf("missing %q in %v", k, keys(got))
		}
		if d.At != now+w.days*86400 || d.Level != w.level {
			t.Errorf("%s: at %d level %q, want %d %q", k, d.At, d.Level, now+w.days*86400, w.level)
		}
	}
	var ca *objects.Due
	for _, d := range ds {
		if d.What == "peer_ca" {
			d := d
			ca = &d
		}
	}
	if ca == nil || ca.At != now+30*86400 || ca.Level != "30d" || !strings.Contains(ca.Who, "partner-b") {
		t.Fatalf("peer CA entry: %+v", ca)
	}
	if b := got["bundle bundle of node-1 (serial 2)"]; b.At == 0 {
		t.Fatalf("node-1's newest bundle (serial 2) not used: %v", keys(got))
	}
	if _, old := got["bundle bundle of node-1 (serial 1)"]; old {
		t.Fatal("a superseded bundle is listed")
	}
}

func keys(m map[string]objects.Due) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
