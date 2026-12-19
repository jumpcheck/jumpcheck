package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// resum rewrites SHA256SUMS so a tampered file passes step 1 and the later steps are what refuse it.
func resum(files map[string][]byte) {
	var paths []string
	for p := range files {
		if p != "SHA256SUMS" && p != "README.md" && !strings.HasPrefix(p, "release/") {
			paths = append(paths, p)
		}
	}
	files["SHA256SUMS"] = sumLines(files, paths)
	var rel []string
	for p := range files {
		if strings.HasPrefix(p, "release/") && p != "release/SHA256SUMS" {
			rel = append(rel, p)
		}
	}
	if len(rel) > 0 {
		files["release/SHA256SUMS"] = sumLines(files, rel)
	}
}

func sumLines(files map[string][]byte, paths []string) []byte {
	sort.Strings(paths)
	var b strings.Builder
	for _, p := range paths {
		h := sha256.Sum256(files[p])
		b.WriteString(hex.EncodeToString(h[:]) + "  " + p + "\n")
	}
	return []byte(b.String())
}

func mapFS(files map[string][]byte) fstest.MapFS {
	m := fstest.MapFS{}
	for p, b := range files {
		m[p] = &fstest.MapFile{Data: b}
	}
	return m
}

func TestDemoCommittedMatchesGenerator(t *testing.T) {
	files := vecgen.DemoBundle()
	dir := filepath.Join("..", "..", "demo", "auditor-bundle")
	n := 0
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		rel, _ := filepath.Rel(dir, p)
		got, _ := os.ReadFile(p)
		if !bytes.Equal(got, files[filepath.ToSlash(rel)]) {
			t.Errorf("%s differs from the generator (run go run ./cmd/vecgen -demo demo/auditor-bundle)", rel)
		}
		return nil
	})
	if err != nil || n != len(files) {
		t.Fatalf("committed demo has %d files, generator %d (%v)", n, len(files), err)
	}
}

func TestDemoBundle(t *testing.T) {
	g := vecgen.DemoGenesis()
	rep, err := objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundle()), g)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Accesses) != 2 || len(rep.Accesses[0].Approvers) != 2 || rep.Accesses[0].ChangeRef != "CHG-4411" {
		t.Fatalf("ledger: %+v", rep.Accesses)
	}
	cases := []struct {
		name string
		mod  func(map[string][]byte)
		pin  string
		want string
	}{
		{"wrong pin", nil, "sha256:" + strings.Repeat("0", 64), reason.GenesisMismatch},
		{"file changed, sums stale", func(f map[string][]byte) { f["logs/ctl/leaves/1.json"] = append(f["logs/ctl/leaves/1.json"], ' ') }, g, reason.AuditorBundleInvalid},
		{"unlisted file", func(f map[string][]byte) { f["notes.txt"] = []byte("x") }, g, reason.AuditorBundleInvalid},
		{"leaf dropped from the middle", func(f map[string][]byte) {
			f["logs/node-3/leaves/2.json"] = f["logs/node-3/leaves/3.json"]
			resum(f)
		}, g, reason.InclusionInvalid},
		{"leaf key of another leaf", func(f map[string][]byte) {
			f["logs/node-1/keys/1.key"] = f["logs/node-1/keys/2.key"]
			resum(f)
		}, g, reason.LeafInvalid},
		{"consistency proof missing", func(f map[string][]byte) {
			delete(f, "logs/node-1/consistency/3-5.txt")
			resum(f)
		}, g, reason.AuditorBundleInvalid},
		{"bundle in force replaced", func(f map[string][]byte) {
			f["bundles/node-3/1.json"] = f["bundles/node-1/1.json"]
			resum(f)
		}, g, reason.AuditorBundleInvalid},
		{"manifest signature dropped", func(f map[string][]byte) {
			delete(f, "manifests/0002.json.sig.2")
			resum(f)
		}, g, reason.SigThreshold},
		{"content changed after the release (sums redone)", func(f map[string][]byte) {
			delete(f, "logs/node-1/keys/1.key") // stated as withheld, so step 5 passes and the release catches it
			f["statement.json"] = bytes.Replace(f["statement.json"], []byte(`"withheld":0`), []byte(`"withheld":1`), 1)
			resum(f)
		}, g, reason.ExportMismatch},
		{"key dropped, withheld unchanged", func(f map[string][]byte) { // red team RT-5: a record hidden as absent
			delete(f, "logs/node-1/keys/1.key")
			resum(f)
		}, g, reason.AuditorBundleInvalid},
		{"release receipt swapped", func(f map[string][]byte) {
			f["release/receipt.json"] = append([]byte(nil), f["readers/erin.json"]...)
			resum(f)
		}, g, reason.ExportMismatch},
		{"release missing", func(f map[string][]byte) {
			for p := range f {
				if strings.HasPrefix(p, "release/") {
					delete(f, p)
				}
			}
		}, g, reason.AuditorBundleInvalid},
		{"manifest serial spelled twice", func(f map[string][]byte) { // red team RT-4: 00001.json beside 0001.json
			f["manifests/00001.json"] = f["manifests/0001.json"]
			resum(f)
		}, g, reason.AuditorBundleInvalid},
		{"release read key missing", func(f map[string][]byte) { // other release leaves may ship sealed; this read may not
			delete(f, "release/ctl/keys/3.key")
			resum(f)
		}, g, reason.ExportMismatch},
		{"release file not listed", func(f map[string][]byte) {
			f["release/extra.txt"] = []byte("x")
		}, g, reason.AuditorBundleInvalid},
	}
	// Where each refusal is located (section 17.6), in the CLI's words.
	located := map[string]string{
		"wrong pin":                                       "step 2 of 6 (genesis and chains), file manifests/0001.json",
		"file changed, sums stale":                        "step 1 of 6 (files), file logs/ctl/leaves/1.json",
		"unlisted file":                                   "step 1 of 6 (files), file notes.txt",
		"leaf dropped from the middle":                    "step 3 of 6 (checkpoints), file logs/node-3/leaves, log node-3",
		"leaf key of another leaf":                        "step 5 of 6 (leaf keys), file logs/node-1/leaves/1.json, log node-1, record 1",
		"consistency proof missing":                       "step 3 of 6 (checkpoints), file logs/node-1/consistency/3-5.txt, log node-1",
		"bundle in force replaced":                        "step 4 of 6 (records), file bundles/node-3, log node-3",
		"manifest signature dropped":                      "step 2 of 6 (genesis and chains), file manifests/0002.json",
		"release missing":                                 "step 6 of 6 (release), file release/, log ctl",
		"release file not listed":                         "step 6 of 6 (release), file release/, log ctl",
		"release receipt swapped":                         "step 6 of 6 (release), file release/, log ctl",
		"manifest serial spelled twice":                   "step 2 of 6 (genesis and chains), file manifests/",
		"release read key missing":                        "step 6 of 6 (release), file release/, log ctl",
		"content changed after the release (sums redone)": "step 6 of 6 (release), file release/, log ctl",
		"key dropped, withheld unchanged":                 "step 5 of 6 (leaf keys), file statement.json",
	}
	var steps []int
	for _, c := range cases {
		f := vecgen.DemoBundle()
		if c.mod != nil {
			c.mod(f)
		}
		steps = steps[:0]
		_, err := objects.VerifyAuditorBundleWith(mapFS(f), c.pin, objects.AuditOptions{Progress: func(e objects.AuditEvent) {
			if e.Passed {
				steps = append(steps, e.Step)
			}
		}})
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: got %v, want %s", c.name, err, c.want)
			continue
		}
		var ae *objects.AuditError
		if !errors.As(err, &ae) {
			t.Errorf("%s: not located", c.name)
			continue
		}
		if got := where(ae.Located); got != located[c.name] {
			t.Errorf("%s: located %q, want %q", c.name, got, located[c.name])
		}
		for i, s := range steps { // the steps before the refusal passed, in order
			if s != i+1 || s >= ae.Step && !(ae.Step == 5 && s == 4) {
				t.Errorf("%s: passed steps %v before a refusal at step %d", c.name, steps, ae.Step)
				break
			}
		}
	}
	// S5: the receipt comes first, covers the export request, and the opener's answer statement covers the bundle.
	for _, c := range []struct {
		name string
		o    vecgen.DemoOpts
		want string
	}{
		{"receipt logged after the bundle was made", vecgen.DemoOpts{ReadAfter: true}, reason.ExportMismatch},
		{"receipt over other bytes than the export request", vecgen.DemoOpts{QueryOf: []byte("SHA256SUMS")}, reason.ExportMismatch},
		{"answer statement missing", vecgen.DemoOpts{NoAnswer: true}, reason.ExportMismatch},
		{"answer statement over other bytes", vecgen.DemoOpts{AnswerOf: []byte("other")}, reason.AnswerMismatch},
		{"answer statement after the release window", vecgen.DemoOpts{AnswerLater: true}, reason.ExportMismatch},
	} {
		_, err := objects.VerifyAuditorBundle(mapFS(vecgen.DemoBundleWith(c.o)), g)
		var ae *objects.AuditError
		if err == nil || err.Error() != c.want || !errors.As(err, &ae) || ae.Step != 6 {
			t.Errorf("%s: got %v, want %s at step 6", c.name, err, c.want)
		}
	}
	if rep.ReleaseAnswer != "opn" {
		t.Errorf("release answered by %q, want opn", rep.ReleaseAnswer)
	}
	steps = steps[:0]
	if _, err := objects.VerifyAuditorBundleWith(mapFS(vecgen.DemoBundle()), g, objects.AuditOptions{Progress: func(e objects.AuditEvent) {
		if e.Passed {
			steps = append(steps, e.Step)
		}
	}}); err != nil || fmt.Sprint(steps) != "[1 2 3 4 5 6]" {
		t.Errorf("accepted demo: passed steps %v, err %v", steps, err)
	}
	if rep.Release == "" || rep.ReleaseReason != "annual access audit 2026" {
		t.Errorf("release: %q %q", rep.Release, rep.ReleaseReason)
	}
}

func TestRunExitCodes(t *testing.T) {
	var out, errOut bytes.Buffer
	if run(nil, &out, &errOut) != 2 {
		t.Error("no args: want 2")
	}
	dir := filepath.Join("..", "..", "demo", "auditor-bundle")
	if code := run([]string{"bundle", "-genesis", vecgen.DemoGenesis(), dir}, &out, &errOut); code != 0 {
		t.Errorf("demo: exit %d: %s", code, out.String())
	}
	// U11, U13: the release time is a date, and one topology is "1 topology".
	if s := out.String(); !strings.Contains(s, ", 1 topology\n") ||
		!regexp.MustCompile(`read by \S+ \(\S+\) at 20\d\d-\d\d-\d\d \d\d:\d\d:\d\dZ`).MatchString(s) {
		t.Errorf("demo output:\n%s", s)
	}
	out.Reset()
	if code := run([]string{"bundle", "-genesis", "sha256:" + strings.Repeat("0", 64), dir}, &out, &errOut); code != 1 {
		t.Errorf("wrong pin: exit %d", code)
	}
	// U12: a wrong pin names the first group that differs, with both values, never the bundle's whole digest.
	g := strings.TrimPrefix(vecgen.DemoGenesis(), "sha256:")
	if s := out.String(); !strings.Contains(s, "Group 1 of 16 is the first to differ: yours is 0000, the bundle's is "+
		g[:4]+".") || strings.Contains(s, g) {
		t.Errorf("wrong pin output:\n%s", s)
	}
	last := g[:63] + string("0123456789abcdef"[(strings.IndexByte("0123456789abcdef", g[63])+1)%16])
	out.Reset()
	run([]string{"bundle", "-genesis", "sha256:" + last, dir}, &out, &errOut)
	if s := out.String(); !strings.Contains(s, "Group 16 of 16 is the first to differ: yours is "+last[60:]) {
		t.Errorf("wrong last group:\n%s", s)
	}
}

func TestReceiptsCommand(t *testing.T) {
	dir := filepath.Join("..", "..", "demo", "auditor-bundle")
	stray := filepath.Join(t.TempDir(), "stray.json")
	if err := os.WriteFile(stray, vecgen.DemoStrayReceipt(), 0o600); err != nil {
		t.Fatal(err)
	}
	g := vecgen.DemoGenesis()
	var out, errOut bytes.Buffer
	at := func(now int64) string { return strconv.FormatInt(now, 10) }
	// The release receipt is in the log at any time.
	if code := run([]string{"receipts", "-genesis", g, "-bundle", dir, "-now", at(vecgen.DemoCreated + 99999), filepath.Join(dir, "release", "receipt.json")}, &out, &errOut); code != 0 {
		t.Errorf("logged receipt: exit %d: %s", code, out.String())
	} else if !strings.Contains(out.String(), "accept, logged") {
		t.Errorf("logged receipt: %s", out.String())
	}
	// A stray receipt is pending within the checkpoint interval plus skew, then receipt_unlogged.
	out.Reset()
	if code := run([]string{"receipts", "-genesis", g, "-bundle", dir, "-now", at(vecgen.DemoCreated + 200), stray}, &out, &errOut); code != 0 {
		t.Errorf("young stray: exit %d: %s", code, out.String())
	} else if !strings.Contains(out.String(), "accept, pending") {
		t.Errorf("young stray: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"receipts", "-genesis", g, "-bundle", dir, "-now", at(vecgen.DemoCreated + 120 + 3600 + 60), stray}, &out, &errOut); code != 1 ||
		!strings.Contains(out.String(), reason.ReceiptUnlogged) {
		t.Errorf("old stray: exit %d: %s", code, out.String())
	}
}
