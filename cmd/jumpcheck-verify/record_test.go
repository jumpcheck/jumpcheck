package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// TestRecordCommand exports every demo leaf that carries a key, at t2 and t1, and checks them with the command; an
// altered t2 record is refused, an altered t1 record is not detected and the tool says why.
func TestRecordCommand(t *testing.T) {
	dir := filepath.Join("..", "..", "demo", "auditor-bundle")
	rep, err := objects.VerifyAuditorBundleWith(os.DirFS(dir), vecgen.DemoGenesis(), objects.AuditOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var t2, t1 [][]byte
	kinds := map[string]bool{}
	for log, lg := range rep.Logs.Logs {
		for i := range lg.Leaves {
			b, err := rep.Logs.ExportRecord(log, uint64(i), "t2", nil, "0.1.0-dev")
			if err != nil {
				continue // sealed without a disclosed key, or above the head
			}
			t2 = append(t2, b)
			b1, err := rep.Logs.ExportRecord(log, uint64(i), "t1", bytes.Repeat([]byte{5}, 32), "0.1.0-dev")
			if err != nil {
				t.Fatalf("%s:%d t1: %v", log, i, err)
			}
			t1 = append(t1, b1)
			kinds[log] = true
		}
	}
	t.Logf("exported %d leaves from logs %v", len(t2), kinds)
	if len(t2) < 3 {
		t.Fatalf("only %d demo leaves exported", len(t2))
	}
	tmp := t.TempDir()
	write := func(name string, lines [][]byte) string {
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	g := vecgen.DemoGenesis()
	var out, errOut bytes.Buffer
	if code := run([]string{"record", "-genesis", g, "-bundle", dir, write("t2.jsonl", t2), write("t1.jsonl", t1)},
		&out, &errOut); code != 0 {
		t.Fatalf("exit %d:\n%s%s", code, out.String(), errOut.String())
	}
	s := out.String()
	if strings.Count(s, " by value (") != len(t2) || !strings.Contains(s, "existence and position only (t1") ||
		!strings.Contains(s, "an altered mapped member in those is not detected") {
		t.Errorf("output:\n%s", s)
	}
	// The explainer's case: node-3's open of the PLC, accepted by value, then refused with its port changed.
	var plc []byte
	for _, b := range t2 {
		if bytes.Contains(b, []byte(`"dst_endpoint":{"ip":"10.0.3.10","port":22}`)) && bytes.Contains(b, []byte(`"device":{"uid":"node-3"}`)) {
			plc = b
		}
	}
	if plc == nil || !regexp.MustCompile(`accept node-3:\d+ t2 by value \(open_ok\)`).MatchString(s) {
		t.Fatalf("node-3's open of 10.0.3.10:22 not exported or not accepted by value:\n%s", s)
	}
	altered := bytes.Replace(plc, []byte(`"port":22`), []byte(`"port":23`), 1)
	out.Reset()
	if code := run([]string{"record", "-genesis", g, "-bundle", dir, write("bad.jsonl", [][]byte{altered})},
		&out, &errOut); code != 1 || !strings.Contains(out.String(), "bad.jsonl:1: refuse export_mismatch") {
		t.Errorf("altered port: exit %d:\n%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"record", "-genesis", "sha256:" + strings.Repeat("0", 64), "-bundle", dir,
		write("t2b.jsonl", t2)}, &out, &errOut); code != 1 || !strings.Contains(out.String(), "the bundle does not verify") {
		t.Errorf("wrong pin: exit %d:\n%s", code, out.String())
	}
}
