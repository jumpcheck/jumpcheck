package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// The calendar's exit status is what monitoring alerts on: 0 quiet, 3 within a threshold, 4 expired, 1 does not
// verify, 2 usage.
func TestCalendarCommand(t *testing.T) {
	dir := filepath.Join("..", "..", "demo", "auditor-bundle")
	g := vecgen.DemoGenesis()
	var out, errOut bytes.Buffer
	cal := func(now int64, extra ...string) int {
		out.Reset()
		errOut.Reset()
		args := append([]string{"calendar", "-genesis", g, "-now", strconv.FormatInt(now, 10)}, extra...)
		return run(append(args, dir), &out, &errOut)
	}
	var ds []objects.Due
	if code := cal(1, "-json"); code != 0 {
		t.Fatalf("far before every date: exit %d: %s%s", code, out.String(), errOut.String())
	}
	if err := json.Unmarshal(out.Bytes(), &ds); err != nil || len(ds) == 0 {
		t.Fatalf("json: %v: %s", err, out.String())
	}
	first, last := ds[0].At, ds[len(ds)-1].At
	if code := cal(first - 5*86400); code != 3 || !strings.Contains(out.String(), "within 7 days") {
		t.Errorf("five days before the first date: exit %d: %s", code, out.String())
	}
	if code := cal(first - 40*86400); code != 3 || !strings.Contains(out.String(), "within 60 days") {
		t.Errorf("forty days before: exit %d: %s", code, out.String())
	}
	if code := cal(first-5*86400, "-warn", "3"); code != 0 {
		t.Errorf("a 3-day threshold five days before: exit %d", code)
	}
	if code := cal(last + 1); code != 4 || !strings.Contains(out.String(), "EXPIRED") {
		t.Errorf("after the last date: exit %d: %s", code, out.String())
	}
	if code := run([]string{"calendar", "-genesis", "sha256:" + strings.Repeat("0", 64), dir}, &out, &errOut); code != 1 ||
		!strings.Contains(errOut.String(), "does not verify") {
		t.Errorf("wrong pin: exit %d: %s", code, errOut.String())
	}
	for _, bad := range [][]string{{"calendar", dir}, {"calendar", "-genesis", g, "-warn", "x", dir},
		{"calendar", "-genesis", g, filepath.Join(dir, "missing")}} {
		if code := run(bad, &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d, want 2", bad, code)
		}
	}
}
