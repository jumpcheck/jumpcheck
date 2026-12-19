// Command vecharness runs the Go format library (variant A, partial) over the committed vectors it can already
// judge (`encoding`, `sshsig` and the objects in `verifiers`) and writes verdicts in the form of section 17.3, then lists every line that differs
// from expected.jsonl. It is a development tool: objects without a verifier are skipped and counted.
package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

func main() {
	dir := flag.String("dir", "spec/vectors", "vector directory")
	originsOut := flag.String("origins", "", "also write the step-audit lock (vector, code, origin) to this file")
	flag.Parse()
	reason.Trace = *originsOut != ""
	if run(*dir, os.Stdout) > 0 {
		os.Exit(1)
	}
	if *originsOut != "" {
		if err := os.WriteFile(*originsOut, originsFile(), 0o644); err != nil {
			fail(err)
		}
	}
}

// harnessRule is a refusal the harness decides itself (the encoding context's field types, section 17.5 item 2).
func harnessRule(code string, off int, what string) error {
	e := reason.At(code, off)
	if reason.Trace {
		e.Origin = "vecharness encoding context: " + what
	}
	return e
}

// origins maps a refused vector (or sequence step) id to its code and, with reason.Trace, where it was raised.
var origins = map[string]string{}

// originsFile is the step-audit lock: one line per refusal, sorted, "id TAB code TAB origin".
func originsFile() []byte {
	ids := make([]string, 0, len(origins))
	for id := range origins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	b.WriteString("# Step audit: where each refusing vector is refused (vecharness -origins). Regenerate and review the diff\n")
	b.WriteString("# whenever it changes: a moved origin means a vector now fails at another step than before.\n")
	for _, id := range ids {
		b.WriteString(id + "\t" + origins[id] + "\n")
	}
	return []byte(b.String())
}

// run judges the vectors under dir, prints every difference to w and returns the number of differences.
func run(dir string, w io.Writer) int {
	expected := map[string]string{}
	f, err := os.Open(filepath.Join(dir, "expected.jsonl"))
	if err != nil {
		fail(err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		v, err := jcss.Parse([]byte(line), jcss.Options{})
		if err != nil {
			fail(fmt.Errorf("expected.jsonl: %v", err))
		}
		id, _ := v.Get("id")
		expected[id.Str] = line
	}
	f.Close()

	var got []string
	skipped := map[string]int{}
	judged := map[string]bool{"encoding": true, "sshsig": true, "leaf": true, "context": true, "keys": true}
	for obj := range verifiers {
		judged[obj] = true
	}
	all, _ := filepath.Glob(filepath.Join(dir, "*", "*", "*.json"))
	sort.Strings(all)
	for _, p := range all {
		obj := filepath.Base(filepath.Dir(filepath.Dir(p)))
		switch {
		case obj == "encoding" || obj == "sshsig":
			got = append(got, judge(dir, obj, p))
		case obj == "leaf":
			got = append(got, judgeLeaf(dir, p))
		case obj == "export":
			got = append(got, judgeExport(dir, p))
		case verifiers[obj] != nil:
			got = append(got, judgeObject(dir, obj, p)...)
		case !judged[obj]:
			skipped[obj]++
		}
	}
	sort.Strings(got)
	diff := 0
	for _, line := range got {
		v, _ := jcss.Parse([]byte(line), jcss.Options{})
		id, _ := v.Get("id")
		if expected[id.Str] != line {
			diff++
			fmt.Fprintf(w, "DIFF %s\n  want %s\n  got  %s\n", id.Str, expected[id.Str], line)
		}
	}
	fmt.Fprintf(w, "vecharness: %d judged, %d differ; skipped (no verifier yet): %v; skipped (op not judged yet): %v\n",
		len(got), diff, skipped, notYet)
	return diff
}

func judge(dir, obj, path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		fail(err)
	}
	v, err := jcss.Parse(raw, jcss.Options{MaxBytes: 1 << 23})
	if err != nil {
		fail(fmt.Errorf("%s: %v", path, err))
	}
	id, _ := v.Get("id")
	in64, _ := v.Get("input")
	input, _ := base64.StdEncoding.DecodeString(in64.Str)
	var verr error
	switch obj {
	case "encoding":
		verr = judgeEncoding(input)
	case "sshsig":
		ctx, _ := v.Get("context")
		verr = judgeSSHSig(dir, ctx.Str, input)
	}
	if verr == nil {
		return fmt.Sprintf(`{"id":"%s","verdict":"accept"}`, id.Str)
	}
	e, ok := verr.(*reason.Error)
	if ok {
		origins[id.Str] = e.Code + "\t" + e.Origin
	}
	if !ok {
		return fmt.Sprintf(`{"id":"%s","reason":"internal","verdict":"refuse"}`, id.Str)
	}
	if obj == "encoding" && e.Offset >= 0 {
		return fmt.Sprintf(`{"id":"%s","offset":%d,"reason":"%s","verdict":"refuse"}`, id.Str, e.Offset, e.Code)
	}
	return fmt.Sprintf(`{"id":"%s","reason":"%s","verdict":"refuse"}`, id.Str, e.Code)
}

// judgeEncoding parses with the typed members of context `encoding` and reports schema refusals at the value's
// first byte (the generator's reading, COVERAGE.md).
func judgeEncoding(in []byte) error {
	val, err := jcss.Parse(in, jcss.Options{})
	if err != nil {
		return err
	}
	for _, m := range val.Obj {
		off := bytes.Index(in, []byte(`"`+m.Name+`":`)) + len(m.Name) + 3
		at := func(err error) error {
			if e, ok := err.(*reason.Error); ok {
				return reason.Carry(reason.At(e.Code, off), err)
			}
			return err
		}
		switch m.Name {
		case "b64":
			b, err := jcss.DecodeB64(m.Val.Str, 8)
			if err != nil {
				return at(err)
			}
			if len(b) == 0 {
				return harnessRule(reason.FieldInvalid, off, "an empty b64 field")
			}
		case "set":
			if err := jcss.CheckSet(&m.Val); err != nil {
				return at(err)
			}
		case "str":
			if err := jcss.CheckString(&m.Val, jcss.DefaultStr); err != nil {
				return at(err)
			}
		case "arr":
			if err := jcss.CheckArray(&m.Val, jcss.DefaultArr); err != nil {
				return at(err)
			}
		default:
			if m.Val.Kind == jcss.String && len(m.Val.Str) > jcss.DefaultStr {
				return harnessRule(reason.SizeExceeded, off, "an untyped string over the default cap")
			}
		}
	}
	return nil
}

func judgeSSHSig(dir, ctxName string, in []byte) error {
	raw, err := os.ReadFile(filepath.Join(dir, "context", ctxName+".json"))
	if err != nil {
		fail(err)
	}
	ctx, err := jcss.Parse(raw, jcss.Options{})
	if err != nil {
		fail(err)
	}
	s, _ := ctx.Get("sshsig")
	data64, _ := s.Get("data")
	ns, _ := s.Get("namespace")
	uv, _ := s.Get("uv")
	keysV, _ := s.Get("keys")
	data, _ := base64.StdEncoding.DecodeString(data64.Str)
	var keys []ssh.PublicKey
	for _, k := range keysV.Arr {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Str))
		if err != nil {
			// x/crypto refuses some keys the context lists on purpose (small-order points parse; others may not)
			continue
		}
		keys = append(keys, pk)
	}
	blob := in
	if strings.HasPrefix(string(in), "-----") {
		blob, err = sshsig.DecodeArmor(in)
		if err != nil {
			return err
		}
	}
	_, err = sshsig.Verify(blob, data, ns.Str, keys, sshsig.Options{RequireUV: uv.Bool})
	return err
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "vecharness:", err)
	os.Exit(2)
}
