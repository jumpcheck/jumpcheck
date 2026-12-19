package ceremony

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"strings"
)

// maxInput caps every file the ceremony reads from the fleet directory (plan, policy source, member requests): they
// are small, and a huge file is a mistake or an attack, refused before it is parsed (red team CT-21).
const maxInput = 1 << 20

func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInput {
		return nil, fmt.Errorf("%s is larger than %d bytes: not a ceremony file", path, maxInput)
	}
	return b, nil
}

// rePathID is what an id that becomes part of a file name may look like (keys/<kind>/<id>.pub, members/<id>.json,
// bundles/<id>/): checked when the plan is read, before any step builds a path from it (red team CT-20).
var rePathID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// textProblems walks a decoded plan or policy source and names every string people will read that carries a
// control character (CR, LF, ESC and the rest), or, with noPipe, a "|" (the record's tables): such a string could
// forge or hide a line of a summary, a preview or a record (red team CT-5). Fields named ID, and Holders lists, must
// also be path-safe ids.
func textProblems(v any, noPipe bool) []string {
	var out []string
	var walk func(path string, rv reflect.Value, idField bool)
	walk = func(path string, rv reflect.Value, idField bool) {
		switch rv.Kind() {
		case reflect.Pointer, reflect.Interface:
			if !rv.IsNil() {
				walk(path, rv.Elem(), idField)
			}
		case reflect.Struct:
			for i := 0; i < rv.NumField(); i++ {
				f := rv.Type().Field(i)
				if !f.IsExported() {
					continue
				}
				walk(path+"."+f.Name, rv.Field(i), f.Name == "ID" || f.Name == "Holders" || f.Name == "Admins")
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < rv.Len(); i++ {
				walk(fmt.Sprintf("%s[%d]", path, i), rv.Index(i), idField)
			}
		case reflect.Map:
			for _, k := range rv.MapKeys() {
				if k.Kind() == reflect.String {
					if p := badText(k.String(), false); p != "" {
						out = append(out, fmt.Sprintf("%s key %q: %s", path, k.String(), p))
					}
				}
				walk(fmt.Sprintf("%s[%v]", path, k), rv.MapIndex(k), false)
			}
		case reflect.String:
			s := rv.String()
			if p := badText(s, noPipe); p != "" {
				out = append(out, fmt.Sprintf("%s %q: %s", strings.TrimPrefix(path, "."), s, p))
			} else if idField && strings.HasSuffix(path, ".ID") && s != "" && !rePathID.MatchString(s) {
				out = append(out, fmt.Sprintf("%s %q: an id is lower-case letters, digits and hyphens, at most 64",
					strings.TrimPrefix(path, "."), s))
			}
		}
	}
	walk("", reflect.ValueOf(v), false)
	return out
}

func badText(s string, noPipe bool) string {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return fmt.Sprintf("holds control character %#x", r)
		}
		if noPipe && r == '|' {
			return `holds "|"`
		}
	}
	if len(s) > 512 {
		return "is longer than 512 bytes"
	}
	return ""
}

// ChainKind names one object of a chain directory, as people read it: manifests -> manifest, topologies ->
// topology (UX run U6: trimming the "s" printed "topologie").
func ChainKind(chain string) string {
	switch chain {
	case "manifests":
		return "manifest"
	case "topologies":
		return "topology"
	}
	return chain
}
