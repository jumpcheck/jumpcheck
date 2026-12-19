package bastion

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// tpConf is what the adapter reads from a Teleport configuration file: scalars and lists by their dotted path, and
// the file's text with secrets replaced by their length (SPEC-formats 10.9, Teleport: tokens in a sealed
// configuration would be disclosed to every reader of the log).
//
// The reader takes the block YAML Teleport's examples use and refuses, with the reason, what it cannot read in one
// way: tabs, anchors, aliases, tags, merge keys, a second document, a repeated key, a value that continues on the
// next line, and flow or block-scalar values on the paths it reads. Other sections may hold any of the latter.
type tpConf struct {
	vals map[string]string
	seqs map[string][]string
	text []byte
}

// tpRead are the sections whose values the adapter reads: none of them may be a flow mapping or a block scalar.
var tpRead = map[string]bool{"teleport": true, "teleport.log": true, "teleport.log.format": true,
	"debug_service": true, "auth_service": true, "auth_service.session_recording_config": true}

var (
	reTPSecret  = regexp.MustCompile(`(?i)token|secret|password|passphrase`)
	reTPKey     = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
	reTPMapItem = regexp.MustCompile(`^[A-Za-z0-9_./-]+:(\s|$)`) // "- key: value", not "- host:port"
	reTPAnchor  = regexp.MustCompile(`(^|[\s:\[{,-])[&*!][^\s]|<<\s*:`)
)

// tpRef reports a path whose value the adapter reads, or a section it reads from: such a value must be plain.
func tpRef(path string) bool {
	if tpRead[path] || strings.HasPrefix(path, "teleport.log.") || strings.HasSuffix(path, "_service") && !strings.Contains(path, ".") {
		return true
	}
	sec, key, _ := strings.Cut(path, ".")
	return strings.HasSuffix(sec, "_service") && (key == "enabled" || key == "proxy_protocol" ||
		key == "session_recording" || key == "session_recording_config.mode") || path == "teleport.data_dir"
}

// tpBlank replaces the content of quoted strings and drops a comment, so the structure can be checked.
func tpBlank(s string) (structure, value string) {
	var b strings.Builder
	q := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				if q == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					b.WriteString("xx")
					i++
					continue
				}
				q = 0
				b.WriteByte(c)
				continue
			}
			if q == '"' && c == '\\' && i+1 < len(s) {
				b.WriteString("xx")
				i++
				continue
			}
			b.WriteByte('x')
		case c == '\'' || c == '"':
			q = c
			b.WriteByte(c)
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return strings.TrimRight(b.String(), " "), strings.TrimRight(s[:i], " ")
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), s
}

func tpUnquote(v string) (string, error) {
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(v, `"`):
		return strconv.Unquote(v)
	case strings.HasPrefix(v, "'"):
		if len(v) < 2 || !strings.HasSuffix(v, "'") {
			return "", fmt.Errorf("an unclosed quote: %s", v)
		}
		return strings.ReplaceAll(v[1:len(v)-1], "''", "'"), nil
	}
	return v, nil
}

func readTeleportYAML(b []byte) (*tpConf, error) {
	c := &tpConf{vals: map[string]string{}, seqs: map[string][]string{}}
	type level struct {
		indent int
		path   string
		secret bool
		items  int
	}
	var stack []level
	seen := map[string]bool{}
	var out strings.Builder
	block, blockIndent, blockSecret := false, 0, false
	content := false
	lines := strings.Split(string(b), "\n")
	for n, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		fail := func(f string, a ...any) error {
			return fmt.Errorf("the Teleport configuration, line %d: %s", n+1, fmt.Sprintf(f, a...))
		}
		if block {
			if trimmed == "" || indent > blockIndent {
				if blockSecret && trimmed != "" {
					out.WriteString(line[:indent] + fmt.Sprintf("<redacted, %d bytes>\n", len(trimmed)))
				} else {
					out.WriteString(line + "\n")
				}
				continue
			}
			block = false
		}
		if strings.HasPrefix(trimmed, "\t") || strings.Contains(line[:indent], "\t") {
			return nil, fail("a tab in the indentation")
		}
		st, val := tpBlank(trimmed)
		if st == "" {
			out.WriteString(line + "\n")
			continue
		}
		if st == "---" && !content {
			out.WriteString(line + "\n")
			continue
		}
		if strings.HasPrefix(st, "---") || strings.HasPrefix(st, "...") {
			return nil, fail("a second YAML document")
		}
		if reTPAnchor.MatchString(st) {
			return nil, fail("an anchor, alias, tag or merge key, which the adapter does not resolve")
		}
		content = true
		isItem := strings.HasPrefix(st, "- ") || st == "-"
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			// a list may sit at its key's own indent: an item pops deeper levels and the previous item, not the key
			if top.indent > indent || (top.indent == indent && (!isItem || strings.HasSuffix(top.path, "]"))) {
				stack = stack[:len(stack)-1]
				continue
			}
			break
		}
		parent, psecret := "", false
		if len(stack) > 0 {
			parent, psecret = stack[len(stack)-1].path, stack[len(stack)-1].secret
		}
		item := false
		if isItem {
			if len(stack) == 0 {
				return nil, fail("a list at the top")
			}
			top := &stack[len(stack)-1]
			idx := top.items
			top.items++
			rest := strings.TrimSpace(val[1:])
			rst := strings.TrimSpace(st[1:])
			if reTPMapItem.MatchString(rst) {
				// a mapping in a list: its keys sit two columns in
				ip := fmt.Sprintf("%s[%d]", parent, idx)
				stack = append(stack, level{indent: indent, path: ip, secret: psecret})
				parent, indent, st, val, item = ip, indent+2, rst, rest, true
			} else {
				if rst == "" || strings.HasPrefix(rst, "|") || strings.HasPrefix(rst, ">") ||
					strings.HasPrefix(rst, "[") || strings.HasPrefix(rst, "{") {
					if tpRef(parent) {
						return nil, fail("a list item at %s that is not one plain value", parent)
					}
				}
				v, err := tpUnquote(rest)
				if err != nil {
					return nil, fail("%v", err)
				}
				c.seqs[parent] = append(c.seqs[parent], v)
				if psecret {
					out.WriteString(line[:indent] + fmt.Sprintf("- <redacted, %d bytes>\n", len(v)))
				} else {
					out.WriteString(line + "\n")
				}
				continue
			}
		}
		k, rst, ok := strings.Cut(st, ":")
		if !ok || (rst != "" && rst[0] != ' ') {
			return nil, fail("not a key and value: a value that continues from the line before is not read")
		}
		kv, err := tpUnquote(val[:len(k)])
		if err != nil {
			return nil, fail("%v", err)
		}
		if !reTPKey.MatchString(kv) {
			return nil, fail("a key the adapter does not read: %q", kv)
		}
		path := kv
		if parent != "" {
			path = parent + "." + kv
		}
		if seen[path] {
			return nil, fail("the key %s twice: YAML readers differ on which one counts", path)
		}
		seen[path] = true
		secret := psecret || reTPSecret.MatchString(kv)
		rest := strings.TrimSpace(val[len(k)+1:])
		rs := strings.TrimSpace(rst)
		prefix := line[:len(line)-len(trimmed)]
		if item {
			prefix = line[:len(line)-len(trimmed)] + "- "
		}
		switch {
		case rs == "":
			stack = append(stack, level{indent: indent, path: path, secret: secret})
			out.WriteString(line + "\n")
		case strings.HasPrefix(rs, "|") || strings.HasPrefix(rs, ">"):
			if tpRef(path) {
				return nil, fail("a block scalar at %s", path)
			}
			block, blockIndent, blockSecret = true, indent, secret
			out.WriteString(line + "\n")
		case strings.HasPrefix(rs, "{") || strings.HasPrefix(rs, "["):
			if tpRef(path) && strings.HasPrefix(rs, "{") {
				return nil, fail("a flow mapping at %s", path)
			}
			closer := map[byte]byte{'{': '}', '[': ']'}[rs[0]]
			if rs[len(rs)-1] != closer || strings.Count(rs, string(rs[0])) != 1 {
				return nil, fail("a flow value at %s that is nested or continues on the next line", path)
			}
			if rs[0] == '[' {
				for _, x := range strings.Split(rest[1:len(rest)-1], ",") {
					if strings.TrimSpace(x) == "" {
						continue
					}
					v, err := tpUnquote(x)
					if err != nil {
						return nil, fail("%v", err)
					}
					c.seqs[path] = append(c.seqs[path], v)
				}
			}
			if secret {
				out.WriteString(prefix + kv + fmt.Sprintf(": <redacted, %d bytes>\n", len(rest)))
			} else {
				out.WriteString(line + "\n")
			}
		default:
			v, err := tpUnquote(rest)
			if err != nil {
				return nil, fail("%v", err)
			}
			if n+1 < len(lines) {
				if nx := strings.TrimRight(lines[n+1], "\r"); strings.TrimSpace(nx) != "" &&
					len(nx)-len(strings.TrimLeft(nx, " ")) > indent && !strings.HasPrefix(strings.TrimSpace(nx), "#") &&
					!strings.HasPrefix(strings.TrimSpace(nx), "- ") {
					return nil, fail("the value of %s continues on the next line", path)
				}
			}
			c.vals[path] = v
			if secret {
				out.WriteString(prefix + kv + fmt.Sprintf(": <redacted, %d bytes>\n", len(v)))
			} else {
				out.WriteString(line + "\n")
			}
		}
	}
	c.text = []byte(strings.TrimSuffix(out.String(), "\n"))
	return c, nil
}

// tpBool reads a Teleport boolean as its apiutils.ParseBool does.
func tpBool(v string) (bool, error) {
	switch strings.ToLower(v) {
	case "yes", "yeah", "y", "true", "1", "on":
		return true, nil
	case "no", "nope", "n", "false", "0", "off":
		return false, nil
	}
	return false, fmt.Errorf("%q is not a Teleport boolean", v)
}
