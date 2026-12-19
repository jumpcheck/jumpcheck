package reason

import (
	"runtime"
	"strings"
)

// Trace turns on origin recording: every refusal then names the code path that raised it, up to three function
// frames inside the format packages, innermost first, with small helpers skipped. The step audit (vecharness
// -origins) locks these per vector, so a vector edit that makes a refusal come from an earlier step than intended
// shows up as a changed origin even when the code stays the same. Off by default: production code never pays for it.
var Trace bool

// helpers raise a code on behalf of their caller; the caller is the origin.
var helpers = map[string]bool{"invalid": true, "tooBig": true, "bundleBad": true, "asLeaf": true}

func origin() string {
	if !Trace {
		return ""
	}
	pcs := make([]uintptr, 32)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	var out []string
	for len(out) < 3 {
		f, more := frames.Next()
		name := f.Function
		if i := strings.Index(name, "/formats/"); i >= 0 && !strings.Contains(name, "/formats/reason.") {
			short := name[i+len("/formats/"):]
			fn := short[strings.LastIndex(short, ".")+1:]
			if !helpers[fn] {
				out = append(out, short)
			}
		} else if len(out) > 0 {
			break // left the format packages: the caller above is the harness or a command
		}
		if !more {
			break
		}
	}
	return strings.Join(out, " < ")
}

// Carry returns e with the origin of cause, for a code translated from another refusal (a schema error inside a
// leaf becomes leaf_invalid but keeps where it arose).
func Carry(e *Error, cause error) *Error {
	if c, ok := cause.(*Error); ok && c.Origin != "" {
		e.Origin = c.Origin + " (as " + e.Code + ")"
	}
	return e
}
