// Package data embeds the repository's single-source data files that binaries need at run time.
package data

import (
	_ "embed" // the refuse list travels inside the compiler binary
	"strings"
)

// RefuseList is data/refuse-list.toml: what the bundle compiler refuses, and why (case K4).
//
//go:embed refuse-list.toml
var RefuseList []byte

// Counters is data/counters.toml: the heartbeat counter registry (SPEC-formats 8), one source for the node, the
// controller and the vectors.
//
//go:embed counters.toml
var Counters []byte

// Counter is one [[counter]] entry: its name, kind and the reason codes it counts (kind verdict).
type Counter struct {
	Name, Kind string
	Reasons    []string
}

// CounterRegistry returns the entries of Counters in file order, read line by line like CounterNames.
func CounterRegistry() []Counter {
	var out []Counter
	val := func(l, key string) (string, bool) {
		rest, ok := strings.CutPrefix(l, key+" = ")
		return strings.TrimSpace(rest), ok
	}
	for _, l := range strings.Split(string(Counters), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "[[counter]]":
			out = append(out, Counter{})
		case len(out) == 0:
		default:
			c := &out[len(out)-1]
			if v, ok := val(l, "name"); ok {
				c.Name = strings.Trim(v, `"`)
			} else if v, ok := val(l, "kind"); ok {
				c.Kind = strings.Trim(v, `"`)
			} else if v, ok := val(l, "reason"); ok {
				for _, r := range strings.Split(strings.Trim(v, "[]"), ",") {
					if r = strings.Trim(strings.TrimSpace(r), `"`); r != "" {
						c.Reasons = append(c.Reasons, r)
					}
				}
			}
		}
	}
	return out
}

// CounterNames returns the `name` of every [[counter]] in Counters. It reads the lines `name = "..."` itself, so a
// binary that needs the names links no TOML parser (the node's module budget, P1).
func CounterNames() []string {
	var out []string
	for _, l := range strings.Split(string(Counters), "\n") {
		l = strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(l, "name = \""); ok && strings.HasSuffix(rest, "\"") {
			out = append(out, strings.TrimSuffix(rest, "\""))
		}
	}
	return out
}
