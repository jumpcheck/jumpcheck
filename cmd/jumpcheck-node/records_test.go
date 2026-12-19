package main

import "testing"

// L3: the node seals its records unless a lab run asks for clear ones; leaving out a flag never yields clear records.
func TestRecordMode(t *testing.T) {
	for _, c := range []struct {
		name, log, rec string
		clear, ok      bool
	}{
		{"sealed log", "/var/lib/jc/log", "", false, true},
		{"no flag at all", "", "", false, false},
		{"records file without lab mode", "", "/tmp/r.jsonl", false, false},
		{"lab mode to stdout", "", "", true, true},
		{"lab mode to a file", "", "/tmp/r.jsonl", true, true},
		{"lab mode beside the log", "/var/lib/jc/log", "", true, false},
		{"records file beside the log", "/var/lib/jc/log", "/tmp/r.jsonl", false, false},
	} {
		if err := recordMode(c.log, c.rec, c.clear); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
