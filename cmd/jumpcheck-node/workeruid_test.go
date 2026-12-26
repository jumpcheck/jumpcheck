package main

import "testing"

// A worker uid that wraps to 0 would run the worker as root: the fallback separation must refuse it (CodeQL 3, 4).
func TestParseWorkerUID(t *testing.T) {
	good := map[string][2]uint32{"1000:1000": {1000, 1000}, "65534:65534": {65534, 65534}, "4294967294:1": {4294967294, 1}}
	for in, want := range good {
		uid, gid, err := parseWorkerUID(in)
		if err != nil || uid != want[0] || gid != want[1] {
			t.Errorf("%q: got %d:%d %v, want %d:%d", in, uid, gid, err, want[0], want[1])
		}
	}
	for _, in := range []string{"", "1000", "0:1000", "1000:0", "4294967296:4294967296", "4294967295:1",
		"-1:1000", "18446744073709551616:1", "1000:1000:1", "abc:1", " 1000:1000"} {
		if uid, gid, err := parseWorkerUID(in); err == nil {
			t.Errorf("%q: accepted as %d:%d", in, uid, gid)
		}
	}
}
