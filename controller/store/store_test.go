package store

import (
	"bytes"
	"testing"
)

// Records stay write-once; only a node's heartbeat state (seen/<node>.json, S5) is replaced, whole.
func TestOnlyHeartbeatStateIsReplaceable(t *testing.T) {
	d, _, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path    string
		replace bool
	}{
		{"seen/node-2.json", true},
		{"seen/node-2.txt", false},
		{"seen/x/node-2.json", false},
		{"incidents/node-2-rollback-3.heartbeat", false},
		{"logs/node-2/leaves/0.leaf", false},
		{"seenx/node-2.json", false},
	} {
		if err := d.Put(c.path, []byte("one")); err != nil {
			t.Fatalf("%s: first write: %v", c.path, err)
		}
		if err := d.Put(c.path, []byte("one")); err != nil {
			t.Fatalf("%s: the same bytes again: %v", c.path, err)
		}
		err := d.Put(c.path, []byte("two"))
		if c.replace != (err == nil) {
			t.Fatalf("%s: other bytes: err %v, want replaceable %v", c.path, err, c.replace)
		}
		want := []byte("one")
		if c.replace {
			want = []byte("two")
		}
		_, files, err := Open(d.root)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(files[c.path], want) {
			t.Fatalf("%s: reloaded %q, want %q", c.path, files[c.path], want)
		}
	}
}
