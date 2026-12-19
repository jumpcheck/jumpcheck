package objects

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const testFleet = "0123456789abcdef0123456789abcdef"

type exportLab struct {
	st    *LeafState
	keys  [][]byte
	recs  []jcss.Obj
	ek    []byte
	salts [][]byte
}

// newExportLab seals the records into node log node-1 and holds the log in a LeafState.
func newExportLab(t *testing.T, recs ...jcss.Obj) *exportLab {
	t.Helper()
	l := &exportLab{ek: bytes.Repeat([]byte{7}, 32), recs: recs}
	lg := &LeafLog{}
	for i, r := range recs {
		pt, err := jcss.Encode(r)
		if err != nil {
			t.Fatal(err)
		}
		salt := bytes.Repeat([]byte{byte(i + 1)}, 16)
		l.salts = append(l.salts, salt)
		l.keys = append(l.keys, LeafKey(l.ek, salt, testFleet, "node-1", 1, int64(i)))
		lg.Leaves = append(lg.Leaves, ProduceLeaf(testFleet, "node-1", 1, int64(i), l.ek, salt, pt))
	}
	l.st = &LeafState{Fleet: testFleet, Logs: map[string]*LeafLog{"node-1": lg}}
	return l
}

func (l *exportLab) export(t *testing.T, idx int, tier string) []byte {
	t.Helper()
	lg := l.st.Logs["node-1"]
	stored := lg.Leaves[idx]
	pv, err := payloadSteps(stored, TypLeaf, LeafCap, leafSchema())
	if err != nil {
		t.Fatal(err)
	}
	r, err := openStateless(stored, pv, l.keys[idx], "node-1", int64(idx))
	if err != nil {
		t.Fatal(err)
	}
	hs := make([]merkle.Hash, len(lg.Leaves))
	for i, x := range lg.Leaves {
		hs[i] = merkle.LeafHash(x)
	}
	in := MapInput{Fleet: testFleet, Log: "node-1", Index: uint64(idx), Stored: stored, Rec: r.V, Tier: tier,
		Checkpoint: ExportCheckpoint{Size: uint64(len(hs)), Root: merkle.Root(hs)}, ProductVersion: "0.1.0-dev"}
	if tier == "t2" {
		in.LeafKey = l.keys[idx]
	} else {
		in.Salt = bytes.Repeat([]byte{9}, 32)
	}
	o, err := MapLeaf(in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := jcss.Encode(o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func exportRecs() []jcss.Obj {
	tid := strings.Repeat("ab", 16)
	sid := "c2lkLXNpZC1zaWQtc2lkLXNpZC1zaWQtc2lkLXNpZC0="
	return []jcss.Obj{
		{"v": 1, "kind": "open_ok", "t": int64(1767000000), "sid": sid, "ch": 3, "rule": "plc-web", "rule_kind": "https",
			"target": "10.1.2.3:443", "ticket_id": tid, "scope": "control", "origin": "native"},
		{"v": 1, "kind": "close", "t": int64(1767000100), "sid": sid, "ch": 3, "reason": "client", "bytes_in": 10,
			"bytes_out": 20, "dur_ms": 100000},
		{"v": 1, "kind": "break_glass", "t": int64(1767000200), "sid": sid, "ca_fp": "SHA256:" + strings.Repeat("A", 43),
			"serial": 5, "key_fp": "SHA256:" + strings.Repeat("B", 42) + "A", "rule": "plc-web", "after_s": 30},
	}
}

func code(err error) string {
	if e, ok := err.(*reason.Error); ok {
		return e.Code
	}
	if err == nil {
		return "accept"
	}
	return "internal: " + err.Error()
}

func TestExportRecordRoundTrip(t *testing.T) {
	l := newExportLab(t, exportRecs()...)
	for i := range l.recs {
		b := l.export(t, i, "t2")
		vs, err := VerifyExportRecord(l.st, b)
		if err != nil || len(vs) != 1 || !vs[0].Opened {
			t.Fatalf("leaf %d t2: %v %+v\n%s", i, err, vs, b)
		}
		b1 := l.export(t, i, "t1")
		vs, err = VerifyExportRecord(l.st, b1)
		if err != nil || vs[0].Opened {
			t.Fatalf("leaf %d t1: %v %+v\n%s", i, err, vs, b1)
		}
		if bytes.Contains(b1, []byte(strings.Repeat("ab", 16))) || bytes.Contains(b1, []byte("c2lkLXNp")) ||
			bytes.Contains(b1, []byte(strings.Repeat("A", 43))) {
			t.Fatalf("leaf %d t1 leaks a ticket id, session id or CA fingerprint: %s", i, b1)
		}
	}
}

// reshape decodes, edits and re-serialises the record with Go's own member order and whitespace.
func reshape(t *testing.T, b []byte, edit func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(m)
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestExportRecordRefusals(t *testing.T) {
	l := newExportLab(t, exportRecs()...)
	b := l.export(t, 0, "t2")
	ext := func(m map[string]any) map[string]any { return m["jumpcheck"].(map[string]any) }
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"reserialised", reshape(t, b, nil), "accept"},
		{"product-version", reshape(t, b, func(m map[string]any) {
			m["metadata"].(map[string]any)["product"].(map[string]any)["version"] = "9.9.9"
		}), "accept"},
		{"mapped-member-altered", reshape(t, b, func(m map[string]any) {
			m["dst_endpoint"].(map[string]any)["port"] = json.Number("22")
		}), reason.ExportMismatch},
		{"member-added", reshape(t, b, func(m map[string]any) { m["message"] = "hello" }), reason.ExportMismatch},
		{"wrong-index", reshape(t, b, func(m map[string]any) { ext(m)["leaf_index"] = json.Number("1") }),
			reason.LeafHashMismatch},
		{"checkpoint-at-index", reshape(t, b, func(m map[string]any) { ext(m)["checkpoint"].(map[string]any)["size"] = json.Number("0") }),
			reason.FieldInvalid},
		{"ticket-id-for-hash", reshape(t, b, func(m map[string]any) { ext(m)["tid_hash"] = strings.Repeat("ab", 16) }),
			reason.FieldInvalid},
		{"t2-with-pseudonym", reshape(t, b, func(m map[string]any) {
			m["session"].(map[string]any)["uid"] = "sn1:" + strings.Repeat("0", 32)
		}), reason.FieldInvalid},
		{"bundle-digest-invented", reshape(t, b, func(m map[string]any) {
			ext(m)["bundle_digest"] = "sha256:" + strings.Repeat("0", 64)
		}), reason.ExportMismatch},
		{"duplicate-key", append([]byte(`{"jumpcheck":{},`), b[1:]...), reason.EncDuplicateKey},
		{"no-extension", []byte(`{"class_uid":4014}`), reason.FieldMissing},
	}
	for _, c := range cases {
		_, err := VerifyExportRecord(l.st, c.in)
		if got := code(err); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
	t1 := l.export(t, 0, "t1")
	t1Cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"t1-clear-session", reshape(t, t1, func(m map[string]any) { m["session"].(map[string]any)["uid"] = "abc" }),
			reason.FieldInvalid},
		{"t1-with-leaf-key", reshape(t, t1, func(m map[string]any) { ext(m)["leaf_key"] = ext(m)["leaf_hash"] }),
			reason.FieldInvalid},
		{"t1-clear-tid", reshape(t, t1, func(m map[string]any) { ext(m)["tid_hash"] = "sha256:" + strings.Repeat("0", 64) }),
			reason.FieldInvalid},
		{"t1-src", reshape(t, t1, func(m map[string]any) { m["src_endpoint"] = map[string]any{"ip": "10.0.0.1"} }),
			reason.FieldInvalid},
	}
	for _, c := range t1Cases {
		_, err := VerifyExportRecord(l.st, c.in)
		if got := code(err); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}
