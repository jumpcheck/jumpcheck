package objects

import (
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// The selection rule of SPEC-formats 10.7.1, one check per test case, so that removing any one check fails a case
// (red team of 2026-12-12: the principal compare, the sid link and the ctl principal check were each removable).
func TestFilterSelection(t *testing.T) {
	rec := func(kind, js string) *Record {
		v, err := jcss.Parse([]byte(js), jcss.Options{MaxBytes: 4096})
		if err != nil {
			t.Fatal(err)
		}
		return &Record{Kind: kind, V: v}
	}
	const own, partner = "SHA256:own", "SHA256:partner"
	auth := func(sid, principal, ca string) *Record {
		return rec("auth_ok", `{"ca_fp":"`+ca+`","principal":"`+principal+`","sid":"`+sid+`"}`)
	}
	type step struct {
		log string
		r   *Record
	}
	n1 := func(r *Record) step { return step{"node-1", r} }
	ctl := func(r *Record) step { return step{"ctl", r} }
	cases := []struct {
		name string
		seq  []step // the last step is judged; the others are fed first
		want bool
	}{
		{"own auth_ok", []step{n1(auth("s1", "bob", own))}, true},
		{"another principal's auth_ok", []step{n1(auth("s1", "carol", own))}, false},
		{"a partner's bob, same certificate principal", []step{n1(auth("s1", "bob", partner))}, false},
		{"record of bob's session", []step{n1(auth("s1", "bob", own)), n1(rec("close", `{"sid":"s1"}`))}, true},
		{"record of another session", []step{n1(auth("s1", "bob", own)), n1(auth("s2", "carol", own)),
			n1(rec("close", `{"sid":"s2"}`))}, false},
		{"record of a partner bob's session", []step{n1(auth("s1", "bob", partner)), n1(rec("close", `{"sid":"s1"}`))}, false},
		{"record before its auth_ok", []step{n1(rec("close", `{"sid":"s1"}`))}, false},
		{"bob's sid in another log", []step{n1(auth("s1", "bob", own)), {"node-3", rec("close", `{"sid":"s1"}`)}}, false},
		{"record without sid", []step{n1(auth("s1", "bob", own)), n1(rec("node_event", `{"event":"audit_low"}`))}, false},
		{"bob's approval", []step{ctl(rec("approval", `{"principal":"bob"}`))}, true},
		{"another principal's approval", []step{ctl(rec("approval", `{"principal":"carol"}`))}, false},
		{"a partner bob's approval", []step{ctl(rec("approval", `{"principal":"partner-b/bob"}`))}, false},
		{"another kind in ctl", []step{ctl(rec("evidence_read", `{"principal":"bob"}`))}, false},
	}
	for _, c := range cases {
		s := selection{local: map[string]bool{own: true}, sids: map[string]map[string]bool{}}
		var got bool
		for _, st := range c.seq {
			got = s.take(st.log, st.r, "bob")
		}
		if got != c.want {
			t.Errorf("%s: take = %v, want %v", c.name, got, c.want)
		}
	}
}
