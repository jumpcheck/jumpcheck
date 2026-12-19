package objects

import (
	"os"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// TestUnlinkedChildLines (SPEC-formats 10.9, stated, not refused): a child line counts as unlinked unless an earlier
// opened child record of the same boot names its pid. A child record on another boot does not link, and lines the
// monitor writes (login, close) are never counted.
func TestUnlinkedChildLines(t *testing.T) {
	line := func(boot string, pid int64, event string, facts jcss.Obj) *Record {
		b, err := jcss.Encode(jcss.Obj{"boot": boot, "pid": pid, "event": event, "level": "verbose", "facts": facts})
		if err != nil {
			t.Fatal(err)
		}
		v, err := jcss.Parse(b, jcss.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return &Record{Kind: "bastion_line", V: v}
	}
	b := &BastionLog{Events: map[string]int{}}
	for _, r := range []*Record{
		line("A", 87, "login", jcss.Obj{}),
		line("A", 87, "child", jcss.Obj{"child": int64(88)}),
		line("A", 88, "forward_ok", jcss.Obj{}),      // linked
		line("A", 88, "transferred", jcss.Obj{}),     // linked
		line("A", 95, "forward_request", jcss.Obj{}), // no child record names 95
		line("B", 88, "forward_refused", jcss.Obj{}), // 88 was named on boot A only
		line("A", 95, "close", jcss.Obj{}),           // the monitor's line: never counted
	} {
		b.add(r)
	}
	if b.Unlinked != 2 || b.Lines != 7 {
		t.Fatalf("unlinked %d of %d lines, want 2 of 7", b.Unlinked, b.Lines)
	}
}

// TestWarpgateReport (SPEC-formats 10.9, Warpgate): over the spike's whole log, logins are told apart by whether
// an SSH line names their session and whether a target session followed; Warpgate's forwards are never counted as
// OpenSSH's unlinked child lines; an audit type the reader does not know and the journal's split lines are counted.
func TestWarpgateReport(t *testing.T) {
	raw, err := os.ReadFile("../../evidence/2026-12-15-warpgate-log-spike.txt")
	if err != nil {
		t.Fatal(err)
	}
	rec := func(kind string, o jcss.Obj) *Record {
		b, err := jcss.Encode(o)
		if err != nil {
			t.Fatal(err)
		}
		v, err := jcss.Parse(b, jcss.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return &Record{Kind: kind, V: v}
	}
	line := func(l string) *Record {
		ev, f := ParseWarpgate(l)
		if f == nil {
			f = jcss.Obj{}
		}
		return rec("bastion_line", jcss.Obj{"source": "warpgate", "level": "info", "boot": "A", "pid": int64(412),
			"line": b64s([]byte(l)), "event": ev, "facts": f})
	}
	b := &BastionLog{Events: map[string]int{}}
	b.add(rec("bastion_config", jcss.Obj{"source": "warpgate", "version": "warpgate v0.32.0", "allows": []any{}}))
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "{") {
			b.add(line(l))
		}
	}
	b.add(line(`{"timestamp":"t","level":"info","target":"audit","message":"m","_type":"UserAuthenticated2"}`))
	b.add(rec("adapter_event", jcss.Obj{"event": "split", "detail": jcss.Obj{"lines": int64(3)}}))
	ssh, none := b.WarpgateLogins()
	t.Logf("logins %d, ssh %d, no target %d", b.Events["login"], ssh, none)
	if b.Unlinked != 0 || ssh == 0 || none < 2 || b.UnmeasuredTypes != 1 || b.Split != 3 || !b.Measured() {
		t.Fatalf("unlinked %d, ssh %d, no target %d, unmeasured %d, split %d, measured %v", b.Unlinked, ssh, none,
			b.UnmeasuredTypes, b.Split, b.Measured())
	}
	b.Version = "warpgate v0.33.0"
	if b.Measured() {
		t.Fatal("an unmeasured Warpgate version reads as measured")
	}
}

// A Teleport log's report splits this host's session events from those auth relayed, and counts what the adapter
// counted (section 10.9, Teleport, red team T1, T5, T7).
func TestTeleportReport(t *testing.T) {
	rec := func(kind string, o jcss.Obj) *Record {
		b, err := jcss.Encode(o)
		if err != nil {
			t.Fatal(err)
		}
		v, err := jcss.Parse(b, jcss.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return &Record{Kind: kind, V: v}
	}
	line := func(l string, pid int64) *Record {
		ev, f := ParseTeleport(l)
		if f == nil {
			f = jcss.Obj{}
		}
		return rec("bastion_line", jcss.Obj{"source": "teleport", "level": "info", "boot": "A", "pid": pid,
			"line": b64s([]byte(l)), "event": ev, "facts": f})
	}
	exec := func(node string) string {
		return tpAudit("exec", `"code":"T3002I","user":"ann","login":"root","server_id":"`+node+
			`","server_hostname":"n","sid":"`+tpSID+`","command":"id","exitCode":"0"`)
	}
	other := "2f06e8ba-f180-494d-b8f4-d11fcf5dc4b3"
	b := &BastionLog{Events: map[string]int{}}
	b.add(rec("bastion_config", jcss.Obj{"source": "teleport", "version": "Teleport v18.11.10", "allows": []any{},
		"services": []any{"auth", "proxy", "ssh"}, "host_uuid": tpNode, "recording_mode": "node",
		"proxy_protocol": "unspecified"}))
	b.add(rec("adapter_event", jcss.Obj{"event": "start", "detail": jcss.Obj{"pid": int64(9), "main_pid": int64(512)}}))
	b.add(line(exec(tpNode), 512))
	b.add(line(exec(other), 512))
	b.add(line(tpAudit("sftp_summary", `"code":"TS021I"`), 512))
	b.add(line(`{"timestamp":"t","level":"info","caller":"c","message":"Changed log level.","component":"a","component":"b"}`, 512))
	b.add(line(exec(tpNode), 700)) // an older process after a reload
	for _, e := range []string{"level_gap", "duplicate", "uid_conflict"} {
		b.add(rec("adapter_event", jcss.Obj{"event": e, "detail": jcss.Obj{"lines": int64(2), "from_t": int64(1), "to_t": int64(2)}}))
	}
	if b.Local != 2 || b.Relayed != 1 || b.UnmeasuredTypes != 1 || b.LevelChangeSeen != 1 || b.OtherProcess != 1 ||
		b.LevelGaps != 1 || b.Duplicates != 2 || b.Conflicts != 2 || b.ProxyProtocol != "unspecified" || !b.Measured() {
		t.Fatalf("report: %+v", b)
	}
	b.Version = "Teleport v18.12.0"
	if b.Measured() {
		t.Fatal("an unmeasured Teleport version reads as measured")
	}
}
