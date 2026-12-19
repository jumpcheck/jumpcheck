package objects

import (
	"bufio"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

const (
	tpSID  = "06fa1e8b-0479-4b15-9729-ea6e8a487187"
	tpNode = "fc1ac304-743a-47da-9c10-16f8d1fc6393"
	tpUID  = "5215ff58-8c06-40a9-9c6b-82a5a90e0540"
	tpHead = `{"timestamp":"2026-12-15T17:14:59Z","level":"info","caller":"events/emitter.go:293","message":"emitting audit event",`
)

// tpAudit wraps audit fields in the process-log line, as Teleport v18.11.10 wrote them in the spike.
func tpAudit(event, fields string) string {
	return tpHead + `"event_type":"` + event + `","fields":{"event":"` + event + `","uid":"` + tpUID + `",` + fields + `}}`
}

const tpWho = `"user":"ann","login":"root","user_kind":1,"server_id":"` + tpNode + `","server_hostname":"spike-node","sid":"` + tpSID + `"`

// Lines in the forms the spike measured (evidence/2026-12-15-teleport-log-spike.txt) and the red team's cases
// (T3, T9, T11, T13, T16).
func TestParseTeleport(t *testing.T) {
	cases := []struct {
		name, line, event string
		facts             jcss.Obj
	}{
		{"session start", tpAudit("session.start", `"code":"T2000I",`+tpWho+`,"addr.remote":"127.0.0.1:35388","proto":"ssh","initial_command":["echo hi"]`),
			"session_start", jcss.Obj{"sid": tpSID, "user": b64t("ann"), "login": b64t("root"), "node": b64t("spike-node"),
				"node_id": tpNode, "src": "127.0.0.1:35388", "proto": "ssh", "command": b64t(`["echo hi"]`)}},
		{"shell start", tpAudit("session.start", `"code":"T2000I",`+tpWho+`,"addr.remote":"127.0.0.1:35388","proto":"ssh","initial_command":[""]`),
			"session_start", jcss.Obj{"sid": tpSID, "user": b64t("ann"), "login": b64t("root"), "node": b64t("spike-node"),
				"node_id": tpNode, "src": "127.0.0.1:35388", "proto": "ssh", "command": b64t(`[""]`)}},
		{"exec", tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"echo hi","exitCode":"0"`),
			"exec", jcss.Obj{"sid": tpSID, "user": b64t("ann"), "login": b64t("root"), "node": b64t("spike-node"),
				"node_id": tpNode, "command": b64t("echo hi"), "exit": "0"}},
		{"exec killed (T11)", tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"sleep 9","exitCode":"-1"`),
			"exec", jcss.Obj{"sid": tpSID, "user": b64t("ann"), "login": b64t("root"), "node": b64t("spike-node"),
				"node_id": tpNode, "command": b64t("sleep 9"), "exit": "-1"}},
		{"session data", tpAudit("session.data", `"code":"T2006I","sid":"`+tpSID+`","server_id":"`+tpNode+`","rx":4418,"tx":5344`),
			"session_data", jcss.Obj{"sid": tpSID, "node_id": tpNode, "rx": int64(4418), "tx": int64(5344)}},
		{"scp data, empty sid", tpAudit("session.data", `"code":"T2006I","sid":"","server_id":"`+tpNode+`","rx":1,"tx":2`),
			"session_data", jcss.Obj{"node_id": tpNode, "rx": int64(1), "tx": int64(2)}},
		{"forward local", tpAudit("port.local", `"code":"T3003I","user":"ann","login":"root","addr":"127.0.0.1:3080","addr.remote":"127.0.0.1:35406","success":true`),
			"forward_local", jcss.Obj{"code": "T3003I", "user": b64t("ann"), "login": b64t("root"), "src": "127.0.0.1:35406",
				"target_host": "127.0.0.1", "target_port": int64(3080), "success": true}},
		{"forward to an IPv6 literal (T9d)", tpAudit("port.local", `"code":"T3003S","user":"ann","login":"root","addr":"[2001:db8::1]:22","addr.remote":"[2001:db8::2]:5000","success":true`),
			"forward_local", jcss.Obj{"code": "T3003S", "user": b64t("ann"), "login": b64t("root"), "src": "[2001:db8::2]:5000",
				"target_host": "2001:db8::1", "target_port": int64(22), "success": true}},
		{"forward remote", tpAudit("port.remote", `"code":"T3003I","user":"ann","login":"root","addr":"127.0.0.1:2400","addr.remote":"127.0.0.1:37100","success":true`),
			"forward_remote", jcss.Obj{"code": "T3003I", "user": b64t("ann"), "login": b64t("root"), "src": "127.0.0.1:37100",
				"listen_host": "127.0.0.1", "listen_port": int64(2400), "success": true}},
		{"forward denied (T9b)", tpAudit("port", `"code":"T3003E","user":"ann","login":"root","addr":"db.internal:5432","addr.remote":"10.0.0.9:5000","success":false`),
			"forward_denied", jcss.Obj{"code": "T3003E", "user": b64t("ann"), "login": b64t("root"), "src": "10.0.0.9:5000",
				"target_host": "db.internal", "target_port": int64(5432), "success": false}},
		{"forward failed", `{"timestamp":"2026-12-15T17:15:10Z","level":"error","caller":"regular/sshserver.go:1707","message":"Forwarding data via direct-tcpip channel failed","component":"node","local_addr":"127.0.0.1:3080","remote_addr":"127.0.0.1:35416","login":"root","teleport_user":"ann","id":5,"error":"x"}`,
			"forward_failed", jcss.Obj{"user": b64t("ann"), "login": b64t("root"), "src": "127.0.0.1:35416"}},
		{"sftp from scp", tpAudit("sftp", `"code":"TS001I","user":"ann","login":"root","server_id":"`+tpNode+`","sid":"","action":1,"flags":26,"path":"/tmp/g"`),
			"sftp", jcss.Obj{"user": b64t("ann"), "login": b64t("root"), "node_id": tpNode, "action": int64(1), "path": b64t("/tmp/g")}},
		{"cert issued", tpAudit("cert.create", `"code":"TC000I","cert_type":"user","identity":{"user":"ann","expires":"2026-12-15T18:14:56.768938591Z"}`),
			"cert_issued", jcss.Obj{"cert_type": "user", "user": b64t("ann"), "expires": "2026-12-15T18:14:56.768938591Z"}},
		{"admin change by tctl (T13)", tpAudit("user.create", `"code":"T1002I","name":"ann","user":"`+tpNode+`.spike","user_kind":3`),
			"admin_change", jcss.Obj{"type": "user.create", "code": "T1002I", "name": b64t("ann"), "actor": b64t(tpNode + ".spike"), "actor_kind": int64(3)}},
		{"built-in role", tpAudit("role.created", `"code":"T9000I","name":"editor","user":"system"`),
			"admin_change", jcss.Obj{"type": "role.created", "code": "T9000I", "name": b64t("editor"), "actor": b64t("system")}},
		{"web login", tpAudit("user.login", `"code":"T1000I","user":"ann","method":"local","addr.remote":"10.0.0.9:443","success":true`),
			"web_login", jcss.Obj{"user": b64t("ann"), "method": "local", "src": "10.0.0.9:443"}},
		{"lost event (T8)", `{"timestamp":"t","level":"error","caller":"regular/sshserver.go:2636","message":"Failed to emit event","code":"T3003S","error":"x"}`,
			"audit_lost", jcss.Obj{"code": "T3003S"}},

		// Refused forms: each is a well-formed line the reader must not read as an event.
		{"code not measured (W3, T11)", tpAudit("session.start", `"code":"T2000W",`+tpWho+`,"addr.remote":"127.0.0.1:1","proto":"ssh","initial_command":["x"]`), "unparsed", nil},
		{"exitCode a number (T11)", tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"x","exitCode":0`), "unparsed", nil},
		{"repeated member at the top (T16)", `{"timestamp":"t","level":"info","caller":"c","message":"Changed log level.","component":"a","component":"b"}`, "unparsed", nil},
		{"repeated member in fields", tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"x","command":"y","exitCode":"0"`), "unparsed", nil},
		{"bracketed text host (T9d)", tpAudit("port.local", `"code":"T3003I","user":"ann","login":"root","addr":"[evil host]:22","addr.remote":"127.0.0.1:1","success":true`), "unparsed", nil},
		{"bare IPv6 host (T9d)", tpAudit("port.local", `"code":"T3003I","user":"ann","login":"root","addr":"2001:db8::1:22","addr.remote":"127.0.0.1:1","success":true`), "unparsed", nil},
		{"src a name", tpAudit("port.local", `"code":"T3003I","user":"ann","login":"root","addr":"a:22","addr.remote":"client.example:1","success":true`), "unparsed", nil},
		{"control character in a command", tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"a\u001bb","exitCode":"0"`), "unparsed", nil},
		{"failed web login", tpAudit("user.login", `"code":"T1000I","user":"ann","method":"local","addr.remote":"10.0.0.9:443","success":false`), "unparsed", nil},
		{"port with success true", tpAudit("port", `"code":"T3003E","user":"ann","login":"root","addr":"a:1","addr.remote":"10.0.0.9:5","success":true`), "unparsed", nil},
		{"unknown audit event", tpAudit("sftp_summary", `"code":"TS021I"`), "unparsed", nil},
		{"trailing data", tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"x","exitCode":"0"`) + ` {}`, "unparsed", nil},
		{"no caller", `{"timestamp":"t","level":"error","message":"Forwarding data via direct-tcpip channel failed","remote_addr":"127.0.0.1:1","login":"root","teleport_user":"ann"}`, "unparsed", nil},
	}
	for _, c := range cases {
		ev, f := ParseTeleport(c.line)
		if ev != c.event || !reflect.DeepEqual(f, c.facts) {
			t.Errorf("%s: got %s %v, want %s %v", c.name, ev, f, c.event, c.facts)
		}
	}
}

// Every line of the spike: each audit event is measured or knowingly refused, and every event the spike produced
// is read.
func TestParseTeleportSpike(t *testing.T) {
	f, err := os.Open("../../evidence/2026-12-15-teleport-log-spike.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<20)
	got := map[string]int{}
	for sc.Scan() {
		l := sc.Text()
		if !strings.HasPrefix(l, "{") || len(l) > TeleportLineCap {
			continue
		}
		if c := PreauthTeleport(l); c != "" {
			got["preauth."+c]++
			continue
		}
		ev, _ := ParseTeleport(l)
		got[ev]++
	}
	want := map[string]int{"session_start": 12, "exec": 8, "session_end": 12, "session_leave": 12, "session_data": 16,
		"forward_local": 8, "forward_remote": 4, "forward_failed": 2, "sftp": 8, "cert_issued": 4, "admin_change": 43}
	for ev, n := range want {
		if got[ev] != n {
			t.Errorf("%s: %d read from the spike, want %d (%v)", ev, got[ev], n, got)
		}
	}
	if got["preauth.failed"] == 0 || got["preauth.other"] == 0 {
		t.Errorf("no pre-authentication lines counted: %v", got)
	}
}

func TestPreauthTeleport(t *testing.T) {
	line := func(level, msg, rest string) string {
		return `{"timestamp":"t","level":"` + level + `","caller":"c","message":"` + msg + `"` + rest + `}`
	}
	cases := []struct{ line, want string }{
		{line("warning", "Error occurred in handshake for new SSH conn", `,"remote_addr":"127.0.0.1:1"`), "failed"},
		{line("warning", "Failed to send an event to auditd", `,"user":"chosen-by-client"`), "failed"},
		{line("info", "handling new resumable SSH connection", ``), "other"},
		{line("info", "resumable connection completed", ``), "other"},
		{line("warning", "unknown tag in handshake", `,"tag":"x"`), "other"},
		{line("warning", "cannot join the cluster with invalid token", `,"node_name":"x","role":"Node"`), "failed"},
		// Pre-authentication matching reads the message whatever members repeat (T16).
		{line("warning", "Error occurred in handshake for new SSH conn", `,"component":"a","component":"b"`), "failed"},
		{tpAudit("auth", `"code":"T3007W","user":"root","success":false`), "failed"},
		{tpAudit("user.login", `"code":"T1000W","user":"ann","success":false`), "failed"},
		{tpAudit("instance.join", `"code":"TJ001E","success":false`), "failed"},
		{tpAudit("user.login", `"code":"T1000I","user":"ann","success":true`), ""},
		{tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"x","exitCode":"0","success":false`), ""},
		{line("info", "Error occurred in handshake for new SSH conn.", ``), ""}, // exact messages only
		{line("info", "Changed log level.", `,"old":"INFO","new":"WARN"`), ""},
	}
	for i, c := range cases {
		if got := PreauthTeleport(c.line); got != c.want {
			t.Errorf("case %d: %q, want %q", i, got, c.want)
		}
	}
}

// Two copies of an audit event are equal apart from cluster_name; another member's event with the same uid is not
// (T7).
func TestTeleportAuditCopies(t *testing.T) {
	a := tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"echo hi","exitCode":"0"`)
	b := tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"echo hi","exitCode":"0","cluster_name":"spike"`)
	c := tpAudit("exec", `"code":"T3002I",`+tpWho+`,"command":"rm -rf /","exitCode":"0","cluster_name":"spike"`)
	ua, ra, _ := TeleportAudit(a)
	ub, rb, _ := TeleportAudit(b)
	uc, rc, _ := TeleportAudit(c)
	if ua != tpUID || ub != ua || uc != ua {
		t.Fatalf("uids %q %q %q", ua, ub, uc)
	}
	if string(ra) != string(rb) {
		t.Errorf("copies differ:\n%s\n%s", ra, rb)
	}
	if string(ra) == string(rc) {
		t.Error("a conflicting event reads as a copy")
	}
	if _, _, ok := TeleportAudit(`{"timestamp":"t","level":"info","caller":"c","message":"x"}`); ok {
		t.Error("a non-audit line reads as audit")
	}
}

func TestTeleportStarted(t *testing.T) {
	for line, want := range map[string]bool{
		`{"timestamp":"t","level":"info","caller":"common/teleport.go:975","message":"Starting Teleport with a config file","version":"18.11.10"}`: true,
		`{"timestamp":"t","level":"info","caller":"common/teleport.go:971","message":"Starting Teleport","version":"18.11.10"}`:                    true,
		`{"timestamp":"t","level":"info","caller":"c","message":"Starting Teleport now"}`:                                                          false,
	} {
		if got := TeleportStarted(line); got != want {
			t.Errorf("%s: %v", line, got)
		}
	}
}
