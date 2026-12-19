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
	wgS  = "6cf963ab-bef1-4601-9aec-4b43645cf876"
	wgU  = "e930b325-d061-45de-944d-10de0444e48b"
	wgT  = "78389b1e-9869-4971-8460-83da1124e7bc"
	wgID = "cdc8b193-69e5-4b3d-aba4-0e7be46dcb7b"
	wgC  = "02bafcab-ea69-4a73-ab07-546a5e3d344c"
	wgTS = `{"timestamp":"2026-12-15T07:28:53.1Z","level":"info",`
)

// Lines as Warpgate v0.32.0 wrote them in the spike (evidence/2026-12-15-warpgate-log-spike.txt), and the
// red team's cases (W2, W3, W6, W7, W13).
func TestParseWarpgate(t *testing.T) {
	ssh := `"target":"warpgate_protocol_ssh::server::session",`
	cases := []struct {
		name, line, event string
		facts             jcss.Obj
	}{
		{"login", wgTS + `"target":"audit","message":"Authenticated","session":"` + wgS + `","credentials":"public key (3ce17683-16ca-42a1-9c66-c6074a414eb7)","username":"ann","client_ip":"10.89.3.6","user_id":"` + wgU + `","_type":"UserAuthenticated1","related_users":"$x$"}`,
			"login", jcss.Obj{"session": wgS, "user": b64t("ann"), "user_id": wgU,
				"credential": b64t("public key (3ce17683-16ca-42a1-9c66-c6074a414eb7)"), "src": "10.89.3.6"}},
		{"target start", wgTS + `"target":"audit","message":"Target session started","username":"ann","_type":"TargetSessionStarted1","client_ip":"10.89.3.6","session_id":"` + wgID + `","user_id":"` + wgU + `","target_id":"` + wgT + `","related_users":"$x$","target_name":"tgt1","session":"` + wgS + `"}`,
			"target_start", jcss.Obj{"session": wgS, "session_id": wgID, "target": b64t("tgt1"), "target_id": wgT,
				"user": b64t("ann"), "user_id": wgU, "src": "10.89.3.6"}},
		{"target end", wgTS + `"target":"audit","message":"Target session ended","_type":"TargetSessionEnded1","user_id":"` + wgU + `","protocol":"SSH","username":"ann","session_id":"` + wgID + `","session":"` + wgS + `","session_username":"ann","target_name":"tgt1","target_id":"` + wgT + `"}`,
			"target_end", jcss.Obj{"session": wgS, "session_id": wgID, "target": b64t("tgt1"), "target_id": wgT,
				"user": b64t("ann"), "user_id": wgU, "protocol": "SSH"}},
		{"admin change", wgTS + `"target":"audit","message":"Created user","_type":"UserCreated1","client_ip":"10.89.3.6","related_users":"$x$","user_id":"` + wgU + `","username":"ann"}`,
			"admin_change", jcss.Obj{"type": "UserCreated1"}},
		{"exec", wgTS + ssh + `"message":"Exec command","session":"` + wgS + `","channel":"` + wgC + `","command":"echo hi","client_ip":"10.89.3.6","session_username":"ann"}`,
			"exec", jcss.Obj{"session": wgS, "channel": wgC, "command": b64t("echo hi")}},
		{"shell", wgTS + ssh + `"message":"Opening shell","channel_id":"` + wgC + `","client_ip":"10.89.3.6","session":"` + wgS + `","session_username":"ann"}`,
			"shell", jcss.Obj{"session": wgS, "channel": wgC}},
		{"forward", wgTS + ssh + `"message":"Opening direct TCP/IP channel from 127.0.0.1:50082 to example.invalid:80","client_ip":"10.89.3.6","session_username":"ann","session":"` + wgS + `","channel":"2"}`,
			"forward_request", jcss.Obj{"session": wgS, "channel": int64(2), "orig_addr": "127.0.0.1",
				"orig_port": int64(50082), "target_host": "example.invalid", "target_port": int64(80)}},
		{"forward v6", wgTS + ssh + `"message":"Opening direct TCP/IP channel from ::1:5 to fe80::1:502","session":"` + wgS + `","channel":"3"}`,
			"forward_request", jcss.Obj{"session": wgS, "channel": int64(3), "orig_addr": "::1",
				"orig_port": int64(5), "target_host": "fe80::1", "target_port": int64(502)}},
		{"remote forward", wgTS + ssh + `"message":"Remote port forwarding requested","port":"2400","address":"127.0.0.1","session":"` + wgS + `"}`,
			"remote_forward", jcss.Obj{"session": wgS, "listen_host": "127.0.0.1", "listen_port": int64(2400)}},
		{"target refused", `{"timestamp":"t","level":"warn",` + ssh + `"message":"Target nope not authorized for user ann","session":"` + wgS + `","client_ip":"10.89.3.6"}`,
			"target_refused", jcss.Obj{"session": wgS}},
		// W6: a span field named target, written next to the event's own target
		{"duplicate target", wgTS + `"target":"warpgate_protocol_http::catchall","message":"x","target":"audit","_type":"UserCreated1"}`,
			"unparsed", nil},
		// W7: a host with " to " in it, a host with a space, an originator that is not an address
		{"forward to in host", wgTS + ssh + `"message":"Opening direct TCP/IP channel from 127.0.0.1:1 to a to b:80","session":"` + wgS + `","channel":"2"}`,
			"unparsed", nil},
		{"forward originator name", wgTS + ssh + `"message":"Opening direct TCP/IP channel from evil.example:1 to b:80","session":"` + wgS + `","channel":"2"}`,
			"unparsed", nil},
		{"forward port range", wgTS + ssh + `"message":"Opening direct TCP/IP channel from 127.0.0.1:70000 to b:80","session":"` + wgS + `","channel":"2"}`,
			"unparsed", nil},
		// W3: an audit type the reader does not know, and a later version of a known one
		{"unknown type", wgTS + `"target":"audit","message":"Authenticated","_type":"UserAuthenticated2","session":"` + wgS + `"}`,
			"unparsed", nil},
		{"approval is no change", wgTS + `"target":"audit","message":"x","_type":"SessionApprovalRequested1"}`,
			"unparsed", nil},
		// a member in another form than measured
		{"session not uuid", wgTS + ssh + `"message":"Opening shell","channel_id":"` + wgC + `","session":"x"}`,
			"unparsed", nil},
		{"number member", wgTS + ssh + `"message":"Opening shell","channel_id":"` + wgC + `","session":5}`,
			"unparsed", nil},
		{"control in user", wgTS + `"target":"audit","_type":"UserAuthenticated1","message":"m","session":"` + wgS + `","username":"a\nb","user_id":"` + wgU + `","credentials":"c","client_ip":"10.0.0.1"}`,
			"unparsed", nil},
		// W13: a fact over its limit
		{"long command", wgTS + ssh + `"message":"Exec command","session":"` + wgS + `","channel":"` + wgC + `","command":"` + strings.Repeat("a", 16385) + `"}`,
			"unparsed", nil},
		{"two objects", wgTS + `"target":"audit","message":"m"}{}`, "unparsed", nil},
		{"not json", `Opening shell`, "unparsed", nil},
		{"other module", wgTS + `"target":"warpgate_protocol_mysql::session","message":"Exec command","session":"` + wgS + `","channel":"` + wgC + `","command":"x"}`,
			"unparsed", nil},
	}
	for _, c := range cases {
		ev, f := ParseWarpgate(c.line)
		if ev != c.event || !reflect.DeepEqual(f, c.facts) && !(len(f) == 0 && len(c.facts) == 0) {
			t.Errorf("%s: got %s %v, want %s %v", c.name, ev, f, c.event, c.facts)
		}
	}
}

// Every line of the spike reads without a panic, every measured audit type is known, and the events found are those
// the spike's sessions produced.
func TestParseWarpgateSpike(t *testing.T) {
	f, err := os.Open("../../evidence/2026-12-15-warpgate-log-spike.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), WarpgateLineCap)
	got := map[string]int{}
	for sc.Scan() {
		l := sc.Text()
		if !strings.HasPrefix(l, "{") {
			continue
		}
		ev, _ := ParseWarpgate(l)
		got[ev]++
		if m, ok := warpgateEntry(l); ok && m["target"] == "audit" && !WarpgateMeasuredType(m["_type"]) {
			t.Errorf("unmeasured type in the spike: %s", m["_type"])
		}
	}
	for _, ev := range []string{"login", "target_start", "target_end", "admin_change", "exec", "shell",
		"forward_request", "remote_forward", "target_refused"} {
		if got[ev] == 0 {
			t.Errorf("no %s read from the spike (%v)", ev, got)
		}
	}
}

func TestPreauthWarpgate(t *testing.T) {
	ssh := `"target":"warpgate_protocol_ssh::server::session",`
	authed := func(s string) bool { return s == wgS }
	other := "4cf23408-832c-49b4-a17c-2a2ee6f8f770"
	cases := []struct{ line, want string }{
		{wgTS + ssh + `"message":"Client offers public key auth as <ann for tgt1> with key AAAA","session":"` + other + `"}`, "other"},
		{wgTS + ssh + `"message":"Public key auth as <ann for tgt1> with key AAAA","session":"` + wgS + `"}`, ""},
		{wgTS + `"target":"warpgate_core::login_protection::service","message":"Recorded failed login attempt","protocol":"SSH","username":"ann"}`, "failed"},
		{wgTS + `"target":"warpgate_core::login_protection::service","message":"Recorded failed login attempt","protocol":"HTTP","username":"ann"}`, "other"},
		{`{"timestamp":"t","level":"error","target":"warpgate_protocol_ssh::server","message":"Session failed","error":"early eof"}`, "closed"},
		{wgTS + ssh + `"message":"Closed session"}`, "closed"},
		{wgTS + `"target":"warpgate_common_http::logging","message":"Request","method":"GET","url":"/x","status":"401","client_ip":"10.0.0.1"}`, "other"},
		{wgTS + `"target":"warpgate_common_http::logging","message":"Request","session":"` + wgS + `"}`, ""},
		{wgTS + ssh + `"message":"Exec command","session":"` + wgS + `"}`, ""},
	}
	for i, c := range cases {
		if got := PreauthWarpgate(c.line, authed); got != c.want {
			t.Errorf("case %d: %q, want %q", i, got, c.want)
		}
	}
}
