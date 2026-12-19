package objects

import (
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

const (
	fpA = "SHA256:Am91gJZIJsM74Q6ouVGy0yVB5+tgdvCno7vLTNYJxus"
	fpC = "SHA256:Ro6PBsszm83hsA8fAIDn0jqvl3bykHjJmsydCtspamQ"
)

func b64t(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestParseOpenSSHEvents(t *testing.T) {
	cases := []struct {
		line, event string
		facts       jcss.Obj
	}{
		{"Accepted publickey for alice from 127.0.0.1 port 50898 ssh2: ED25519-CERT " + fpA +
			" ID cert-id-alice@vendor (serial 7) CA ED25519 " + fpC, "login",
			jcss.Obj{"method": "publickey", "user": b64t("alice"), "src": "127.0.0.1", "src_port": int64(50898),
				"key_fp": fpA, "cert_id": b64t("cert-id-alice@vendor"), "serial": int64(7), "ca_fp": fpC}},
		{"Accepted publickey for alice from 2001:db8::1 port 22 ssh2: ED25519 " + fpA, "login",
			jcss.Obj{"method": "publickey", "user": b64t("alice"), "src": "2001:db8::1", "src_port": int64(22),
				"key_fp": fpA}},
		{"User child is on pid 88", "child", jcss.Obj{"child": int64(88)}},
		{"Received request from 127.0.0.1 port 50900 to connect to host 127.0.0.1 port 2222, but the request was denied.",
			"forward_refused", jcss.Obj{"src": "127.0.0.1", "src_port": int64(50900), "target_host": "127.0.0.1",
				"target_port": int64(2222)}},
		{"debug1: server_request_direct_tcpip: originator 127.0.0.1 port 65535, target plc-3.site.example port 502",
			"forward_request", jcss.Obj{"target_host": "plc-3.site.example", "target_port": int64(502)}},
		{"debug1: channel 0: connected to 127.0.0.1 port 2300", "forward_ok",
			jcss.Obj{"channel": int64(0), "target_host": "127.0.0.1", "target_port": int64(2300)}},
		{"Transferred: sent 3640, received 4116 bytes", "transferred",
			jcss.Obj{"sent": int64(3640), "received": int64(4116)}},
		{"Connection closed by 127.0.0.1 port 33808", "close", jcss.Obj{"src": "127.0.0.1", "src_port": int64(33808)}},
		{"Disconnected from user alice 10.0.0.9 port 4242", "close",
			jcss.Obj{"user": b64t("alice"), "src": "10.0.0.9", "src_port": int64(4242)}},
		// sshd writes its own text after the client-chosen field, so the end decides: a certificate id that
		// imitates the tail is read as part of the id, not as the source.
		{"Accepted publickey for alice from 127.0.0.1 port 1 ssh2: ED25519-CERT " + fpA +
			" ID z (serial 1) CA ED25519 " + fpA + " from 192.0.2.9 port 9 (serial 7) CA ED25519 " + fpC, "login",
			jcss.Obj{"method": "publickey", "user": b64t("alice"), "src": "127.0.0.1", "src_port": int64(1),
				"key_fp": fpA, "cert_id": b64t("z (serial 1) CA ED25519 " + fpA + " from 192.0.2.9 port 9"),
				"serial": int64(7), "ca_fp": fpC}},
		{"Disconnected from user a 192.0.2.1 port 1 10.0.0.9 port 4242", "close",
			jcss.Obj{"user": b64t("a 192.0.2.1 port 1"), "src": "10.0.0.9", "src_port": int64(4242)}},
		// unparsed: unknown, cut, control characters, out-of-range numbers, leading zeros
		{"Server listening on 127.0.0.1 port 2222.", "unparsed", nil},
		{"Received request from 127.0.0.1 port 1 to connect to host 127.0.0.1 port 65536, but the request was denied.",
			"unparsed", nil},
		{"debug1: channel 00: connected to 127.0.0.1 port 2300", "unparsed", nil},
		{"Transferred: sent 1, received 2 bytes\x1b[2J", "unparsed", nil},
		{"Accepted publickey for alice from 127.0.0.1 port 1 ssh2: ED25519-CERT " + fpA + " ID " +
			strings.Repeat("k", 500), "unparsed", nil},
	}
	for _, c := range cases {
		ev, facts := ParseOpenSSH(c.line)
		if ev != c.event {
			t.Errorf("%q: event %s, want %s", c.line, ev, c.event)
			continue
		}
		got, _ := jcss.Encode(facts)
		want, _ := jcss.Encode(c.facts)
		if c.facts == nil {
			want, _ = jcss.Encode(jcss.Obj(nil))
		}
		if string(got) != string(want) {
			t.Errorf("%q: facts %s, want %s", c.line, got, want)
		}
	}
}

// Two free fields in one pattern are where a line can be read two ways; every reading is counted.
func TestPreauthPenaltyLines(t *testing.T) {
	for _, l := range []string{"drop connection #0 from [127.0.0.1]:41234 on [127.0.0.1]:2222 penalty: connections without attempting authentication",
		"srclimit_penalise: ipv4: new 127.0.0.1/32 deferred penalty of 1 seconds for penalty: connections without attempting authentication"} {
		if PreauthOpenSSH(l) != "other" {
			t.Errorf("%q not counted", l)
		}
	}
}

func TestMatchPartsCountsEveryReading(t *testing.T) {
	ps := []part{lit("Failed for "), free("user"), lit(" from "), tok("src", reAddr, false), lit(" ID "),
		free("cert_id"), lit(" end")}
	line := "Failed for a from 192.0.2.1 ID q from 10.0.0.1 ID z end"
	n := 0
	matchParts(line, ps, jcss.Obj{}, func(jcss.Obj) { n++ })
	if n != 2 {
		t.Fatalf("readings %d, want 2", n)
	}
}

// Every line of the second spike's real sshd output is either counted as pre-authentication, read as an event, or
// sealed as unparsed; the forwards and logins it shows are read as such.
func TestOpenSSHSpikeLines(t *testing.T) {
	raw, err := os.ReadFile("../../evidence/2026-12-13-openssh-log-spike2.txt")
	if err != nil {
		t.Skip("spike evidence not present:", err)
	}
	re := regexp.MustCompile(`^\w{3} [ \d]\d \d\d:\d\d:\d\d sshd\[\d+\]: (.*)$`)
	count := map[string]int{}
	for _, l := range strings.Split(string(raw), "\n") {
		m := re.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if c := PreauthOpenSSH(m[1]); c != "" {
			count["preauth:"+c]++
			continue
		}
		ev, _ := ParseOpenSSH(m[1])
		count[ev]++
	}
	for _, k := range []string{"login", "child", "forward_refused", "forward_request", "forward_ok", "transferred",
		"preauth:invalid_user", "preauth:failed", "preauth:closed", "unparsed"} {
		if count[k] == 0 {
			t.Errorf("no %s line in the spike output; counts %v", k, count)
		}
	}
	if count["forward_ok"] >= count["forward_request"] {
		t.Errorf("a refused request must not read as connected: %v", count)
	}
}
