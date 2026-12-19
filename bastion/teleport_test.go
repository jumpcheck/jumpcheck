package bastion

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const tpBin = "/usr/local/bin/teleport"

type fakeTPHost struct {
	level   string   // the configuration's: "info" or ""
	pid     int64    // the unit's main process
	polls   []string // what successive polls read; "" is a failed poll; the last repeats
	n       int
	configs int
}

func (h *fakeTPHost) Config() (Config, error) {
	h.configs++
	return Config{Text: []byte("version: v3\nteleport:\n  log:\n    format:\n      output: json\n"),
		Version: "Teleport v18.11.10", Journal: Journal{RateIntervalS: 30, RateBurst: 10000}, Level: h.level,
		Teleport: &TeleportInfo{Services: []string{"auth", "proxy", "ssh"},
			HostUUID: "fc1ac304-743a-47da-9c10-16f8d1fc6393", RecordingMode: "node", ProxyProtocol: "unspecified",
			PID: h.pid, UID: 0}}, nil
}

func (h *fakeTPHost) Level(string, string, string, int64) (string, error) { return "info", nil }
func (h *fakeTPHost) MainPID() (int64, error)                             { return h.pid, nil }
func (h *fakeTPHost) PollLevel() (string, error) {
	l := "INFO"
	if len(h.polls) > 0 {
		l = h.polls[min(h.n, len(h.polls)-1)]
	}
	h.n++
	if l == "" {
		return "", errors.New("dial unix /var/lib/teleport/debug.sock: no such file")
	}
	return l, nil
}

func tpEntry(seq int64, msg string) Entry {
	e := entry(seq, 512, tpBin, msg)
	e.Unit = "teleport.service"
	return e
}

// tpEntries: every process-log line of the Teleport spike (v18.11.10), as journal entries of the unit.
func tpEntries(t *testing.T) []Entry {
	raw, err := os.ReadFile("../evidence/2026-12-15-teleport-log-spike.txt")
	if err != nil {
		t.Skip("spike evidence not present:", err)
	}
	var es []Entry
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "{") && strings.Contains(l, `"caller":`) && len(l) <= 8192 {
			es = append(es, tpEntry(int64(len(es)+1), l))
		}
	}
	return es
}

func tpAdapter(k *kit, h Host) *Adapter {
	a := adapter(k, h)
	a.Source, a.Daemon, a.Unit = "teleport", map[string]bool{tpBin: true}, "teleport.service"
	return a
}

const tpPollLine = `{"timestamp":"t","level":"info","caller":"debug/handlers.go:77","message":"Log level requested","component":"debug","component":"x","log_level":"INFO"}`

func TestTeleportAdapterSealsWhatTheVerifierAccepts(t *testing.T) {
	k := newKit(t)
	a := tpAdapter(k, &fakeTPHost{level: "info", pid: 512})
	if err := a.Run(context.Background(), &fakeSource{tpEntries(t)}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	recs := k.open(t)
	n := kinds(recs)
	for _, want := range []string{"bastion_config", "adapter_event:start", "bastion_line:session_start",
		"bastion_line:exec", "bastion_line:session_end", "bastion_line:session_data", "bastion_line:forward_local",
		"bastion_line:forward_remote", "bastion_line:forward_failed", "bastion_line:sftp", "bastion_line:cert_issued",
		"bastion_line:admin_change", "bastion_line:unparsed", "adapter_event:preauth", "adapter_event:duplicate"} {
		if n[want] == 0 {
			t.Errorf("no %s record; records %v", want, n)
		}
	}
	// Each session event is written twice in the spike (node and auth): one copy is sealed (T7).
	if n["bastion_line:session_start"] != 6 || n["bastion_line:exec"] != 4 {
		t.Errorf("copies sealed: %d session_start, %d exec (want 6, 4)", n["bastion_line:session_start"],
			n["bastion_line:exec"])
	}
	for _, r := range recs {
		if r.Kind != "bastion_line" {
			continue
		}
		line, _ := r.V.Get("line")
		b, _ := base64.StdEncoding.DecodeString(line.Str)
		for _, never := range []string{"Error occurred in handshake", "resumable", "Failed to send an event to auditd",
			`"success":false`} {
			if strings.Contains(string(b), never) {
				t.Errorf("a pre-authentication line was sealed: %.160s", b)
			}
		}
	}
}

func TestTeleportAdapterLevelGap(t *testing.T) {
	k := newKit(t)
	// start: INFO; heartbeat 1: WARN (lowered); heartbeat 2: a failed poll; heartbeat 3: INFO again
	h := &fakeTPHost{level: "info", pid: 512, polls: []string{"INFO", "WARN", "", "INFO"}}
	a := tpAdapter(k, h)
	exec := `{"timestamp":"t","level":"info","caller":"events/emitter.go:293","message":"emitting audit event","event_type":"exec","fields":{"event":"exec","uid":"5215ff58-8c06-40a9-9c6b-82a5a90e0540","code":"T3002I","user":"ann","login":"root","server_id":"fc1ac304-743a-47da-9c10-16f8d1fc6393","server_hostname":"n","sid":"06fa1e8b-0479-4b15-9729-ea6e8a487187","command":"id","exitCode":"0"}}`
	if err := a.Run(context.Background(), &fakeSource{[]Entry{tpEntry(1, tpPollLine)}}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := a.heartbeat(); err != nil {
			t.Fatal(err)
		}
		if i == 0 { // a line while the level is lowered: counted, not sealed
			if s, err := a.handle(tpEntry(2, exec), ""); s || err != nil {
				t.Fatalf("a line in the window was sealed: %v", err)
			}
		}
	}
	n := kinds(k.open(t))
	if n["adapter_event:level_gap"] != 1 || n["adapter_event:low_level"] != 1 || n["bastion_line:exec"] != 0 {
		t.Errorf("level window: %v", n)
	}
}

func TestTeleportAdapterPollLineMissing(t *testing.T) {
	for _, withLine := range []bool{true, false} {
		k := newKit(t)
		a := tpAdapter(k, &fakeTPHost{level: "info", pid: 512})
		var es []Entry
		if withLine {
			es = []Entry{tpEntry(1, tpPollLine)}
		}
		if err := a.Run(context.Background(), &fakeSource{es}, false); !errors.Is(err, errEnd) {
			t.Fatal(err)
		}
		if err := a.heartbeat(); err != nil {
			t.Fatal(err)
		}
		n := kinds(k.open(t))
		if want := map[bool]int{true: 0, false: 1}[withLine]; n["adapter_event:level_gap"] != want {
			t.Errorf("poll line arrived %v: %d level_gap, want %d (%v)", withLine, n["adapter_event:level_gap"], want, n)
		}
		if n["bastion_line:unparsed"] != 0 {
			t.Errorf("the poll's own line was sealed: %v", n)
		}
	}
}

func TestTeleportAdapterSelectsUnitAndUser(t *testing.T) {
	k := newKit(t)
	a := tpAdapter(k, &fakeTPHost{level: "info", pid: 512})
	line := `{"timestamp":"t","level":"info","caller":"c","message":"Starting Teleport with a config file","version":"18.11.10"}`
	other := tpEntry(1, line)
	other.Unit = "user@1000.service" // the binary run by a user with a shell on the host (T4)
	user := tpEntry(2, line)
	user.UID = 1000
	if err := a.Run(context.Background(), &fakeSource{[]Entry{other, user}}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	if n["bastion_line:unparsed"] != 0 || n["bastion_config"] != 1 {
		t.Errorf("a line of another unit or user was sealed or read the configuration again: %v", n)
	}
}

func TestTeleportAdapterReloadAndConflict(t *testing.T) {
	k := newKit(t)
	h := &fakeTPHost{level: "info", pid: 512}
	a := tpAdapter(k, h)
	mk := func(cmd, cluster string) string {
		return `{"timestamp":"t","level":"info","caller":"events/emitter.go:293","message":"emitting audit event","event_type":"exec","fields":{"event":"exec","uid":"5215ff58-8c06-40a9-9c6b-82a5a90e0540","code":"T3002I","user":"ann","login":"root","server_id":"fc1ac304-743a-47da-9c10-16f8d1fc6393","server_hostname":"n","sid":"06fa1e8b-0479-4b15-9729-ea6e8a487187","command":"` + cmd + `","exitCode":"0"` + cluster + `}}`
	}
	cut := tpEntry(4, `{"timestamp":"t","level":"info","caller":"events/emitter.go:293","message":"emitting audit event","event_type":"exec","fields":{"command":"xxxx`)
	cut.LineBreak = "line-max"
	es := []Entry{tpEntry(1, mk("id", "")), tpEntry(2, mk("id", `,"cluster_name":"spike"`)),
		tpEntry(3, mk("rm -rf /", `,"cluster_name":"spike"`)), cut, tpEntry(5, tpPollLine)}
	if err := a.Run(context.Background(), &fakeSource{es}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	h.pid = 913 // a reload forked a new main process (T5a)
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	if n["bastion_line:exec"] != 2 || n["adapter_event:duplicate"] != 1 || n["adapter_event:uid_conflict"] != 1 ||
		n["adapter_event:audit_cut"] != 1 || n["adapter_event:reload"] != 1 || h.configs != 2 {
		t.Errorf("copies, conflict, cut and reload: %v, configs read %d", n, h.configs)
	}
}

func TestReadTeleportYAML(t *testing.T) {
	good := "version: v3\nteleport:\n  nodename: n # a comment\n  data_dir: \"/var/lib/teleport\"\n  auth_token: s3cr3t-token\n" +
		"  log:\n    output: stderr\n    format:\n      output: 'json'\nauth_service:\n  enabled: \"yes\"\n" +
		"  tokens:\n    - \"proxy,node:abcdef\"\n  authentication:\n    type: local\nproxy_service:\n  enabled: false\n" +
		"  public_addr: [\"a:443\", \"b:443\"]\nssh_service:\n  labels: {env: prod}\n  commands:\n  - name: hostname\n" +
		"    command: [hostname]\n    period: 1m0s\n"
	c, err := readTeleportYAML([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"teleport.data_dir": "/var/lib/teleport", "teleport.log.format.output": "json",
		"auth_service.enabled": "yes", "proxy_service.enabled": "false", "ssh_service.commands[0].period": "1m0s"} {
		if c.vals[k] != want {
			t.Errorf("%s: %q, want %q", k, c.vals[k], want)
		}
	}
	if strings.Contains(string(c.text), "s3cr3t") || strings.Contains(string(c.text), "abcdef") ||
		!strings.Contains(string(c.text), "auth_token: <redacted, 12 bytes>") {
		t.Errorf("secrets not redacted:\n%s", c.text)
	}
	for name, bad := range map[string]string{
		"tab":          "teleport:\n\tdata_dir: /x\n",
		"anchor":       "teleport: &t\n  data_dir: /x\nauth_service: *t\n",
		"merge":        "x:\n  <<: {a: 1}\n",
		"repeated key": "teleport:\n  log:\n    output: stderr\n  log:\n    output: syslog\n",
		"flow log":     "teleport:\n  log: {output: stderr, format: {output: json}}\n",
		"second doc":   "teleport:\n  data_dir: /x\n---\nteleport:\n  data_dir: /y\n",
		"block scalar": "teleport:\n  log:\n    output: |\n      stderr\n",
		"tag":          "teleport:\n  data_dir: !!str /x\n",
		"continued":    "teleport:\n  data_dir: /x\n    /y\n",
	} {
		if _, err := readTeleportYAML([]byte(bad)); err == nil {
			t.Errorf("%s: read, want refused", name)
		}
	}
}

func TestTeleportHostConfig(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads a /proc tree and runs shell scripts")
	}
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	bin := script("teleport", `case "$1" in version) echo "Teleport v18.11.10 git:v18.11.10-0-g3e50964c go1.26.10";;
debug) echo 'Current log level "INFO"';; esac`)
	data := filepath.Join(dir, "data")
	_ = os.MkdirAll(data, 0o700)
	_ = os.WriteFile(filepath.Join(data, "host_uuid"), []byte("fc1ac304-743a-47da-9c10-16f8d1fc6393\n"), 0o600)
	h := &Teleport{Unit: "teleport.service", Binary: bin, Proc: filepath.Join(dir, "proc"),
		Systemctl: script("systemctl", `echo 512`), Analyze: script("systemd-analyze", `echo "[Journal]"`)}
	cfg := filepath.Join(dir, "teleport.yaml")
	write := func(text string) {
		if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := "version: v3\nteleport:\n  data_dir: " + data + "\n  auth_token: abc\n  log:\n    output: stderr\n" +
		"    severity: INFO\n    format:\n      output: json\nauth_service:\n  enabled: true\n  proxy_protocol: \"off\"\n" +
		"proxy_service:\n  enabled: true\n  proxy_protocol: \"off\"\nssh_service:\n  enabled: true\n"
	unix := func(inode int) { // /proc/net/unix with the debug socket listening on inode (none when 0)
		text := "Num       RefCount Protocol Flags    Type St Inode Path\n"
		if inode != 0 {
			text += fmt.Sprintf("0000000000000000: 00000002 00000000 00010000 0001 01 %d %s/debug.sock\n", inode, data)
		}
		_ = os.MkdirAll(filepath.Join(dir, "proc", "net"), 0o700)
		_ = os.WriteFile(filepath.Join(dir, "proc", "net", "unix"), []byte(text), 0o600)
	}
	proc := func(args []string, env ...string) {
		p := filepath.Join(dir, "proc", "512")
		_ = os.RemoveAll(p)
		_ = os.MkdirAll(p, 0o700)
		if err := os.Symlink(bin, filepath.Join(p, "exe")); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(p, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o600)
		_ = os.WriteFile(filepath.Join(p, "environ"), []byte(strings.Join(env, "\x00")), 0o600)
		_ = os.WriteFile(filepath.Join(p, "status"), []byte("Name:\tteleport\nUid:\t0\t0\t0\t0\n"), 0o600)
		// the debug socket, held by the main process (inode 4242)
		_ = os.MkdirAll(filepath.Join(p, "fd"), 0o700)
		_ = os.Symlink("socket:[4242]", filepath.Join(p, "fd", "7"))
		unix(4242)
	}
	start := []string{bin, "start", "-c", cfg}
	write(base)
	proc(start, "TELEPORT_JOIN_TOKEN=xyz", "TELEPORT_HOME=/root")
	c, err := h.Config()
	if err != nil {
		t.Fatal(err)
	}
	ti := c.Teleport
	if c.Level != "info" || c.Version != "Teleport v18.11.10" || ti.HostUUID != "fc1ac304-743a-47da-9c10-16f8d1fc6393" ||
		strings.Join(ti.Services, ",") != "auth,proxy,ssh" || ti.RecordingMode != "unknown" || ti.ProxyProtocol != "off" ||
		ti.PID != 512 {
		t.Fatalf("the measured layout: %+v %+v", c, ti)
	}
	if strings.Contains(string(c.Text), "abc\n") || strings.Contains(string(c.Text), "xyz") ||
		!strings.Contains(string(c.Text), "TELEPORT_JOIN_TOKEN=<redacted, 3 bytes>") {
		t.Errorf("secrets in the sealed configuration:\n%s", c.Text)
	}
	if l, err := h.PollLevel(); l != "INFO" || err != nil {
		t.Errorf("poll: %q, %v", l, err)
	}
	// after a reload another process holds the socket: its answer is not the writer's level (box run 2026-12-16)
	unix(5151)
	if l, err := h.PollLevel(); err == nil || !strings.Contains(err.Error(), "another process") {
		t.Errorf("poll with the socket held by another process: %q, %v", l, err)
	}
	// during a reload the old and the new process both hold it: the answer may come from either (box run 2)
	unix(4242)
	other := filepath.Join(dir, "proc", "2760", "fd")
	_ = os.MkdirAll(other, 0o700)
	_ = os.Symlink("socket:[4242]", filepath.Join(other, "13"))
	if l, err := h.PollLevel(); err == nil || !strings.Contains(err.Error(), "held by pid 2760 as well") {
		t.Errorf("poll with the socket held by two processes: %q, %v", l, err)
	}
	_ = os.RemoveAll(filepath.Join(dir, "proc", "2760"))
	if l, err := h.PollLevel(); l != "INFO" || err != nil {
		t.Errorf("poll once the old process is gone: %q, %v", l, err)
	}
	unix(0)
	if l, err := h.PollLevel(); err == nil || !strings.Contains(err.Error(), "no process listens") {
		t.Errorf("poll with no debug socket: %q, %v", l, err)
	}
	unix(4242)
	proc(append(start, "-d"))
	if c, err := h.Config(); err != nil || c.Level != "" {
		t.Errorf("-d: level %q, %v", c.Level, err)
	}
	for name, tc := range map[string]struct {
		text string
		args []string
		env  []string
		want string
	}{
		"no debug service":   {base, append(start, "--no-debug-service"), nil, "--no-debug-service"},
		"config string":      {base, []string{bin, "start"}, []string{"TELEPORT_CONFIG=eA=="}, "TELEPORT_CONFIG"},
		"roles":              {base, append(start, "--roles=node"), nil, "--roles"},
		"combined":           {base, []string{bin, "start", "-dc", cfg}, nil, "combines short options"},
		"text log":           {strings.Replace(base, "output: json", "output: text", 1), start, nil, "not JSON"},
		"syslog":             {strings.Replace(base, "output: stderr", "output: syslog", 1), start, nil, "stderr"},
		"debug off":          {base + "debug_service:\n  enabled: no\n", start, nil, "debug service is disabled"},
		"unmeasured service": {base + "jamf_service:\n  enabled: true\n", start, nil, "not measured"},
	} {
		write(tc.text)
		proc(tc.args, tc.env...)
		if _, err := h.Config(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error naming %q", name, err, tc.want)
		}
	}
	write(strings.Replace(strings.Replace(base, "proxy_service:\n  enabled: true\n  proxy_protocol: \"off\"\n", "", 1),
		"auth_service:\n", "auth_service:\n  session_recording: proxy\n", 1))
	proc(start)
	if c, err := h.Config(); err != nil || c.Teleport.ProxyProtocol != "unspecified" || c.Teleport.RecordingMode != "proxy" {
		t.Errorf("proxy by default with no proxy_protocol, recording from the file: %+v, %v", c.Teleport, err)
	}
	// the box run's own configurations (the lab setup script) are ones the reader accepts, so a box day is not
	// spent on a refusal
	lab, err := os.ReadFile(filepath.Join("..", "spikes", "teleport-log", "lab.sh"))
	if err != nil {
		t.Skip("the lab setup script is not in this repository:", err)
	}
	for _, x := range []struct{ head, extra, services, rec string }{
		{"cat > /etc/teleport.yaml <<'EOF'\n", "", "auth,proxy,ssh", "unknown"},
		{"cat > /etc/teleport.yaml <<'EOF'\n", "  session_recording: proxy\n", "auth,proxy,ssh", "proxy"},
		{"cat > /etc/jctp-proxy.yaml <<EOF\n", "", "proxy", "unknown"},
	} {
		_, body, ok := strings.Cut(string(lab), x.head)
		body, _, ok2 := strings.Cut(body, "\nEOF\n")
		if !ok || !ok2 {
			t.Fatalf("lab.sh has no %q heredoc", x.head)
		}
		body = regexp.MustCompile(`(?m)^  data_dir: .*$`).ReplaceAllString(body+"\n", "  data_dir: "+data)
		body = strings.Replace(body, "  authentication:\n", x.extra+"  authentication:\n", 1)
		write(body)
		proc(start)
		c, err := h.Config()
		if err != nil {
			t.Errorf("lab.sh %s: %v", strings.TrimSpace(x.head), err)
			continue
		}
		if c.Level != "info" || strings.Join(c.Teleport.Services, ",") != x.services ||
			c.Teleport.RecordingMode != x.rec || c.Teleport.ProxyProtocol != "unspecified" {
			t.Errorf("lab.sh %s%s: %+v", strings.TrimSpace(x.head), x.extra, c.Teleport)
		}
	}
}
