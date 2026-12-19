package bastion

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const wgBin = "/usr/local/bin/warpgate"

type fakeWGHost struct {
	level   string
	configs int
}

func (h *fakeWGHost) Config() (Config, error) {
	h.configs++
	return Config{Text: []byte("ssh:\n  enable: true\n"), Version: "warpgate v0.32.0",
		Journal: Journal{RateIntervalS: 30, RateBurst: 10000}, Level: h.level}, nil
}

func (h *fakeWGHost) Level(string, string, string, int64) (string, error) { return h.level, nil }

// wgEntries: every line of the Warpgate spike's JSON log (v0.32.0), as journal entries of the Warpgate binary.
func wgEntries(t *testing.T) []Entry {
	raw, err := os.ReadFile("../evidence/2026-12-15-warpgate-log-spike.txt")
	if err != nil {
		t.Skip("spike evidence not present:", err)
	}
	var es []Entry
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "{") {
			es = append(es, entry(int64(len(es)+1), 412, wgBin, l))
		}
	}
	return es
}

func wgAdapter(k *kit, h Host) *Adapter {
	a := adapter(k, h)
	a.Source, a.Daemon, a.Unit = "warpgate", map[string]bool{wgBin: true}, "warpgate.service"
	return a
}

func TestWarpgateAdapterSealsWhatTheVerifierAccepts(t *testing.T) {
	k := newKit(t)
	a := wgAdapter(k, &fakeWGHost{level: "info"})
	if err := a.Run(context.Background(), &fakeSource{wgEntries(t)}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	recs := k.open(t)
	n := kinds(recs)
	for _, want := range []string{"bastion_config", "adapter_event:start", "bastion_line:login",
		"bastion_line:target_start", "bastion_line:target_end", "bastion_line:admin_change", "bastion_line:exec",
		"bastion_line:shell", "bastion_line:forward_request", "bastion_line:remote_forward",
		"bastion_line:target_refused", "bastion_line:unparsed", "adapter_event:preauth"} {
		if n[want] == 0 {
			t.Errorf("no %s record; records %v", want, n)
		}
	}
	for _, r := range recs {
		if r.Kind != "bastion_line" {
			continue
		}
		line, _ := r.V.Get("line")
		b, _ := base64.StdEncoding.DecodeString(line.Str)
		for _, never := range []string{"Client offers public key auth", "Recorded failed login attempt",
			`"message":"Session failed"`, `"message":"Closed session"`, "warpgate_common_http::logging"} {
			if strings.Contains(string(b), never) {
				t.Errorf("a pre-authentication line was sealed: %.120s", b)
			}
		}
	}
}

func TestWarpgateAdapterCountsUnderAnotherFilter(t *testing.T) {
	k := newKit(t)
	a := wgAdapter(k, &fakeWGHost{level: ""})
	if err := a.Run(context.Background(), &fakeSource{wgEntries(t)}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	if n["adapter_event:low_level"] != 1 {
		t.Errorf("no low_level count: %v", n)
	}
	for kind, c := range n {
		if strings.HasPrefix(kind, "bastion_line") && c > 0 {
			t.Errorf("%d %s sealed under a filter that is not the measured default", c, kind)
		}
	}
}

func TestWarpgateAdapterSplitAndReload(t *testing.T) {
	k := newKit(t)
	h := &fakeWGHost{level: "info"}
	a := wgAdapter(k, h)
	split := entry(1, 412, wgBin, `{"timestamp":"t","level":"info","target":"audit","message":"Authenticated","_ty`)
	split.LineBreak = "line-max"
	reload := entry(2, 412, wgBin, `{"timestamp":"t","level":"info","target":"warpgate::config","message":"Reloaded config"}`)
	if err := a.Run(context.Background(), &fakeSource{[]Entry{split, reload}}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	if n["adapter_event:split"] != 1 || n["adapter_event:reload"] != 1 || n["bastion_config"] != 2 || h.configs != 2 {
		t.Errorf("split and reload: %v, configs read %d", n, h.configs)
	}
}

// A line past the leaf's room never stops the adapter (box run 2026-12-15): a 60000-byte exec arrives in two parts at
// journald's LineMax; each is sealed cut to WarpgateLineCap as unparsed, and both are counted.
func TestWarpgateAdapterLongLine(t *testing.T) {
	k := newKit(t)
	a := wgAdapter(k, &fakeWGHost{level: "info"})
	long := `{"timestamp":"t","level":"info","target":"warpgate_protocol_ssh::server::session","message":"Exec command",` +
		`"command":"echo ` + strings.Repeat("x", 60000) + `"}`
	p1, p2 := entry(1, 412, wgBin, long[:49152]), entry(2, 412, wgBin, long[49152:])
	p1.LineBreak = "line-max"
	whole := entry(3, 412, wgBin, long) // a journal with a larger LineMax
	if err := a.Run(context.Background(), &fakeSource{[]Entry{p1, p2, whole}}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	if n["bastion_line:unparsed"] != 3 || n["adapter_event:split"] != 1 {
		t.Errorf("long line: %v", n)
	}
}

// A restart of Warpgate (its start line) reads the process again: a filter set at the restart stops the sealing, and
// the next restart under the default resumes it.
func TestWarpgateAdapterRestartReadsTheFilter(t *testing.T) {
	k := newKit(t)
	h := &fakeWGHost{level: "info"}
	a := wgAdapter(k, h)
	start := `{"timestamp":"t","level":"info","target":"warpgate::commands::run","message":"Warpgate","version":"v0.32.0"}`
	line := `{"timestamp":"t","level":"info","target":"warpgate::config","message":"Using config"}`
	es := []Entry{entry(1, 412, wgBin, line), entry(2, 413, wgBin, start), entry(3, 413, wgBin, line),
		entry(4, 414, wgBin, start), entry(5, 414, wgBin, line)}
	src := &fakeSource{es[:1]}
	if err := a.Run(context.Background(), src, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	for i, lvl := range []string{"", "info"} { // restart 1 under RUST_LOG, restart 2 under the default
		h.level = lvl
		for _, e := range es[1+2*i : 3+2*i] {
			if _, err := a.handle(e, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	if n["bastion_config"] != 3 || n["adapter_event:low_level"] != 1 || n["bastion_line:unparsed"] != 3 {
		t.Errorf("restarts: %v", n)
	}
}

// The host side, on Linux: a fake unit process tree (/proc/<pid>/exe, cmdline, environ) and fake systemctl,
// systemd-analyze and warpgate commands.
func TestWarpgateHostConfig(t *testing.T) {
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
	bin := script("warpgate", `echo "warpgate v0.32.0"`)
	other := script("conmon", `exit 0`)
	h := Warpgate{Unit: "warpgate.service", Binary: bin, Proc: filepath.Join(dir, "proc"),
		Systemctl: script("systemctl", `echo 412`), Analyze: script("systemd-analyze", `echo "[Journal]"`)}
	cfg := filepath.Join(dir, "warpgate.yaml")
	if err := os.WriteFile(cfg, []byte("ssh:\n  enable: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	proc := func(exe string, args []string, env ...string) {
		p := filepath.Join(dir, "proc", "412")
		_ = os.RemoveAll(p)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, filepath.Join(p, "exe")); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(p, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o600)
		_ = os.WriteFile(filepath.Join(p, "environ"), []byte(strings.Join(env, "\x00")), 0o600)
	}
	run := []string{bin, "--config", cfg, "--log-format", "json", "run"}
	proc(bin, run, "HOME=/root")
	c, err := h.Config()
	if err != nil || c.Level != "info" || c.Version != "warpgate v0.32.0" || !strings.Contains(string(c.Text), "RUST_LOG: unset") {
		t.Fatalf("the measured default: %+v, %v", c, err)
	}
	proc(bin, run, "RUST_LOG=warpgate_protocol_ssh::server::session=warn")
	if c, err := h.Config(); err != nil || c.Level != "" {
		t.Errorf("RUST_LOG set: level %q, %v", c.Level, err)
	}
	proc(bin, append(run[:len(run):len(run)], "-d"))
	if c, err := h.Config(); err != nil || c.Level != "" {
		t.Errorf("--debug: level %q, %v", c.Level, err)
	}
	proc(other, run)
	if _, err := h.Config(); err == nil || !strings.Contains(err.Error(), "host unit") {
		t.Errorf("a unit that runs another executable (a container runtime): %v", err)
	}
	proc(bin, []string{bin, "-dc", cfg, "--log-format", "json", "run"})
	if _, err := h.Config(); err == nil || !strings.Contains(err.Error(), "combines short options") {
		t.Errorf("combined short options: %v", err)
	}
	proc(bin, []string{bin, "--config", cfg, "run"})
	if _, err := h.Config(); err == nil || !strings.Contains(err.Error(), "--log-format json") {
		t.Errorf("text log format: %v", err)
	}
}
