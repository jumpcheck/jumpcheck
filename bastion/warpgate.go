package bastion

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Warpgate reads a Warpgate bastion's configuration (SPEC-formats 10.9, Warpgate, case V6): the running unit's
// process, its command line and environment, the configuration file it was started with, and `warpgate version`
// (v0.32.0 has no --version).
// Only Warpgate run as a host systemd unit from its binary is served (operator 2026-12-15): in a container the
// journal names the container runtime as _EXE, so no trusted field singles out Warpgate's lines.
type Warpgate struct {
	Unit      string // the systemd unit, warpgate.service
	Binary    string // the Warpgate binary the unit runs, as the journal's _EXE names it
	Systemctl string
	Analyze   string
	Proc      string // /proc; tests give their own tree
}

// reDebug is Warpgate's -d/--debug, which raises its filter (warpgate=debug writes channel data, red team W5).
var reDebug = regexp.MustCompile(`^(?:-d+|--debug)$`)

// Config implements Host.
func (h Warpgate) Config() (Config, error) {
	out, _, err := run(or(h.Systemctl, "systemctl"), "show", h.Unit, "-p", "MainPID", "--value")
	pid := strings.TrimSpace(string(out))
	if err != nil || pid == "" || pid == "0" {
		return Config{}, fmt.Errorf("the unit %s is not running (systemctl show -p MainPID gave %q): start Warpgate "+
			"first, the adapter reads the running process", h.Unit, pid)
	}
	proc := filepath.Join(or(h.Proc, "/proc"), pid)
	exe, err := os.Readlink(filepath.Join(proc, "exe"))
	if err != nil {
		return Config{}, fmt.Errorf("reading the unit's process %s: %v (the adapter runs as root)", pid, err)
	}
	if exe != h.Binary {
		return Config{}, fmt.Errorf("the unit %s runs %s, not the Warpgate binary %s: the adapter serves Warpgate "+
			"run as a host unit from its binary only, because in a container the journal names the container "+
			"runtime and no trusted field tells Warpgate's lines from others (section 10.9). Run Warpgate as a "+
			"systemd unit on the host, or give -exe the binary the unit runs", h.Unit, exe, h.Binary)
	}
	cmd, err := os.ReadFile(filepath.Join(proc, "cmdline"))
	if err != nil {
		return Config{}, err
	}
	env, err := os.ReadFile(filepath.Join(proc, "environ"))
	if err != nil {
		return Config{}, err
	}
	args := strings.Split(strings.TrimRight(string(cmd), "\x00"), "\x00")
	vars := map[string]string{}
	for _, kv := range bytes.Split(env, []byte{0}) {
		if k, v, ok := strings.Cut(string(kv), "="); ok {
			vars[k] = v
		}
	}
	file, level := "/etc/warpgate.yaml", "info"
	if v, ok := vars["WARPGATE_CONFIG"]; ok {
		file = v
	}
	if _, ok := vars["RUST_LOG"]; ok {
		level = "" // RUST_LOG replaces Warpgate's filter whole (W5)
	}
	json := false
	for i, a := range args {
		switch {
		case (a == "--config" || a == "-c") && i+1 < len(args):
			file = args[i+1]
		case strings.HasPrefix(a, "--config="):
			file = strings.TrimPrefix(a, "--config=")
		case a == "--log-format" && i+1 < len(args):
			json = args[i+1] == "json"
		case strings.HasPrefix(a, "--log-format="):
			json = a == "--log-format=json"
		case reDebug.MatchString(a):
			level = ""
		case len(a) > 2 && a[0] == '-' && a[1] != '-':
			return Config{}, fmt.Errorf("Warpgate's command line combines short options (%q): the adapter reads "+
				"-c, -d and --log-format only as separate arguments, so it cannot tell the filter or the file. "+
				"Write them apart in the unit's ExecStart", a)
		}
	}
	if !json {
		return Config{}, errors.New("Warpgate runs without --log-format json: the adapter reads its JSON log only " +
			"(section 10.9). Add --log-format json to the unit's ExecStart and restart Warpgate")
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(proc, "cwd", file) // relative to Warpgate's own working directory
	}
	text, err := os.ReadFile(file)
	if err != nil {
		return Config{}, fmt.Errorf("Warpgate's configuration file: %v", err)
	}
	rust := "unset"
	if v, ok := vars["RUST_LOG"]; ok {
		rust = v
	}
	text = append(text, fmt.Sprintf("\n# jumpcheck-bastion: command line: %s\n# jumpcheck-bastion: RUST_LOG: %s\n",
		strings.Join(args, " "), rust)...)
	ver, _, err := run(h.Binary, "version")
	v := strings.TrimSpace(strings.SplitN(string(ver), "\n", 2)[0])
	if err != nil || v == "" || len(v) > 64 {
		return Config{}, fmt.Errorf("%s version gave no version line", h.Binary)
	}
	j, err := SSHD{Unit: h.Unit, Systemctl: h.Systemctl, Analyze: h.Analyze}.journal()
	if err != nil {
		return Config{}, err
	}
	return Config{Text: text, Version: v, Journal: j, Level: level}, nil
}

// Level implements Host: Warpgate's level is the daemon's, read in Config.
func (h Warpgate) Level(user, addr, laddr string, lport int64) (string, error) { return "info", nil }
