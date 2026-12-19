package bastion

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TeleportInfo is what a Teleport bastion_config adds (SPEC-formats 10.9, Teleport, red team T1, T2, T10), and what
// the adapter selects lines by.
type TeleportInfo struct {
	Services      []string // the enabled services, in the record's names
	HostUUID      string
	RecordingMode string // node, node-sync, proxy, proxy-sync, off, or unknown when not in this host's file
	ProxyProtocol string // on, off, unspecified
	PID, UID      int64  // the unit's main process and its user
}

// TeleportHost is the Host of a Teleport bastion: it also names the unit's main process and asks the running
// process for its log level through Teleport's debug service.
type TeleportHost interface {
	Host
	MainPID() (int64, error)
	PollLevel() (string, error) // the level the debug service reports, such as INFO
}

// Teleport reads a Teleport bastion's configuration (case V7): the unit's process, its command line and environment,
// the configuration file, the host id in the data directory, and `teleport version`. Only Teleport run as a host
// systemd unit from its binary is served, as for Warpgate (W1).
type Teleport struct {
	Unit      string // the systemd unit, teleport.service
	Binary    string // the Teleport binary the unit runs, as the journal's _EXE names it
	Systemctl string
	Analyze   string
	Proc      string        // /proc; tests give their own tree
	Timeout   time.Duration // for a poll of the debug service; 10 s when 0

	file    string // the configuration file the running process was started with, for the poll
	dataDir string // its data directory, which holds the debug service's socket
}

// tpServices maps the configuration's sections to the record's names, with Teleport's defaults (fileconf.go:482).
var tpServices = []struct {
	section, name string
	def           bool
}{
	{"auth_service", "auth", true}, {"proxy_service", "proxy", true}, {"ssh_service", "ssh", true},
	{"kubernetes_service", "kube", false}, {"db_service", "db", false}, {"app_service", "app", false},
	{"windows_desktop_service", "windows_desktop", false}, {"discovery_service", "discovery", false},
}

var (
	reTPLevel   = regexp.MustCompile(`(?m)^Current log level "([A-Z]+)"\s*$`)
	reTPUUIDStr = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reTPUid     = regexp.MustCompile(`(?m)^Uid:\s+([0-9]+)`)
	reTPSecretV = regexp.MustCompile(`(?i)token|secret|password|key`)
)

// MainPID implements TeleportHost.
func (h *Teleport) MainPID() (int64, error) {
	out, _, err := run(or(h.Systemctl, "systemctl"), "show", h.Unit, "-p", "MainPID", "--value")
	pid, perr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || perr != nil || pid <= 0 {
		return 0, fmt.Errorf("the unit %s is not running (systemctl show -p MainPID gave %q): start Teleport first, "+
			"the adapter reads the running process", h.Unit, strings.TrimSpace(string(out)))
	}
	return pid, nil
}

// PollLevel implements TeleportHost: `teleport debug get-log-level` against the running process's configuration.
func (h *Teleport) PollLevel() (string, error) {
	if h.file == "" {
		return "", errors.New("the configuration has not been read yet")
	}
	t := h.Timeout
	if t == 0 {
		t = 10 * time.Second
	}
	// The answer is about the process holding the debug socket, which need not be the one writing the log: after a
	// reload the forked process can take the socket while the old one keeps writing at its own level (box run
	// 2026-12-16). The poll counts only when the unit's main process holds the socket before and after it.
	pid, err := h.MainPID()
	if err != nil {
		return "", err
	}
	if err := h.holdsDebugSocket(pid); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), t)
	defer cancel()
	var out, errb bytes.Buffer
	c := exec.CommandContext(ctx, h.Binary, "debug", "get-log-level", "-c", h.file)
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("teleport debug get-log-level: %v: %s", err, strings.TrimSpace(errb.String()))
	}
	m := reTPLevel.FindSubmatch(out.Bytes())
	if m == nil {
		return "", fmt.Errorf("teleport debug get-log-level printed no level: %q", strings.TrimSpace(out.String()))
	}
	if err := h.holdsDebugSocket(pid); err != nil {
		return "", err
	}
	return string(m[1]), nil
}

// holdsDebugSocket checks that pid holds the listening socket <data_dir>/debug.sock: the socket's inodes from
// /proc/net/unix, then the process's descriptors.
func (h *Teleport) holdsDebugSocket(pid int64) error {
	proc := or(h.Proc, "/proc")
	sock := filepath.Join(h.dataDir, "debug.sock")
	raw, err := os.ReadFile(filepath.Join(proc, "net", "unix"))
	if err != nil {
		return fmt.Errorf("reading %s/net/unix for the debug socket: %v", proc, err)
	}
	inodes := map[string]bool{}
	for _, l := range strings.Split(string(raw), "\n")[1:] {
		// Num RefCount Protocol Flags Type St Inode Path; Flags 00010000 is a listening socket
		if f := strings.Fields(l); len(f) == 8 && f[7] == sock && f[3] == "00010000" {
			inodes["socket:["+f[6]+"]"] = true
		}
	}
	if len(inodes) == 0 {
		return fmt.Errorf("no process listens on Teleport's debug socket %s: the level cannot be asked", sock)
	}
	fds := filepath.Join(proc, strconv.FormatInt(pid, 10), "fd")
	holds := func(fds string) bool {
		ents, _ := os.ReadDir(fds)
		for _, e := range ents {
			if l, err := os.Readlink(filepath.Join(fds, e.Name())); err == nil && inodes[l] {
				return true
			}
		}
		return false
	}
	if _, err := os.ReadDir(fds); err != nil {
		return fmt.Errorf("reading %s: %v", fds, err)
	}
	if !holds(fds) {
		return fmt.Errorf("Teleport's debug socket %s is held by another process than the unit's main process (pid %d), "+
			"as after a reload: its answer is not the level of the process writing the log", sock, pid)
	}
	// During a reload the old and the new process both hold it (box run 2 2026-12-16): the answer comes from either,
	// while the old one may still write at another level. The main process must hold it alone.
	procs, err := os.ReadDir(proc)
	if err != nil {
		return fmt.Errorf("reading %s: %v", proc, err)
	}
	self := strconv.FormatInt(pid, 10)
	for _, p := range procs {
		if n := p.Name(); n != self && n != "self" && n != "thread-self" && isDigits(n) && holds(filepath.Join(proc, n, "fd")) {
			return fmt.Errorf("Teleport's debug socket %s is held by pid %s as well as the unit's main process (pid %d), "+
				"as during a reload: its answer may come from either, and the old process may still write at another "+
				"level", sock, n, pid)
		}
	}
	return nil
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// Level implements Host: Teleport's level is the process's, read in Config and polled at each heartbeat.
func (h *Teleport) Level(user, addr, laddr string, lport int64) (string, error) { return "info", nil }

// Config implements Host.
func (h *Teleport) Config() (Config, error) {
	pidN, err := h.MainPID()
	if err != nil {
		return Config{}, err
	}
	pid := strconv.FormatInt(pidN, 10)
	proc := filepath.Join(or(h.Proc, "/proc"), pid)
	exe, err := os.Readlink(filepath.Join(proc, "exe"))
	if err != nil {
		return Config{}, fmt.Errorf("reading the unit's process %s: %v (the adapter runs as root)", pid, err)
	}
	if exe != h.Binary {
		return Config{}, fmt.Errorf("the unit %s runs %s, not the Teleport binary %s: the adapter serves Teleport "+
			"run as a host unit from its binary only, because in a container the journal names the container "+
			"runtime and no trusted field tells Teleport's lines from others (section 10.9). Run Teleport as a "+
			"systemd unit on the host, or give -exe the binary the unit runs", h.Unit, exe, h.Binary)
	}
	read := func(n string) ([]byte, error) { return os.ReadFile(filepath.Join(proc, n)) }
	cmd, err := read("cmdline")
	if err != nil {
		return Config{}, err
	}
	env, err := read("environ")
	if err != nil {
		return Config{}, err
	}
	status, err := read("status")
	if err != nil {
		return Config{}, err
	}
	um := reTPUid.FindSubmatch(status)
	if um == nil {
		return Config{}, fmt.Errorf("no Uid line in %s/status", proc)
	}
	uid, _ := strconv.ParseInt(string(um[1]), 10, 64)
	args := strings.Split(strings.TrimRight(string(cmd), "\x00"), "\x00")
	vars := map[string]string{}
	var names []string
	for _, kv := range bytes.Split(env, []byte{0}) {
		if k, v, ok := strings.Cut(string(kv), "="); ok {
			vars[k] = v
			if strings.HasPrefix(k, "TELEPORT_") {
				names = append(names, k)
			}
		}
	}
	if _, ok := vars["TELEPORT_CONFIG"]; ok {
		return Config{}, errors.New("Teleport takes its configuration from TELEPORT_CONFIG: the adapter reads a " +
			"configuration file only (section 10.9). Write the configuration to a file and start Teleport with -c")
	}
	file, dataDir, level := "/etc/teleport.yaml", "", "info"
	if v, ok := vars["TELEPORT_CONFIG_FILE"]; ok {
		file = v
	}
	shown := make([]string, len(args))
	copy(shown, args)
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() (string, bool) {
			if i+1 < len(args) {
				i++
				return args[i], true
			}
			return "", false
		}
		name, val, hasVal := strings.Cut(a, "=")
		if reTPSecretV.MatchString(name) && strings.HasPrefix(a, "--") {
			if hasVal {
				shown[i] = name + fmt.Sprintf("=<redacted, %d bytes>", len(val))
			} else if i+1 < len(args) {
				shown[i+1] = fmt.Sprintf("<redacted, %d bytes>", len(args[i+1]))
			}
		}
		switch {
		case a == "-c" || a == "--config":
			if v, ok := next(); ok {
				file = v
			}
		case name == "--config" && hasVal:
			file = val
		case name == "--config-string":
			return Config{}, errors.New("Teleport runs with --config-string: the adapter reads a configuration " +
				"file only (section 10.9). Write the configuration to a file and start Teleport with -c")
		case a == "--data-dir":
			if v, ok := next(); ok {
				dataDir = v
			}
		case name == "--data-dir" && hasVal:
			dataDir = val
		case a == "-d" || a == "--debug":
			level = ""
		case a == "--no-debug-service":
			return Config{}, errors.New("Teleport runs with --no-debug-service: the adapter asks the debug service " +
				"for the log level at every heartbeat and cannot see a lowered level without it (section 10.9, red " +
				"team T5). Remove --no-debug-service from the unit and restart Teleport")
		case a == "-r" || name == "--roles":
			return Config{}, errors.New("Teleport's services are given on its command line (--roles): the adapter " +
				"reads them from the configuration file (section 10.9). Enable the services in the file instead")
		case len(a) > 2 && a[0] == '-' && a[1] != '-':
			return Config{}, fmt.Errorf("Teleport's command line combines short options (%q): the adapter reads -c "+
				"and -d only as separate arguments. Write them apart in the unit's ExecStart", a)
		}
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(proc, "cwd", file)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return Config{}, fmt.Errorf("Teleport's configuration file: %v", err)
	}
	y, err := readTeleportYAML(raw)
	if err != nil {
		return Config{}, err
	}
	v := y.vals
	if o := v["teleport.log.output"]; o != "" && o != "stderr" {
		return Config{}, fmt.Errorf("Teleport logs to %q: the adapter reads its log from the journal, written to "+
			"stderr (section 10.9). Set teleport.log.output to stderr", o)
	}
	if v["teleport.log.format.output"] != "json" {
		return Config{}, errors.New("Teleport's log is not JSON: the adapter reads the JSON log only (section " +
			"10.9). Set teleport.log.format.output to json")
	}
	if _, ok := y.seqs["teleport.log.format.extra_fields"]; ok || v["teleport.log.format.extra_fields"] != "" {
		return Config{}, errors.New("teleport.log.format.extra_fields is set: the adapter reads the members " +
			"Teleport writes by default only (section 10.9). Remove extra_fields")
	}
	if s := v["teleport.log.severity"]; s != "" && !strings.EqualFold(s, "info") {
		level = "" // a severity other than INFO: lines are counted, not sealed
	}
	if e, ok := v["debug_service.enabled"]; ok {
		if on, err := tpBool(e); err != nil || !on {
			return Config{}, errors.New("Teleport's debug service is disabled (debug_service.enabled): the adapter " +
				"asks it for the log level at every heartbeat (section 10.9, red team T5). Enable it and restart")
		}
	}
	info := TeleportInfo{PID: pidN, UID: uid}
	enabled := map[string]bool{}
	for _, s := range tpServices {
		on := s.def
		if e, ok := v[s.section+".enabled"]; ok {
			if on, err = tpBool(e); err != nil {
				return Config{}, fmt.Errorf("%s.enabled: %v", s.section, err)
			}
		}
		if on {
			enabled[s.section] = true
			info.Services = append(info.Services, s.name)
		}
	}
	for k, e := range v {
		if sec, ok := strings.CutSuffix(k, ".enabled"); ok && strings.HasSuffix(sec, "_service") &&
			!strings.Contains(sec, ".") && sec != "debug_service" && !enabled[sec] {
			known := false
			for _, s := range tpServices {
				known = known || s.section == sec
			}
			if on, _ := tpBool(e); on && !known {
				return Config{}, fmt.Errorf("Teleport runs %s, which the adapter has not measured (section 10.9): "+
					"its events would be sealed without a reading", sec)
			}
		}
	}
	sort.Strings(info.Services)
	if len(info.Services) == 0 {
		return Config{}, errors.New("Teleport's configuration enables no service")
	}
	info.RecordingMode = "unknown"
	if enabled["auth_service"] {
		m := v["auth_service.session_recording_config.mode"]
		if m == "" {
			m = v["auth_service.session_recording"]
		}
		switch m {
		case "":
		case "node", "node-sync", "proxy", "proxy-sync", "off":
			info.RecordingMode = m
		default:
			return Config{}, fmt.Errorf("auth_service.session_recording %q is not a recording mode", m)
		}
	}
	info.ProxyProtocol = "unspecified"
	var modes []string
	for _, s := range []string{"auth_service", "proxy_service"} {
		if enabled[s] {
			modes = append(modes, v[s+".proxy_protocol"])
		}
	}
	if len(modes) > 0 {
		info.ProxyProtocol = "off"
		for _, m := range modes {
			switch m {
			case "off":
			case "on":
				if info.ProxyProtocol == "off" {
					info.ProxyProtocol = "on"
				}
			case "":
				info.ProxyProtocol = "unspecified"
			default:
				return Config{}, fmt.Errorf("proxy_protocol %q is not on or off", m)
			}
		}
	}
	if dataDir == "" {
		dataDir = v["teleport.data_dir"]
	}
	if dataDir == "" {
		dataDir = "/var/lib/teleport"
	}
	hu, err := os.ReadFile(filepath.Join(dataDir, "host_uuid"))
	info.HostUUID = strings.TrimSpace(string(hu))
	if err != nil || !reTPUUIDStr.MatchString(info.HostUUID) {
		return Config{}, fmt.Errorf("Teleport's host id (%s/host_uuid): %v", dataDir, err)
	}
	sort.Strings(names)
	var envShown []string
	for _, k := range names {
		if reTPSecretV.MatchString(k) {
			envShown = append(envShown, fmt.Sprintf("%s=<redacted, %d bytes>", k, len(vars[k])))
		} else {
			envShown = append(envShown, k+"="+vars[k])
		}
	}
	text := append(y.text, fmt.Sprintf("\n# jumpcheck-bastion: command line: %s\n# jumpcheck-bastion: environment: %s\n",
		strings.Join(shown, " "), strings.Join(envShown, " "))...)
	ver, _, err := run(h.Binary, "version")
	vl := strings.TrimSpace(strings.SplitN(string(ver), "\n", 2)[0])
	if f := strings.Fields(vl); err == nil && len(f) >= 2 && f[0] == "Teleport" {
		vl = f[0] + " " + f[1] // "Teleport v18.11.10", without the git and go versions
	} else {
		return Config{}, fmt.Errorf("%s version gave no version line", h.Binary)
	}
	j, err := SSHD{Unit: h.Unit, Systemctl: h.Systemctl, Analyze: h.Analyze}.journal()
	if err != nil {
		return Config{}, err
	}
	h.file, h.dataDir = file, dataDir
	return Config{Text: text, Version: vl, Journal: j, Level: level, Teleport: &info}, nil
}
