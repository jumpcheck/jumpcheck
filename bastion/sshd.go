package bastion

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

// Journal is what the journal may drop or forget (bastion_config.journal).
type Journal struct {
	RateIntervalS, RateBurst, RetentionS int64
}

// Config is the bastion's effective configuration as the adapter read it (a bastion_config record).
type Config struct {
	Text    []byte // `sshd -T`
	Version string // `sshd -V`
	Journal Journal
	// Level is Warpgate's: "info" when its log filter is the measured default, "" otherwise (section 10.9,
	// Warpgate: no session line is sealed then, only low_level counts). OpenSSH's level comes from Text.
	Level string
	// Teleport is a Teleport bastion's coverage and process (section 10.9, Teleport); nil for the others.
	Teleport *TeleportInfo
}

// Host reads the bastion's configuration and computes one connection's effective LogLevel. The real host runs sshd,
// systemctl and systemd-analyze; tests give their own.
type Host interface {
	Config() (Config, error)
	Level(user, addr, laddr string, lport int64) (string, error) // "verbose", "debug1", or "" below VERBOSE
}

// options reads `sshd -T` output: lowercase keys, the first value of each.
func options(text []byte) map[string]string {
	o := map[string]string{}
	for _, l := range strings.Split(string(text), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		k = strings.ToLower(k)
		if _, seen := o[k]; !seen && k != "" {
			o[k] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return o
}

// Allows names what the configuration lets a client do that leaves no target in the log (section 10.9: the verdict
// says "targets incomplete" when any is set), and whether forwards are limited to a list.
func Allows(text []byte) (allows []string, permitOpen bool) {
	o := options(text)
	fwd := o["disableforwarding"] != "yes"
	add := func(name string, on bool) {
		if on {
			allows = append(allows, name)
		}
	}
	add("shell", o["forcecommand"] == "" || o["forcecommand"] == "none")
	add("tty", o["permittty"] != "no")
	add("remote_forward", fwd && (o["allowtcpforwarding"] == "yes" || o["allowtcpforwarding"] == "all" ||
		o["allowtcpforwarding"] == "remote") && o["permitlisten"] != "none")
	add("streamlocal", fwd && o["allowstreamlocalforwarding"] != "no" && o["allowstreamlocalforwarding"] != "")
	add("tunnel", o["permittunnel"] != "no" && o["permittunnel"] != "")
	add("x11", fwd && o["x11forwarding"] == "yes")
	add("agent", fwd && o["allowagentforwarding"] == "yes")
	sort.Strings(allows)
	return allows, o["permitopen"] != "" && o["permitopen"] != "any"
}

// LevelOf maps an sshd LogLevel to a record level: DEBUG to DEBUG3 write every debug1 line, so they are debug1.
func LevelOf(sshd string) string {
	switch strings.ToUpper(sshd) {
	case "VERBOSE":
		return "verbose"
	case "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3":
		return "debug1"
	}
	return ""
}

// SSHD is the real host.
type SSHD struct {
	Sshd, Systemctl, Analyze string // paths; "" means the name on PATH
	Unit                     string // the daemon's unit, for its own rate limit (ssh.service, sshd.service)
	File                     string // sshd's configuration file; "" means sshd's default
}

// args puts -f FILE in front of an sshd command line when a file is set.
func (h SSHD) args(a ...string) []string {
	if h.File != "" {
		return append([]string{"-f", h.File}, a...)
	}
	return a
}

func or(p, d string) string {
	if p == "" {
		return d
	}
	return p
}

func run(path string, args ...string) ([]byte, []byte, error) {
	var out, errb bytes.Buffer
	c := exec.Command(path, args...)
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	return out.Bytes(), errb.Bytes(), err
}

// Config runs `sshd -T` (root: it reads the host keys), `sshd -V`, and reads the journal's rate limit for the unit
// and journald's retention.
func (h SSHD) Config() (Config, error) {
	text, stderr, err := run(or(h.Sshd, "sshd"), h.args("-T")...)
	if err != nil {
		return Config{}, fmt.Errorf("sshd -T: %v: %s (the adapter runs as root on the bastion host)", err,
			bytes.TrimSpace(stderr))
	}
	_, ver, _ := run(or(h.Sshd, "sshd"), "-V")
	v := strings.TrimSpace(strings.SplitN(string(ver), "\n", 2)[0])
	if v == "" || len(v) > 64 {
		return Config{}, errors.New("sshd -V gave no version line")
	}
	v, _, _ = strings.Cut(v, ",") // "OpenSSH_9.2p1 Debian-2+deb12u7, OpenSSL 3.0.15 ..."
	j, err := h.journal()
	if err != nil {
		return Config{}, err
	}
	return Config{Text: text, Version: v, Journal: j}, nil
}

// journal: journald.conf's RateLimitIntervalSec, RateLimitBurst and MaxRetentionSec, overridden by the unit's
// LogRateLimitIntervalUSec and LogRateLimitBurst when those are set (systemd shows 0 when they are not).
func (h SSHD) journal() (Journal, error) {
	j := Journal{RateIntervalS: 30, RateBurst: 10000}
	conf, _, err := run(or(h.Analyze, "systemd-analyze"), "cat-config", "systemd/journald.conf")
	if err != nil {
		return j, errors.New("systemd-analyze cat-config systemd/journald.conf failed: the adapter needs systemd's journal")
	}
	for _, l := range strings.Split(string(conf), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		switch k {
		case "RateLimitIntervalSec":
			j.RateIntervalS, err = seconds(v)
		case "RateLimitBurst":
			j.RateBurst, err = strconv.ParseInt(v, 10, 64)
		case "MaxRetentionSec":
			j.RetentionS, err = seconds(v)
		}
		if err != nil {
			return j, fmt.Errorf("journald.conf %s=%s: %v", k, v, err)
		}
	}
	if h.Unit != "" {
		out, _, err := run(or(h.Systemctl, "systemctl"), "show", h.Unit, "-p", "LogRateLimitIntervalUSec",
			"-p", "LogRateLimitBurst")
		if err != nil {
			return j, fmt.Errorf("systemctl show %s failed", h.Unit)
		}
		for _, l := range strings.Split(string(out), "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
			switch k {
			case "LogRateLimitIntervalUSec":
				if s, err := seconds(v); err == nil && s > 0 {
					j.RateIntervalS = s
				}
			case "LogRateLimitBurst":
				if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
					j.RateBurst = n
				}
			}
		}
	}
	if j.RateIntervalS == 0 {
		j.RateBurst = 0 // an interval of 0 turns rate limiting off
	}
	return j, nil
}

// seconds reads a systemd time span ("30s", "1min 30s", "2h", "0", "infinity" as 0).
func seconds(v string) (int64, error) {
	v = strings.TrimSpace(v)
	if v == "" || v == "0" || v == "infinity" {
		return 0, nil
	}
	units := map[string]float64{"us": 1e-6, "usec": 1e-6, "ms": 1e-3, "msec": 1e-3, "s": 1, "sec": 1, "second": 1,
		"seconds": 1, "m": 60, "min": 60, "minute": 60, "minutes": 60, "h": 3600, "hr": 3600, "hour": 3600,
		"hours": 3600, "d": 86400, "day": 86400, "days": 86400, "w": 604800, "week": 604800, "weeks": 604800,
		"month": 2629800, "months": 2629800, "y": 31557600, "year": 31557600, "years": 31557600}
	var total float64
	for _, part := range strings.Fields(v) {
		i := strings.IndexFunc(part, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
		num, unit := part, "s"
		if i >= 0 {
			num, unit = part[:i], part[i:]
		}
		n, err := strconv.ParseFloat(num, 64)
		f, ok := units[unit]
		if err != nil || !ok {
			return 0, fmt.Errorf("not a time span: %q", v)
		}
		total += n * f
	}
	return int64(total), nil
}

// Level runs `sshd -T -C` for one connection, Match blocks included.
func (h SSHD) Level(user, addr, laddr string, lport int64) (string, error) {
	if strings.ContainsAny(user, ",= ") || strings.ContainsAny(addr, ", ") {
		return "", errors.New("a user or address sshd -C cannot take")
	}
	spec := "user=" + user + ",addr=" + addr + ",host=" + addr
	if laddr != "" {
		spec += ",laddr=" + laddr + ",lport=" + strconv.FormatInt(lport, 10)
	}
	out, stderr, err := run(or(h.Sshd, "sshd"), h.args("-T", "-C", spec)...)
	if err != nil {
		return "", fmt.Errorf("sshd -T -C: %v: %s", err, bytes.TrimSpace(stderr))
	}
	return LevelOf(options(out)["loglevel"]), nil
}
