//go:build linux

package node

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jumpcheck/jumpcheck/node/sandbox"
	"golang.org/x/sys/unix"
)

// MonitorStart is section 2 step 1: every inherited descriptor close-on-exec before anything is opened (MW-7), the
// monitor not dumpable, its OOM score lowered (MW-15). The OOM score needs CAP_SYS_RESOURCE; without it the unit's
// OOMScoreAdjust does the same, so a failure there only warns.
func MonitorStart() error {
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return fmt.Errorf("close_range: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("dumpable: %w", err)
	}
	if b, err := os.ReadFile("/proc/self/oom_score_adj"); err == nil {
		if v, _ := strconv.Atoi(strings.TrimSpace(string(b))); v > -500 {
			if err := os.WriteFile("/proc/self/oom_score_adj", []byte("-500"), 0); err != nil {
				fmt.Fprintln(os.Stderr, "WARNING: the monitor's OOM score stays", v,
					"(set OOMScoreAdjust=-500 in the unit):", err)
			}
		}
	}
	return nil
}

// probe is the isolation probe (SPEC-node-split 6.4): a canary worker tests each layer before the next one is
// applied. Namespaces are tried first; the distinct uid only where they are refused and a uid is configured.
func probe(sp *spawner, o SplitOptions) (Isolation, separation, error) {
	pf := o.ProbeFile
	if pf == "" {
		d, err := os.MkdirTemp("", "jc-probe")
		if err != nil {
			return Isolation{}, sepNone, err
		}
		defer os.RemoveAll(d)
		pf = filepath.Join(d, "monitor-only")
		if err := os.WriteFile(pf, []byte("x"), 0o600); err != nil {
			return Isolation{}, sepNone, err
		}
	}
	var iso Isolation
	var sep separation
	var why []string
	if !o.noNS {
		r, err := sp.canary(sepNS, pf)
		if err != nil {
			why = append(why, "namespaces: "+err.Error())
		}
		iso = r
		if len(r.NS) == 4 {
			sep = sepNS
		} else if err == nil {
			why = append(why, "namespaces: only ["+strings.Join(r.NS, ",")+"]")
		}
	}
	if sep == sepNone && o.WorkerUID > 0 {
		sp.uid, sp.gid = o.WorkerUID, o.WorkerGID
		r, err := sp.canary(sepUID, pf)
		if err != nil {
			why = append(why, "distinct uid: "+err.Error())
		} else if r.UIDSeparated {
			iso, sep = r, sepUID
		} else {
			why = append(why, "distinct uid: the canary was not separated")
		}
	} else if sep == sepNone {
		why = append(why, "no worker uid configured for the fallback")
	}
	iso.Mode = "split"
	switch {
	case sep == sepNone:
		return iso, sep, fmt.Errorf("sandbox_unavailable: no worker separation (%s)", strings.Join(why, "; "))
	case iso.LandlockABI < 1:
		return iso, sep, errors.New("sandbox_unavailable: Landlock did not confine the canary")
	case !iso.Seccomp:
		return iso, sep, errors.New("sandbox_unavailable: seccomp did not kill the canary's denied call")
	}
	return iso, sep, nil
}

// canary starts one canary with the given separation and reads its report.
func (sp *spawner) canary(sep separation, probeFile string) (Isolation, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0") // the monitor's own loopback: a separated network cannot reach it
	if err != nil {
		return Isolation{}, err
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	r, w, err := os.Pipe()
	if err != nil {
		return Isolation{}, err
	}
	defer r.Close()
	var stderr strings.Builder
	cmd := &exec.Cmd{Path: sp.path(), Args: []string{"jumpcheck-node", "canary", port, probeFile},
		Env: []string{"TZ=UTC", workerGODEBG}, Stdout: w, Stderr: &stderr, SysProcAttr: sp.attr(sep)}
	if err := cmd.Start(); err != nil { // short-lived, and killed below if it does not finish
		w.Close()
		return Isolation{}, err
	}
	w.Close()
	lines := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		lines[k] = v
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	select {
	case <-wait:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-wait
		return Isolation{}, errors.New("the canary did not finish")
	}
	if lines["ns"] == "" {
		return Isolation{}, fmt.Errorf("the canary reported nothing: %s", strings.TrimSpace(stderr.String()))
	}
	var iso Isolation
	theirs := strings.Fields(lines["ns"])
	for i, name := range nsNames {
		mine, _ := os.Readlink("/proc/self/ns/" + name)
		if i >= len(theirs) || theirs[i] == mine || mine == "" {
			continue
		}
		switch {
		case name == "net" && lines["connect"] != "false":
		case name == "pid" && lines["pid1"] != "true":
		default:
			iso.NS = append(iso.NS, name)
		}
	}
	if sep == sepUID {
		uid, err := strconv.ParseUint(lines["uid"], 10, 32)
		iso.UIDSeparated = err == nil && uint32(uid) == sp.uid && uint32(uid) != uint32(os.Getuid()) && lines["open"] == "false"
	}
	if f := strings.Fields(lines["landlock"]); len(f) == 2 && f[1] == "true" {
		iso.LandlockABI, _ = strconv.Atoi(f[0])
	}
	ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
	_, applied := lines["seccomp"]
	_, survived := lines["survived"]
	iso.Seccomp = applied && !survived && ws.Signaled() && ws.Signal() == syscall.SIGSYS
	return iso, nil
}

var nsNames = []string{"user", "net", "pid", "ipc"}

// CanaryMain is the canary of the isolation probe: it reports each layer on descriptor 1 before applying the next,
// and ends with a denied call that must kill it. os.Args: "canary", the monitor's loopback port, the monitor's file.
func CanaryMain() int {
	if len(os.Args) != 4 {
		return exitSandbox
	}
	out := os.Stdout
	var ns []string
	for _, n := range nsNames {
		l, err := os.Readlink("/proc/self/ns/" + n)
		if err != nil {
			l = "?"
		}
		ns = append(ns, l)
	}
	fmt.Fprintln(out, "ns", strings.Join(ns, " "))
	fmt.Fprintln(out, "pid1", os.Getpid() == 1)
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+os.Args[2], 2*time.Second)
	if err == nil {
		c.Close()
	}
	fmt.Fprintln(out, "connect", err == nil)
	fmt.Fprintln(out, "uid", uint32(os.Getuid()))
	f, err := os.Open(os.Args[3])
	if err == nil {
		f.Close()
	}
	fmt.Fprintln(out, "open", err == nil)
	if err := sandbox.Prepare(32); err != nil {
		fmt.Fprintln(os.Stderr, "prepare:", err)
		return exitSandbox
	}
	abi, err := sandbox.Landlock()
	if err != nil {
		fmt.Fprintln(os.Stderr, "landlock:", err)
		return exitSandbox
	}
	_, err = os.Open("/")
	fmt.Fprintln(out, "landlock", abi, errors.Is(err, unix.EACCES))
	if err := sandbox.Seccomp(false); err != nil {
		fmt.Fprintln(os.Stderr, "seccomp:", err)
		return exitSandbox
	}
	fmt.Fprintln(out, "seccomp applied")
	unix.Syscall(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM, 0)
	fmt.Fprintln(out, "survived")
	return exitSandbox
}
