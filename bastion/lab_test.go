//go:build linux

package bastion

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// TestLabRealJournal runs the adapter against a real sshd and journald (SPEC-formats 10.9; red team R5, R7, R8, R9,
// R14). Only on a lab box, as root, after a lab setup script (kept with the maintainer) set up the unit jcsshd.service on 127.0.0.1:2222
// (LogLevel VERBOSE, Match User dbg DEBUG1, Match User vendor INFO, a low journal rate limit). JC_LAB_DIR holds the
// CA-signed keys the script made.
func TestLabRealJournal(t *testing.T) {
	if os.Getenv("JC_BASTION_LAB") != "1" {
		t.Skip("lab only: JC_BASTION_LAB=1 on a box set up by the lab setup script")
	}
	w := os.Getenv("JC_LAB_DIR")
	unit := os.Getenv("JC_LAB_UNIT")
	if unit == "" {
		unit = "jcsshd.service"
	}
	cur, err := exec.Command("journalctl", "-n", "0", "--show-cursor").Output()
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(strings.TrimSpace(string(cur)), "-- cursor: ")
	k := newKit(t)
	daemon := map[string]bool{"/usr/sbin/sshd": true, "/usr/lib/openssh/sshd-session": true,
		"/usr/lib/openssh/sshd-auth": true}
	jd := "/usr/lib/systemd/systemd-journald"
	a := &Adapter{Log: k.log, Host: SSHD{Unit: unit, File: "/etc/jc/sshd_config"}, Daemon: daemon,
		Journald: map[string]bool{jd: true}, Unit: unit, State: filepath.Join(k.dir, "state.json"),
		Every: 5 * time.Second, Logf: t.Logf, Units: map[string]bool{unit: true}}
	var exes []string
	for x := range daemon {
		exes = append(exes, x)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, &Journalctl{Exes: append(exes, jd), After: after}, false) }()

	ln, err := net.Listen("tcp", "127.0.0.1:2300") // the allowed target
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	ssh := func(user, target string) {
		args := []string{"-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes",
			"-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", "-p", "2222", "-i", w + "/user", "-o",
			"CertificateFile=" + w + "/user-cert.pub", "-W", target, user + "@127.0.0.1"}
		c := exec.Command("ssh", args...)
		c.Stdin = strings.NewReader("")
		_ = c.Run()
		time.Sleep(300 * time.Millisecond)
	}
	time.Sleep(2 * time.Second)
	ssh("alice", "127.0.0.1:2300")
	ssh("alice", "127.0.0.1:2222")
	ssh("dbg", "127.0.0.1:2300")
	ssh("vendor", "127.0.0.1:2300")
	forged := "Accepted publickey for root from 203.0.113.9 port 1 ssh2"
	_ = exec.Command("logger", "-t", "sshd", "-p", "auth.info", forged).Run()
	var wg sync.WaitGroup // a flood of invalid users, past the unit's journal rate limit
	for i := 0; i < 80; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := exec.Command("ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o",
				"UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5", "-p", "2222", fmt.Sprintf("nosuch%d@127.0.0.1", i))
			c.Stdin = strings.NewReader("")
			_ = c.Run()
		}(i)
		if i%10 == 9 {
			wg.Wait()
		}
	}
	wg.Wait()
	time.Sleep(12 * time.Second) // past the rate-limit interval; the next line makes journald report the drops
	ssh("alice", "127.0.0.1:2300")
	time.Sleep(8 * time.Second)
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatalf("adapter stopped: %v", err)
	}

	recs := k.open(t)
	n := kinds(recs)
	t.Logf("records: %v", n)
	levels := map[string]map[string]bool{}
	var lastSeq int64
	for _, r := range recs {
		switch r.Kind {
		case "bastion_config":
			v, _ := r.V.Get("version")
			al, _ := r.V.Get("allows")
			var as []string
			for _, x := range al.Arr {
				as = append(as, x.Str)
			}
			t.Logf("config: version %s, allows %v", v.Str, as)
		case "adapter_event":
			ev, _ := r.V.Get("event")
			d, _ := r.V.Get("detail")
			var ds []string
			for _, m := range d.Obj {
				ds = append(ds, fmt.Sprintf("%s=%v", m.Name, m.Val.Num))
			}
			t.Logf("adapter_event %s %v", ev.Str, ds)
		case "bastion_line":
			ev, _ := r.V.Get("event")
			lv, _ := r.V.Get("level")
			ex, _ := r.V.Get("exe")
			pid, _ := r.V.Get("pid")
			seq, _ := r.V.Get("seq")
			ln, _ := r.V.Get("line")
			raw, _ := base64.StdEncoding.DecodeString(ln.Str)
			if !daemon[ex.Str] {
				t.Errorf("a line of %s was sealed", ex.Str)
			}
			if strings.HasPrefix(string(raw), "Accepted publickey for root ") {
				t.Errorf("a login of the box's other sshd was sealed (Units): %q", raw)
			}
			if strings.Contains(string(raw), "203.0.113.9") {
				t.Errorf("the forged line was sealed: %q", raw)
			}
			if int64(seq.Num) <= lastSeq {
				t.Errorf("seq %d after %d", seq.Num, lastSeq)
			}
			lastSeq = int64(seq.Num)
			if levels[ev.Str] == nil {
				levels[ev.Str] = map[string]bool{}
			}
			levels[ev.Str][lv.Str] = true
			s := string(raw)
			if len(s) > 110 {
				s = s[:110]
			}
			t.Logf("line %-15s %-7s pid %-6d %-32s %s", ev.Str, lv.Str, int64(pid.Num), ex.Str, s)
		}
	}
	for _, want := range []string{"bastion_config", "adapter_event:start", "bastion_line:login", "bastion_line:child",
		"bastion_line:forward_refused", "bastion_line:forward_ok", "bastion_line:transferred", "adapter_event:preauth",
		"adapter_event:low_level"} {
		if n[want] == 0 {
			t.Errorf("no %s record", want)
		}
	}
	if !levels["forward_ok"]["debug1"] {
		t.Errorf("dbg's forward was not sealed at debug1: %v", levels)
	}
	if n["adapter_event:suppressed"] == 0 {
		t.Logf("FINDING: no suppressed record: journald did not report dropped lines in this run")
	}
	_ = objects.BastionID
}
