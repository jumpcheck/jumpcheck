//go:build linux

package bastion

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// TestLabTeleportJournal runs the Teleport adapter against a real Teleport and journald (SPEC-formats 10.9, Teleport,
// case V7). Only on a lab box, as root, after a lab setup script (kept with the maintainer) set up teleport.service (v18.11.10, auth,
// proxy and the node jc-node on loopback) and jctp-proxy.service (a proxy-only host). JC_LAB_DIR holds the
// identities and the generated values. Two adapters run at once, one per unit, through five phases:
//  1. sessions through both proxies, unauthenticated traffic, a bad join token, other processes of the binary;
//  2. the level lowered to DEBUG through the debug service, then back to INFO (a level gap);
//  3. a reload (SIGHUP forks a new process) while the old process is at DEBUG;
//  4. a restart with session_recording proxy, sessions through both proxies, then back to node;
//  5. sessions through relays that prepend a PROXY header naming another source (the src trust claim).
//
// It asserts what the design promises (no generated value sealed, only the unit's own lines, rising seq, the
// records each phase must make) and logs the rest as measurements for the spec's open items.
func TestLabTeleportJournal(t *testing.T) {
	if os.Getenv("JC_TELEPORT_LAB") != "1" {
		t.Skip("lab only: JC_TELEPORT_LAB=1 on a box set up by the lab setup script")
	}
	w := os.Getenv("JC_LAB_DIR")
	const bin, jd, cfg = "/usr/local/bin/teleport", "/usr/lib/systemd/systemd-journald", "/etc/teleport.yaml"
	raw, err := os.ReadFile(filepath.Join(w, "secrets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	secrets := strings.Fields(string(raw)) // the proxy join token, the bad join token
	if len(secrets) != 2 {
		t.Fatal("secrets.txt holds", len(secrets), "values, want 2")
	}
	cur, err := exec.Command("journalctl", "-n", "0", "--show-cursor").Output()
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(strings.TrimSpace(string(cur)), "-- cursor: ")

	type run struct {
		unit string
		k    *kit
		done chan error
	}
	ctx, cancel := context.WithCancel(context.Background())
	var runs []*run
	for _, unit := range []string{"teleport.service", "jctp-proxy.service"} {
		r := &run{unit: unit, k: newKit(t), done: make(chan error, 1)}
		a := &Adapter{Log: r.k.log, Source: "teleport", Host: &Teleport{Unit: unit, Binary: bin},
			Daemon: map[string]bool{bin: true}, Journald: map[string]bool{jd: true}, Unit: unit,
			State: filepath.Join(r.k.dir, "state.json"), Every: 5 * time.Second,
			Logf: func(f string, x ...any) { t.Logf(unit+": "+f, x...) }}
		go func() { r.done <- a.Run(ctx, &Journalctl{Exes: []string{bin, jd}, After: after}, false) }()
		runs = append(runs, r)
	}

	cmd := func(d time.Duration, stdin string, name string, args ...string) string {
		c, stop := context.WithTimeout(context.Background(), d)
		defer stop()
		x := exec.CommandContext(c, name, args...)
		x.Stdin = strings.NewReader(stdin)
		out, _ := x.CombinedOutput()
		s := strings.TrimSpace(string(out))
		if i := strings.LastIndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		}
		return s
	}
	tsh := func(d time.Duration, proxy, id string, args ...string) string {
		return cmd(d, "", "tsh", append([]string{"--insecure", "--proxy=" + proxy, "-i", w + "/" + id + ".pem"},
			args...)...)
	}
	waitPort := func(addr string) {
		for i := 0; i < 120; i++ {
			if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
				c.Close()
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Logf("FINDING: %s did not come back within 60 s", addr)
	}
	sockHolder := func() string { // the processes listening on the debug socket
		out, _ := exec.Command("ss", "-xlpH").Output()
		var held []string
		for _, l := range strings.Split(string(out), "\n") {
			if strings.Contains(l, "/var/lib/teleport/debug.sock") {
				if f := strings.Fields(l); len(f) > 4 {
					held = append(held, strings.Join(f[4:], " "))
				}
			}
		}
		return strings.Join(held, "; ")
	}
	mainPID := func() string {
		return cmd(5*time.Second, "", "systemctl", "show", "-p", "MainPID", "--value", "teleport.service")
	}
	level := func(why string) {
		t.Logf("get-log-level (%s): %s", why, cmd(15*time.Second, "", bin, "debug", "get-log-level", "-c", cfg))
	}
	setLevel := func(l string) {
		t.Logf("set-log-level %s: %s", l, cmd(15*time.Second, "", bin, "debug", "set-log-level", l, "-c", cfg))
	}
	restart := func(conf string) {
		if err := os.WriteFile(cfg+".tmp", []byte(conf), 0o644); err != nil || os.Rename(cfg+".tmp", cfg) != nil {
			t.Fatal("writing the configuration", err)
		}
		if out, err := exec.Command("systemctl", "restart", "teleport.service").CombinedOutput(); err != nil {
			t.Fatalf("systemctl restart: %v %s", err, out)
		}
		waitPort("127.0.0.1:3080")
		for i := 0; i < 60 && exec.Command("tctl", "status").Run() != nil; i++ {
			time.Sleep(time.Second)
		}
		time.Sleep(8 * time.Second) // the proxy-only host reconnects, the node registers again
	}
	sessions := func(proxy, tag string) {
		t.Logf("exec via %s: %s", proxy, tsh(30*time.Second, proxy, "ann", "ssh", "root@jc-node", "echo "+tag))
	}
	node, err := os.ReadFile(filepath.Join(w, "teleport.yaml.node"))
	if err != nil {
		t.Fatal(err)
	}
	const P, PP = "127.0.0.1:3080", "127.0.0.1:3180"

	time.Sleep(3 * time.Second)
	level("start")
	// phase 1: sessions through both proxies
	for _, p := range []string{P, PP} {
		sessions(p, "phase1")
		t.Logf("shell via %s: %s", p, cmd(30*time.Second, "echo in-shell\nexit\n", "tsh", "--insecure", "--proxy="+p,
			"-i", w+"/ann.pem", "ssh", "-t", "root@jc-node"))
	}
	fwd := func(spec, dial string) {
		c := exec.Command("tsh", "--insecure", "--proxy="+P, "-i", w+"/ann.pem", "ssh", "-N", "-L", spec, "root@jc-node")
		if err := c.Start(); err != nil {
			t.Logf("forward %s: %v", spec, err)
			return
		}
		time.Sleep(4 * time.Second)
		if x, err := net.DialTimeout("tcp", dial, 3*time.Second); err == nil {
			_ = x.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = x.Read(make([]byte, 1))
			x.Close()
		}
		time.Sleep(2 * time.Second)
		_ = c.Process.Kill()
		_ = c.Wait()
	}
	fwd("15999:127.0.0.1:3080", "127.0.0.1:15999")
	fwd("15998:example.invalid:80", "127.0.0.1:15998")
	tsh(8*time.Second, P, "ann", "ssh", "-N", "-R", "2400:127.0.0.1:9", "root@jc-node")
	if err := os.WriteFile(w+"/f", []byte("data\n"), 0o600); err == nil {
		t.Logf("scp: %s", tsh(30*time.Second, P, "ann", "scp", w+"/f", "root@jc-node:/tmp/jctp-g"))
	}
	t.Logf("login not allowed: %s", tsh(20*time.Second, P, "bob", "ssh", "root@jc-node", "echo no"))
	t.Logf("unknown node: %s", tsh(20*time.Second, P, "ann", "ssh", "root@nosuch", "echo no"))
	t.Logf("crafted login: %s", tsh(20*time.Second, P, "ann", "ssh", "root from 10.0.0.1@jc-node", "echo no"))
	cmd(20*time.Second, "", "tctl", "users", "add", "carl", "--roles=access", "--logins=root")
	cmd(20*time.Second, "", "tctl", "users", "rm", "carl")
	cmd(20*time.Second, "", "tctl", "auth", "sign", "--user=ann", "--out="+w+"/ann2.pem", "--ttl=1h", "--overwrite")
	// unauthenticated traffic: never sealed, counted as preauth
	for _, a := range []string{"127.0.0.1:3023", "127.0.0.1:3022", "127.0.0.1:3123"} {
		t.Logf("unknown key at %s: %s", a, labSSHProbe(a, "root"))
	}
	for _, a := range []string{"127.0.0.1:3023", "127.0.0.1:3022", "127.0.0.1:3025", "127.0.0.1:3080"} {
		labJunk(a)
	}
	for _, a := range []string{"127.0.0.1:3025", "127.0.0.1:3080", "127.0.0.1:3180"} {
		t.Logf("TLS, no client certificate, at %s: %s", a, labTLS(a, false))
		t.Logf("TLS, a self-signed client certificate, at %s: %s", a, labTLS(a, true))
	}
	t.Logf("web login with a wrong password: %s", labWebLogin(P))
	// the bad token sits in a file the configuration names: on a command line systemd would log it (box run 2026-12-16)
	t.Logf("bad join token: %s", cmd(30*time.Second, "", "systemd-run", "--unit", "jctp-badjoin", "--quiet",
		"-p", "RuntimeMaxSec=20", bin, "start", "--config", "/etc/jctp-badjoin.yaml"))
	// other processes of the binary: another unit as another user, and systemd-cat from this session
	cmd(20*time.Second, "", "systemd-run", "--unit", "jctp-nobody", "--quiet", "--wait", "--uid=nobody", bin, "version")
	cmd(20*time.Second, "", "systemd-cat", "-t", "teleport", bin, "version")
	cmd(20*time.Second, `{"level":"info","message":"emitting audit event","fields":{"event":"session.start"}}`,
		"systemd-cat", "-t", "teleport")
	time.Sleep(20 * time.Second) // the bad joiner retries until RuntimeMaxSec

	// phase 2: the level lowered and restored through the debug service
	setLevel("DEBUG")
	time.Sleep(7 * time.Second)
	level("lowered")
	sessions(P, "under-debug")
	setLevel("INFO")
	time.Sleep(7 * time.Second)
	sessions(P, "phase2-after")

	// phase 3: a reload while the old process is at DEBUG
	setLevel("DEBUG")
	time.Sleep(6 * time.Second)
	long := exec.Command("tsh", "--insecure", "--proxy="+P, "-i", w+"/ann.pem", "ssh", "root@jc-node", "sleep 15; echo late")
	_ = long.Start()
	time.Sleep(3 * time.Second)
	before := mainPID()
	t.Logf("debug socket before the reload: %s", sockHolder())
	if out, err := exec.Command("systemctl", "reload", "teleport.service").CombinedOutput(); err != nil {
		t.Logf("FINDING: systemctl reload: %v %s", err, out)
	}
	for i := 0; i < 60 && mainPID() == before; i++ {
		time.Sleep(500 * time.Millisecond)
	}
	waitPort("127.0.0.1:3080")
	t.Logf("debug socket right after the reload: %s", sockHolder())
	time.Sleep(8 * time.Second)
	t.Logf("reload: MainPID %s -> %s", before, mainPID())
	t.Logf("debug socket 8 s after the reload: %s", sockHolder())
	level("after the reload")
	sessions(P, "after-reload")
	_ = long.Wait()
	setLevel("INFO")
	time.Sleep(6 * time.Second)

	// phase 4: session_recording proxy, then back to node
	restart(strings.Replace(string(node), "  authentication:\n", "  session_recording: proxy\n  authentication:\n", 1))
	sessions(P, "rec-proxy")
	sessions(PP, "rec-proxy")
	restart(string(node))
	sessions(P, "rec-node")

	// phase 5: a relay that prepends a PROXY header naming 10.9.9.9 (proxy_protocol unspecified here). The proxy
	// advertises the relay as its SSH address, so tsh's own session goes through it (tsh takes no SSH port of its own
	// in --proxy: box run 2026-12-16).
	stop := labProxyRelay(t, "127.0.0.1:4023", "127.0.0.1:3023", "10.9.9.9")
	restart(strings.Replace(string(node), "  ssh_public_addr: 127.0.0.1:3023\n", "  ssh_public_addr: 127.0.0.1:4023\n", 1))
	t.Logf("exec via the relay: %s", tsh(30*time.Second, P, "ann", "ssh", "root@jc-node", "echo relayed"))
	t.Logf("unknown key via the relay: %s", labSSHProbe("127.0.0.1:4023", "root"))
	stop()
	restart(string(node))
	time.Sleep(10 * time.Second)
	cancel()

	for _, r := range runs {
		if err := <-r.done; err != context.Canceled {
			t.Errorf("%s: adapter stopped: %v", r.unit, err)
		}
	}
	for i, r := range runs {
		n := labTeleportRecords(t, r.unit, r.k.open(t), bin, secrets)
		want := []string{"bastion_config", "adapter_event:start"}
		if i == 0 {
			want = append(want, "adapter_event:reload", "adapter_event:preauth", "adapter_event:level_gap",
				"adapter_event:low_level", "adapter_event:duplicate", "bastion_line:session_start",
				"bastion_line:exec", "bastion_line:session_end", "bastion_line:session_leave",
				"bastion_line:session_data", "bastion_line:forward_local", "bastion_line:forward_remote",
				"bastion_line:forward_failed", "bastion_line:sftp", "bastion_line:admin_change",
				"bastion_line:cert_issued")
		}
		for _, k := range want {
			if n[k] == 0 {
				t.Errorf("%s: no %s record", r.unit, k)
			}
		}
	}
	labJournalFields(t, after)
}

// labTeleportRecords checks one adapter's records and logs them; it returns the counts by kind.
func labTeleportRecords(t *testing.T, unit string, recs []*objects.Record, bin string, secrets []string) map[string]int {
	n := kinds(recs)
	t.Logf("%s: records %v", unit, n)
	var lastSeq int64
	cfgs, relayedSrc := 0, 0
	byCfg := map[int]map[string]int{}
	for _, r := range recs {
		enc, _ := jcss.Encode(r.V)
		for _, s := range secrets {
			if bytes.Contains(enc, []byte(s)) {
				t.Errorf("%s: a generated value is in a sealed %s record", unit, r.Kind)
			}
		}
		switch r.Kind {
		case "bastion_config":
			cfgs++
			var ds []string
			for _, f := range []string{"version", "recording_mode", "proxy_protocol", "host_uuid"} {
				if v, ok := r.V.Get(f); ok {
					ds = append(ds, f+"="+v.Str)
				}
			}
			if v, ok := r.V.Get("services"); ok {
				var ss []string
				for _, e := range v.Arr {
					ss = append(ss, e.Str)
				}
				ds = append(ds, "services="+strings.Join(ss, ","))
			}
			t.Logf("%s: config %d: %s", unit, cfgs, strings.Join(ds, " "))
		case "adapter_event":
			ev, _ := r.V.Get("event")
			var ds []string
			d, ok := r.V.Get("detail")
			if !ok {
				d = &jcss.Value{}
			}
			for _, m := range d.Obj {
				v := m.Val.Str
				if v == "" {
					v = strconv.FormatUint(m.Val.Num, 10)
				}
				ds = append(ds, m.Name+"="+v)
			}
			t.Logf("%s: adapter_event %s %v", unit, ev.Str, ds)
		case "bastion_line":
			ev, _ := r.V.Get("event")
			ex, _ := r.V.Get("exe")
			seq, _ := r.V.Get("seq")
			ln, _ := r.V.Get("line")
			line, _ := base64.StdEncoding.DecodeString(ln.Str)
			if ex.Str != bin {
				t.Errorf("%s: a line of %s was sealed", unit, ex.Str)
			}
			if int64(seq.Num) <= lastSeq {
				t.Errorf("%s: seq %d after %d", unit, seq.Num, lastSeq)
			}
			lastSeq = int64(seq.Num)
			for _, never := range []string{`"jc-bad"`, `"level":"debug"`, `"level":"DEBUG"`} {
				if bytes.Contains(line, []byte(never)) {
					t.Errorf("%s: a line holding %s was sealed: %.160s", unit, never, line)
				}
			}
			if bytes.Contains(line, []byte("10.9.9.9")) {
				relayedSrc++
				t.Logf("%s: MEASURED sealed %s line naming the PROXY header's source: %.2000s", unit, ev.Str, line)
			}
			if byCfg[cfgs] == nil {
				byCfg[cfgs] = map[string]int{}
			}
			byCfg[cfgs][ev.Str]++
			s := string(line)
			if len(s) > 150 {
				s = s[:150]
			}
			t.Logf("%s: line %-14s seq %-7d %s", unit, ev.Str, int64(seq.Num), s)
		}
	}
	keys := make([]int, 0, len(byCfg))
	for k := range byCfg {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, k := range keys {
		t.Logf("%s: lines sealed under config %d: %v", unit, k, byCfg[k])
	}
	t.Logf("%s: MEASURED: %d sealed lines name the PROXY header's source 10.9.9.9", unit, relayedSrc)
	return n
}

// labJournalFields logs, for the spec's open items, the trusted fields of the entries other processes of the binary
// wrote (systemd-cat, another unit, another user) and the lines of teleport.service by process and level, which
// show what the old process wrote across the reload.
func labJournalFields(t *testing.T, after string) {
	out, err := exec.Command("journalctl", "-o", "json", "--no-pager", "--after-cursor="+after).Output()
	if err != nil {
		t.Logf("journalctl: %v", err)
		return
	}
	perPID := map[string]map[string]int{}
	msgs := map[string][]string{}
	for _, l := range bytes.Split(out, []byte("\n")) {
		var e map[string]any
		if json.Unmarshal(l, &e) != nil {
			continue
		}
		str := func(k string) string { s, _ := e[k].(string); return s }
		unit, ident := str("_SYSTEMD_UNIT"), str("SYSLOG_IDENTIFIER")
		if unit == "teleport.service" {
			var m struct{ Level string }
			_ = json.Unmarshal([]byte(str("MESSAGE")), &m)
			if perPID[str("_PID")] == nil {
				perPID[str("_PID")] = map[string]int{}
			}
			perPID[str("_PID")][m.Level]++
			if len(msgs[str("_PID")]) < 6 {
				msgs[str("_PID")] = append(msgs[str("_PID")], str("MESSAGE"))
			}
			continue
		}
		if unit == "jctp-proxy.service" {
			continue
		}
		if ident == "teleport" || unit == "jctp-nobody.service" || unit == "jctp-badjoin.service" {
			msg := str("MESSAGE")
			if len(msg) > 300 {
				msg = msg[:300]
			}
			_, hasExe := e["_EXE"]
			t.Logf("MEASURED entry: _EXE=%q (present %v) _UID=%s _SYSTEMD_UNIT=%s _COMM=%s SYSLOG_IDENTIFIER=%s %q",
				str("_EXE"), hasExe, str("_UID"), unit, str("_COMM"), ident, msg)
		}
	}
	for pid, m := range perPID {
		t.Logf("MEASURED teleport.service pid %s lines by level: %v", pid, m)
		total := 0
		for _, c := range m {
			total += c
		}
		if total < 10 { // a short-lived process in the unit, such as one forked by a reload: its words in full
			for _, msg := range msgs[pid] {
				t.Logf("MEASURED teleport.service pid %s wrote: %.1500s", pid, msg)
			}
		}
	}
}

// labSSHProbe tries an SSH login with a fresh key the cluster does not know.
func labSSHProbe(addr, user string) string {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(s)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second}) // the lab's own throwaway server
	if err == nil {
		return "logged in (unexpected)"
	}
	return err.Error()
}

// labJunk sends one line that is not the protocol the port speaks.
func labJunk(addr string) {
	if c, err := net.DialTimeout("tcp", addr, 3*time.Second); err == nil {
		fmt.Fprint(c, "GET / HTTP/1.0\r\n\r\n")
		time.Sleep(time.Second)
		c.Close()
	}
}

// labTLS makes a TLS handshake, with or without a self-signed client certificate, and closes.
func labTLS(addr string, selfSigned bool) string {
	conf := &tls.Config{InsecureSkipVerify: true} // the lab's own throwaway listeners
	if selfSigned {
		pub, k, _ := ed25519.GenerateKey(rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, k)
		if err != nil {
			return err.Error()
		}
		conf.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", addr, conf)
	if err != nil {
		return err.Error()
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte("x"))
	_, err = c.Read(make([]byte, 1))
	c.Close()
	return fmt.Sprintf("handshake done, read: %v", err)
}

// labWebLogin posts a wrong password for ann to the proxy's web login.
func labWebLogin(proxy string) string {
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // the lab's own proxy
	resp, err := c.Post("https://"+proxy+"/v1/webapi/sessions/web", "application/json",
		strings.NewReader(`{"user":"ann","pass":"wrong-password"}`))
	if err != nil {
		return err.Error()
	}
	resp.Body.Close()
	return resp.Status
}

// labProxyRelay listens on listen and relays each connection to target after a PROXY v1 header naming src.
func labProxyRelay(t *testing.T, listen, target, src string) func() {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Logf("relay %s: %v", listen, err)
		return func() {}
	}
	_, port, _ := net.SplitHostPort(target)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				d, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					return
				}
				defer d.Close()
				fmt.Fprintf(d, "PROXY TCP4 %s 127.0.0.1 40000 %s\r\n", src, port)
				go func() { _, _ = io.Copy(d, c) }()
				_, _ = io.Copy(c, d)
			}()
		}
	}()
	return func() { ln.Close() }
}
