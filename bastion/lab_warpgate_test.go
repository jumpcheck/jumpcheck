//go:build linux

package bastion

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// TestLabWarpgateJournal runs the Warpgate adapter against a real Warpgate and journald (SPEC-formats 10.9, Warpgate,
// case V6). Only on a lab box, as root, after a lab setup script (kept with the maintainer) set up jcwg.service (v0.32.0, --log-format
// json, 127.0.0.1:2222, admin API on 8888) and the target on 127.0.0.1:2322. JC_LAB_DIR holds the keys and the
// generated secrets. Three phases: sessions under the default filter; a restart under RUST_LOG (counted, not
// sealed); a restart back under the default (sealed again).
func TestLabWarpgateJournal(t *testing.T) {
	if os.Getenv("JC_WARPGATE_LAB") != "1" {
		t.Skip("lab only: JC_WARPGATE_LAB=1 on a box set up by the lab setup script")
	}
	w := os.Getenv("JC_LAB_DIR")
	const unit, bin, jd = "jcwg.service", "/usr/local/bin/warpgate", "/usr/lib/systemd/systemd-journald"
	raw, err := os.ReadFile(filepath.Join(w, "secrets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	secrets := strings.Fields(string(raw))
	cur, err := exec.Command("journalctl", "-n", "0", "--show-cursor").Output()
	if err != nil {
		t.Fatal(err)
	}
	_, after, _ := strings.Cut(strings.TrimSpace(string(cur)), "-- cursor: ")
	k := newKit(t)
	a := &Adapter{Log: k.log, Source: "warpgate", Host: Warpgate{Unit: unit, Binary: bin},
		Daemon: map[string]bool{bin: true}, Journald: map[string]bool{jd: true}, Unit: unit,
		State: filepath.Join(k.dir, "state.json"), Every: 5 * time.Second, Logf: t.Logf}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, &Journalctl{Exes: []string{bin, jd}, After: after}, false) }()

	opts := []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + w + "/kh",
		"-o", "IdentitiesOnly=yes", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", "-p", "2222"}
	ssh := func(d time.Duration, key, user string, args ...string) {
		c, stop := context.WithTimeout(context.Background(), d)
		defer stop()
		cmd := exec.CommandContext(c, "ssh", append(append(append([]string{}, opts...), "-i", w+"/"+key),
			append(args, user+"@127.0.0.1")...)...)
		cmd.Stdin = strings.NewReader("")
		_ = cmd.Run()
		time.Sleep(500 * time.Millisecond)
	}
	exec1 := func(cmd string) { ssh(20*time.Second, "ann", "ann:tgt1", "-o", "RemoteCommand="+cmd) }
	restart := func(env string) {
		d := "/run/systemd/system/jcwg.service.d"
		if env == "" {
			_ = os.RemoveAll(d)
		} else if err := os.MkdirAll(d, 0o755); err != nil || os.WriteFile(d+"/jc.conf",
			[]byte("[Service]\nEnvironment="+env+"\n"), 0o644) != nil {
			t.Fatal("drop-in", err)
		}
		for _, c := range [][]string{{"daemon-reload"}, {"restart", unit}} {
			if out, err := exec.Command("systemctl", c...).CombinedOutput(); err != nil {
				t.Fatalf("systemctl %v: %v %s", c, err, out)
			}
		}
		for i := 0; i < 60; i++ {
			if c, err := net.DialTimeout("tcp", "127.0.0.1:2222", time.Second); err == nil {
				c.Close()
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		time.Sleep(2 * time.Second)
	}

	time.Sleep(2 * time.Second)
	// phase 1: the default filter
	exec1("echo hi")
	ssh(20*time.Second, "ann", "ann:tgt1", "-T") // a shell
	exec1("echo " + strings.Repeat("x", 60000))  // past journald's LineMax (48K): a split line (W13)
	fwd := exec.Command("ssh", append(append(append([]string{}, opts...), "-i", w+"/ann"), "-N", "-L",
		"127.0.0.1:15999:example.invalid:80", "ann:tgt1@127.0.0.1")...)
	if err := fwd.Start(); err == nil {
		time.Sleep(3 * time.Second)
		if c, err := net.DialTimeout("tcp", "127.0.0.1:15999", 3*time.Second); err == nil {
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = c.Read(make([]byte, 1))
			c.Close()
		}
		time.Sleep(time.Second)
		_ = fwd.Process.Kill()
		_ = fwd.Wait()
	}
	ssh(6*time.Second, "ann", "ann:tgt1", "-N", "-R", "127.0.0.1:2400:127.0.0.1:9")
	ssh(10*time.Second, "ann", "ann:tgt1", "-W", "127.0.0.1:9")
	ssh(10*time.Second, "bad", "ann:tgt1", "-o", "RemoteCommand=true")                 // a refused key
	ssh(10*time.Second, "ann", "ann:nosuch", "-o", "RemoteCommand=true")               // a target not granted
	ssh(10*time.Second, "ann", "ann:tgt1 from 10.0.0.1:x", "-o", "RemoteCommand=true") // a crafted user name
	admin(t, secrets[1], "POST", "/users", map[string]any{"username": "bob", "description": "lab"})
	// phase 2: a restart under another filter; phase 3: back under the default
	restart("RUST_LOG=info")
	exec1("echo phase2")
	restart("")
	exec1("echo phase3")
	time.Sleep(8 * time.Second)
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatalf("adapter stopped: %v", err)
	}

	recs := k.open(t)
	n := kinds(recs)
	t.Logf("records: %v", n)
	var lastSeq int64
	phase := 0
	sealedIn := map[int]int{}
	for _, r := range recs {
		enc, _ := jcss.Encode(r.V)
		for _, s := range secrets {
			if bytes.Contains(enc, []byte(s)) {
				t.Errorf("a generated secret is in a sealed %s record", r.Kind)
			}
		}
		switch r.Kind {
		case "bastion_config":
			v, _ := r.V.Get("version")
			phase++
			t.Logf("config %d: version %s", phase, v.Str)
		case "adapter_event":
			ev, _ := r.V.Get("event")
			d, _ := r.V.Get("detail")
			var ds []string
			for _, m := range d.Obj {
				ds = append(ds, m.Name+"="+strconv.FormatUint(m.Val.Num, 10))
			}
			t.Logf("adapter_event %s %v", ev.Str, ds)
		case "bastion_line":
			ev, _ := r.V.Get("event")
			ex, _ := r.V.Get("exe")
			seq, _ := r.V.Get("seq")
			ln, _ := r.V.Get("line")
			line, _ := base64.StdEncoding.DecodeString(ln.Str)
			if ex.Str != bin {
				t.Errorf("a line of %s was sealed", ex.Str)
			}
			if int64(seq.Num) <= lastSeq {
				t.Errorf("seq %d after %d", seq.Num, lastSeq)
			}
			lastSeq = int64(seq.Num)
			sealedIn[phase]++
			for _, never := range []string{"Client offers public key auth", "Recorded failed login attempt",
				"warpgate_common_http::logging"} {
				if bytes.Contains(line, []byte(never)) {
					t.Errorf("a pre-authentication line was sealed: %.160s", line)
				}
			}
			s := string(line)
			if len(s) > 150 {
				s = s[:150]
			}
			t.Logf("line %-16s seq %-7d %s", ev.Str, int64(seq.Num), s)
		}
	}
	for _, want := range []string{"bastion_config", "adapter_event:start", "adapter_event:reload",
		"bastion_line:login", "bastion_line:target_start", "bastion_line:target_end", "bastion_line:exec",
		"bastion_line:shell", "bastion_line:forward_request", "bastion_line:remote_forward",
		"bastion_line:admin_change", "adapter_event:preauth", "adapter_event:low_level"} {
		if n[want] == 0 {
			t.Errorf("no %s record", want)
		}
	}
	if n["adapter_event:split"] == 0 {
		t.Logf("FINDING: no split record: journald did not split the 60000-byte exec line")
	}
	t.Logf("lines sealed per configuration: %v (config 2 is the RUST_LOG restart: only its start line may be sealed "+
		"before the re-read)", sealedIn)
}

// admin calls the throwaway Warpgate's admin API on loopback (its own certificate).
func admin(t *testing.T, token, method, path string, body any) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, "https://127.0.0.1:8888/@warpgate/admin/api"+path, bytes.NewReader(b))
	req.Header.Set("X-Warpgate-Token", token)
	req.Header.Set("Content-Type", "application/json")
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // loopback, the lab's own Warpgate
	resp, err := c.Do(req)
	if err != nil {
		t.Errorf("admin %s %s: %v", method, path, err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Errorf("admin %s %s: %s", method, path, resp.Status)
	}
}
