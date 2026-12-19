package bastion

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
)

const (
	fleet = "cea2865eea286e6d9e303a7064fcfde0"
	logID = "bst-ovh"
	sshd  = "/usr/sbin/sshd"
	jd    = "/usr/lib/systemd/systemd-journald"
)

type fakeHost struct {
	level   string
	low     map[string]bool // users whose Match block sets LogLevel INFO
	configs int
}

func (h *fakeHost) Config() (Config, error) {
	h.configs++
	return Config{Text: []byte("port 2222\nloglevel " + h.level + "\npermittty no\nforcecommand /usr/bin/true\n" +
		"allowtcpforwarding local\npermitopen 127.0.0.1:2300\nallowagentforwarding no\nx11forwarding no\n" +
		"permittunnel no\nallowstreamlocalforwarding no\n"), Version: "OpenSSH_9.2p1 Debian-2+deb12u7",
		Journal: Journal{RateIntervalS: 30, RateBurst: 10000}}, nil
}

func (h *fakeHost) Level(user, addr, laddr string, lport int64) (string, error) {
	if h.low[user] {
		return "", nil
	}
	return LevelOf(h.level), nil
}

var errEnd = errors.New("end of the test journal")

type fakeSource struct{ es []Entry }

func (s *fakeSource) Next(ctx context.Context) (Entry, error) {
	if len(s.es) == 0 {
		return Entry{}, errEnd
	}
	e := s.es[0]
	s.es = s.es[1:]
	return e, nil
}

// spikeEntries: the DEBUG1 section of spike 2, as journal entries of the sshd executable.
func spikeEntries(t *testing.T) []Entry {
	raw, err := os.ReadFile("../evidence/2026-12-13-openssh-log-spike2.txt")
	if err != nil {
		t.Skip("spike evidence not present:", err)
	}
	sec := string(raw)[strings.Index(string(raw), "===== LogLevel DEBUG1"):]
	re := regexp.MustCompile(`^\w{3} [ \d]\d \d\d:\d\d:\d\d sshd\[(\d+)\]: (.*)$`)
	var es []Entry
	for _, l := range strings.Split(sec, "\n") {
		m := re.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		pid, _ := strconv.ParseInt(m[1], 10, 64)
		es = append(es, entry(int64(len(es)+1), pid, sshd, m[2]))
	}
	return es
}

func entry(seq, pid int64, exe, msg string) Entry {
	boot, sid := make([]byte, 16), make([]byte, 16)
	boot[0], sid[0] = 0xb0, 0x5e
	return Entry{Msg: []byte(msg), PID: pid, Exe: exe, Boot: boot, SeqID: sid, Seq: seq, T: 1765642757,
		Cursor: "s=5e;i=" + strconv.FormatInt(seq, 16)}
}

type kit struct {
	dir   string
	audit hpke.PrivateKey
	log   *nodelog.Log
}

func newKit(t *testing.T) *kit {
	ak, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, lk, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	l, err := nodelog.Open(nodelog.Config{Dir: filepath.Join(dir, "log"), Fleet: fleet, Node: logID,
		Origin: "logs.example/jumpcheck/" + fleet + "/" + logID, LogKey: lk, Audit: ak.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	return &kit{dir: dir, audit: ak, log: l}
}

// open reads the log's leaves back with the format's verifier, holding the audit key, and returns the records.
func (k *kit) open(t *testing.T) []*objects.Record {
	st := &objects.LeafState{Fleet: fleet, Audit: k.audit, KeyFiles: map[string][]byte{}}
	files, _ := filepath.Glob(filepath.Join(k.dir, "log", "epoch-*.key.json"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		e := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "epoch-"), ".key.json")
		st.KeyFiles[logID+"/"+e] = b
	}
	raw, err := os.ReadFile(filepath.Join(k.dir, "log", "leaves.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []*objects.Record
	for i, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		rec, err := st.Append([]byte(line))
		if err != nil {
			t.Fatalf("leaf %d refused by the format's verifier: %v", i, err)
		}
		if rec != nil {
			recs = append(recs, rec)
		}
	}
	return recs
}

func adapter(k *kit, h Host) *Adapter {
	return &Adapter{Log: k.log, Host: h, Daemon: map[string]bool{sshd: true}, Journald: map[string]bool{jd: true},
		Unit: "ssh.service", State: filepath.Join(k.dir, "state.json"), Every: 3600e9, Now: func() int64 { return 1765642800 }}
}

func kinds(recs []*objects.Record) map[string]int {
	n := map[string]int{}
	for _, r := range recs {
		k := r.Kind
		if ev, ok := r.V.Get("event"); ok {
			k += ":" + ev.Str
		}
		n[k]++
	}
	return n
}

func TestAdapterSealsWhatTheVerifierAccepts(t *testing.T) {
	k := newKit(t)
	h := &fakeHost{level: "DEBUG1"}
	a := adapter(k, h)
	es := spikeEntries(t)
	es = append(es, entry(9000, 1, jd, "Suppressed 1234 messages from /system.slice/ssh.service"),
		entry(9001, 1, jd, "Suppressed 5 messages from cron.service"),
		entry(9002, 555, "/usr/bin/logger", "Accepted publickey for root from 203.0.113.9 port 1 ssh2"))
	if err := a.Run(context.Background(), &fakeSource{es}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	for _, want := range []string{"bastion_config", "adapter_event:start", "bastion_line:login", "bastion_line:child",
		"bastion_line:forward_request", "bastion_line:forward_ok", "bastion_line:forward_refused",
		"bastion_line:transferred", "bastion_line:unparsed", "adapter_event:suppressed", "adapter_event:preauth"} {
		if n[want] == 0 {
			t.Errorf("no %s record; records %v", want, n)
		}
	}
	if n["adapter_event:suppressed"] != 1 {
		t.Errorf("suppressed records %d, want 1 (only the daemon's unit)", n["adapter_event:suppressed"])
	}
	if n["bastion_line:forward_ok"] >= n["bastion_line:forward_request"] {
		t.Errorf("a refused request read as connected: %v", n)
	}
	// The forged line from another executable is not sealed: three logins in the spike (allowed, refused, long id
	// at DEBUG1 is unparsed), never root's.
	for _, r := range k.open(t) {
		if r.Kind == "bastion_line" {
			if e, _ := r.V.Get("exe"); e.Str != sshd {
				t.Errorf("a line of %s was sealed", e.Str)
			}
		}
	}
}

// Units: a connection is the unit's when its first lines came from the unit; its later lines, from the session scope
// pam_systemd moved it into, and its child's, still count. Another sshd instance's connection does not.
func TestAdapterUnitFilter(t *testing.T) {
	k := newKit(t)
	a := adapter(k, &fakeHost{level: "VERBOSE"})
	a.Units = map[string]bool{"jcsshd.service": true}
	in := func(e Entry, unit string) Entry { e.Unit = unit; return e }
	fp := "SHA256:Am91gJZIJsM74Q6ouVGy0yVB5+tgdvCno7vLTNYJxus"
	es := []Entry{
		in(entry(1, 10, sshd, "Connection from 192.0.2.7 port 4000 on 127.0.0.1 port 2222 rdomain \"\""), "jcsshd.service"),
		in(entry(2, 10, sshd, "Accepted publickey for alice from 192.0.2.7 port 4000 ssh2: ED25519 "+fp), "session-3.scope"),
		in(entry(3, 10, sshd, "User child is on pid 11"), "session-3.scope"),
		in(entry(4, 11, sshd, "Connection closed by 192.0.2.7 port 4000"), "session-3.scope"),
		in(entry(41, 11, sshd, "Transferred: sent 1, received 2 bytes"), "session-3.scope"), // after the close (box run)
		in(entry(42, 11, sshd, "Closing connection to 192.0.2.7 port 4000"), "session-3.scope"),
		in(entry(5, 20, sshd, "Connection from 198.51.100.4 port 5000 on 10.0.0.1 port 22 rdomain \"\""), "ssh.service"),
		in(entry(6, 20, sshd, "Accepted publickey for root from 198.51.100.4 port 5000 ssh2: ED25519 "+fp), "session-4.scope"),
		in(entry(7, 20, sshd, "User child is on pid 21"), "session-4.scope"),
		in(entry(8, 21, sshd, "Transferred: sent 9, received 9 bytes"), "session-4.scope"),
		// pid 11 recycled by the other instance: its new connection is not ours
		in(entry(9, 11, sshd, "Connection from 198.51.100.5 port 6000 on 10.0.0.1 port 22 rdomain \"\""), "ssh.service"),
		in(entry(10, 11, sshd, "Accepted publickey for root from 198.51.100.5 port 6000 ssh2: ED25519 "+fp), "session-5.scope"),
	}
	if err := a.Run(context.Background(), &fakeSource{es}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	if n["bastion_line:login"] != 1 || n["bastion_line:child"] != 1 || n["bastion_line:transferred"] != 1 ||
		n["bastion_line:close"] != 2 {
		t.Fatalf("records %v: only the jcsshd connection, its login, child and transfer", n)
	}
	for _, r := range k.open(t) {
		if f, ok := r.V.Get("facts"); ok {
			if u, ok := f.Get("user"); ok && u.Str == b64([]byte("root")) {
				t.Fatal("the other instance's login was sealed")
			}
		}
	}
	if a.pre["other"] != 1 {
		t.Fatalf("preauth other %d, want 1: the other instance's line is not counted", a.pre["other"])
	}
}

func TestAdapterCountsLinesBelowVerbose(t *testing.T) {
	k := newKit(t)
	a := adapter(k, &fakeHost{level: "VERBOSE", low: map[string]bool{"vendor": true}})
	es := []Entry{
		entry(1, 40, sshd, "Accepted publickey for vendor from 192.0.2.7 port 4000 ssh2: ED25519 "+
			"SHA256:Am91gJZIJsM74Q6ouVGy0yVB5+tgdvCno7vLTNYJxus"),
		entry(2, 40, sshd, "User child is on pid 41"),
		entry(3, 41, sshd, "Transferred: sent 1, received 2 bytes"),
		entry(4, 50, sshd, "User child is on pid 51"),
	}
	if err := a.Run(context.Background(), &fakeSource{es}, false); !errors.Is(err, errEnd) {
		t.Fatal(err)
	}
	if err := a.heartbeat(); err != nil {
		t.Fatal(err)
	}
	n := kinds(k.open(t))
	if n["adapter_event:low_level"] != 1 || n["bastion_line:child"] != 1 || n["bastion_line:login"] != 0 {
		t.Fatalf("records %v: the vendor's three lines counted, the other connection's child sealed", n)
	}
}

func TestAdapterRefusesALevelBelowVerbose(t *testing.T) {
	k := newKit(t)
	err := adapter(k, &fakeHost{level: "INFO"}).Run(context.Background(), &fakeSource{}, false)
	if err == nil || !strings.Contains(err.Error(), "LogLevel VERBOSE") {
		t.Fatalf("got %v, want a refusal that says to set LogLevel VERBOSE", err)
	}
}

// A crash between noting a pending line and sealing it: the log's size decides whether it was sealed.
func TestAdapterResume(t *testing.T) {
	k := newKit(t)
	a := adapter(k, &fakeHost{level: "VERBOSE"})
	size := k.log.Size()
	if err := a.save(resume{Cursor: "c1", Pending: "c2", Size: size}); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.Cursor(); c != "c1" {
		t.Fatalf("not sealed: cursor %q, want c1", c)
	}
	if _, err := k.log.Append([]byte(`{"kind":"x"}`), nodelog.Opts{}); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.Cursor(); c != "c2" {
		t.Fatalf("sealed: cursor %q, want c2", c)
	}
}

func TestAllows(t *testing.T) {
	open := "permittty yes\nforcecommand none\nallowtcpforwarding yes\npermitlisten any\npermitopen any\n" +
		"allowstreamlocalforwarding yes\npermittunnel no\nx11forwarding yes\nallowagentforwarding yes\n" +
		"disableforwarding no\n"
	al, po := Allows([]byte(open))
	if fmt.Sprint(al) != "[agent remote_forward shell streamlocal tty x11]" || po {
		t.Fatalf("open bastion: %v %v", al, po)
	}
	al, po = Allows([]byte("permittty no\nforcecommand /bin/false\nallowtcpforwarding local\npermitopen 10.0.0.1:22\n" +
		"allowstreamlocalforwarding no\npermittunnel no\nx11forwarding no\nallowagentforwarding no\n"))
	if len(al) != 0 || !po {
		t.Fatalf("jump-only bastion: %v %v", al, po)
	}
	al, _ = Allows([]byte(open + "disableforwarding yes\n")) // the first value counts, as sshd -T prints one
	if fmt.Sprint(al) != "[agent remote_forward shell streamlocal tty x11]" {
		t.Fatalf("first value: %v", al)
	}
}

func TestParseEntry(t *testing.T) {
	line := `{"__CURSOR":"s=0123456789abcdef0123456789abcdef;i=1a2b;b=fedcba9876543210fedcba9876543210;m=1;t=2;x=3",` +
		`"__REALTIME_TIMESTAMP":"1765642757123456","_BOOT_ID":"fedcba9876543210fedcba9876543210","_PID":"88",` +
		`"_UID":"0","_EXE":"/usr/sbin/sshd","SYSLOG_IDENTIFIER":"sshd","MESSAGE":[84,114,97,110,115,255]}`
	e, err := ParseEntry([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if e.Seq != 0x1a2b || e.PID != 88 || e.T != 1765642757 || string(e.Msg) != "Trans\xff" || len(e.SeqID) != 16 {
		t.Fatalf("%+v", e)
	}
	if _, err := ParseEntry([]byte(`{"MESSAGE":"x","SYSLOG_IDENTIFIER":"sshd"}`)); err == nil {
		t.Fatal("an entry without trusted fields was read")
	}
	_ = jcss.Obj{}
}

func TestSeconds(t *testing.T) {
	for in, want := range map[string]int64{"30s": 30, "1min 30s": 90, "2h": 7200, "0": 0, "infinity": 0, "1month": 2629800} {
		if got, err := seconds(in); err != nil || got != want {
			t.Errorf("%q: %d %v, want %d", in, got, err, want)
		}
	}
}
