package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// lab runs node-1 and node-3 of a lab kit on loopback, with an echo server for the PLC at 10.0.3.10:22. node-1
// dials from 127.0.0.2, which node-3 sees as node-1's egress address 10.0.1.10; any other peer is a client.
type lab struct {
	t       testing.TB
	kit     map[string][]byte
	addr    map[string]string // node id -> listen address
	states  map[string]*objects.FleetState
	mu      sync.Mutex
	records map[string][]jcss.Obj // node id -> records, and the test's own "refused" entries from Config.Refused
	plcGot  []byte                // every byte that reached the Modbus target
	nodes   map[string]*Node
}

func newLab(t testing.TB, issued int64, opts ...func(id string, c *Config)) *lab {
	t.Helper()
	l := &lab{t: t, kit: vecgen.LabKit(issued, 3600), addr: map[string]string{}, states: map[string]*objects.FleetState{},
		records: map[string][]jcss.Obj{}, nodes: map[string]*Node{}}
	echo := listen(t, "127.0.0.1:0")
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	plc := listen(t, "127.0.0.1:0") // the Modbus target: records what reaches it and echoes it
	go func() {
		for {
			c, err := plc.Accept()
			if err != nil {
				return
			}
			go func() {
				b := make([]byte, 512)
				for {
					k, err := c.Read(b)
					if k > 0 {
						l.mu.Lock()
						l.plcGot = append(l.plcGot, b[:k]...)
						l.mu.Unlock()
						_, _ = c.Write(b[:k])
					}
					if err != nil {
						c.Close()
						return
					}
				}
			}()
		}
	}()
	ln := map[string]net.Listener{"node-1": listen(t, "127.0.0.1:0"), "node-3": listen(t, "127.0.0.1:0")}
	pinned := map[string]string{"10.0.2.10:22": ln["node-3"].Addr().String(), "10.0.3.10:22": echo.Addr().String(),
		"10.0.3.14:502": plc.Addr().String(), "10.0.3.11:3389": echo.Addr().String(),
		"[fd00::310]:22": echo.Addr().String()}
	for _, id := range []string{"node-1", "node-3"} {
		st, err := Load(l.kit["nodes/"+id+"/node.json"], time.Now().Unix())
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		k, err := ssh.ParseRawPrivateKey(l.kit["nodes/"+id+"/hostkey"])
		if err != nil {
			t.Fatal(err)
		}
		from := &net.Dialer{Timeout: 5 * time.Second}
		if id == "node-1" {
			from.LocalAddr = &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}
		}
		id := id
		add := func(r jcss.Obj) error {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.records[id] = append(l.records[id], r)
			return nil
		}
		cfg := Config{State: st, HostKey: *k.(*ed25519.PrivateKey),
			Dial: func(ctx context.Context, a string) (net.Conn, error) {
				if m, ok := pinned[a]; ok {
					a = m
				}
				return from.DialContext(ctx, "tcp", a)
			},
			Source: func(a net.Addr) string {
				if a.(*net.TCPAddr).IP.Equal(net.ParseIP("127.0.0.2")) {
					return "10.0.1.10"
				}
				return "10.30.0.5"
			},
			Record:  add,
			Refused: func(code, src string) { _ = add(jcss.Obj{"kind": "refused", "reason": code, "src": src}) }}
		switch os.Getenv("JC_TEST_SPLIT") { // the whole suite through the monitor and worker split
		case "1":
			cfg.Split = InProcess()
		case "proc", "procuid", "procdev": // worker processes: sandboxed with namespaces, with the uid fallback, unconfined
			mode := os.Getenv("JC_TEST_SPLIT")
			sp, _, err := ProcessSplit(SplitOptions{trap: true, Unsandboxed: mode == "procdev",
				noNS: mode == "procuid", WorkerUID: 65534, WorkerGID: 65534})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Split = sp
		}
		for _, o := range opts {
			o(id, &cfg)
		}
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = n.Serve(ln[id]) }()
		l.addr[id], l.states[id], l.nodes[id] = ln[id].Addr().String(), st, n
	}
	// Teardown: the clients' connections close first (their clean-ups were registered later), then each node writes
	// its close records and the state file's live count; only then may a test's temporary directory go.
	t.Cleanup(func() {
		for _, n := range l.nodes {
			eventually(func() bool {
				if n.state == nil {
					return true
				}
				n.mu.Lock()
				defer n.mu.Unlock()
				return n.state.Live == 0
			})
		}
	})
	return l
}

func listen(t testing.TB, a string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// signer is the client key of a lab certificate with that certificate.
func (l *lab) signer(name string) ssh.Signer {
	l.t.Helper()
	k, err := ssh.ParsePrivateKey(l.kit["client/"+vecgen.LabCerts[name].Key])
	if err != nil {
		l.t.Fatal(err)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(l.kit["client/"+name+"-cert.pub"])
	if err != nil {
		l.t.Fatal(err)
	}
	s, err := ssh.NewCertSigner(pk.(*ssh.Certificate), k)
	if err != nil {
		l.t.Fatal(err)
	}
	return s
}

func clientConfig(s ssh.Signer) *ssh.ClientConfig {
	return &ssh.ClientConfig{User: "alice", Auth: []ssh.AuthMethod{ssh.PublicKeys(s)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second} // the test pins nothing; nodes do
}

// reach goes client > node-1 > node-3 > PLC with certificate name and returns the stream to the PLC.
func (l *lab) reach(name string) (net.Conn, error) { return l.reachTo(name, "10.0.3.10:22") }

// reachTo logs in at node-1 and node-3 with the named certificate and opens target at node-3.
func (l *lab) reachTo(name, target string) (net.Conn, error) {
	s := l.signer(name)
	c1, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(s))
	if err != nil {
		return nil, err
	}
	l.t.Cleanup(func() { c1.Close() })
	hop, err := c1.Dial("tcp", "10.0.2.10:22")
	if err != nil {
		return nil, err
	}
	cc, chans, reqs, err := ssh.NewClientConn(hop, "10.0.2.10:22", clientConfig(s))
	if err != nil {
		return nil, err
	}
	c3 := ssh.NewClient(cc, chans, reqs)
	l.t.Cleanup(func() { c3.Close() })
	return c3.Dial("tcp", target)
}

func (l *lab) last(node, kind string) jcss.Obj {
	l.mu.Lock()
	defer l.mu.Unlock()
	rs := l.records[node]
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i]["kind"] == kind {
			return rs[i]
		}
	}
	return nil
}

func echoes(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	err := within(5*time.Second, func() error { _, err := io.ReadFull(c, buf); return err })
	if err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
}

var errTimeout = errors.New("timed out")

// within runs f with a bound: an SSH channel has no read deadline.
func within(d time.Duration, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(d):
		return errTimeout
	}
}

// v2 reruns the auditor's check of an auth_ok record (SPEC-formats 10.3, V2): the certificate, the ticket and the
// user's signature over the session id pass steps 1 to 12 again on a fresh copy of the node state.
func v2(st *objects.FleetState, r jcss.Obj, userSig string) error {
	d := func(k string) []byte { b, _ := base64.StdEncoding.DecodeString(r[k].(string)); return b }
	sig, _ := base64.StdEncoding.DecodeString(userSig)
	hk, err := ssh.ParsePublicKey(d("host_key"))
	if err != nil {
		return err
	}
	signed, err := objects.AuthOKSigned(r) // N10: the host key signs the record
	if err != nil {
		return err
	}
	if _, err := sshsig.Verify(d("host_sig"), signed, objects.NSAuthOK, []ssh.PublicKey{hk}, sshsig.Options{}); err != nil {
		return err
	}
	node := *st
	node.Now = r["t"].(int64)
	node.Node = objects.NodeState{Bundle: st.Node.Bundle, Known: st.Node.Known, SIDs: map[string]bool{},
		Spent: map[string]bool{}}
	src, _ := r["src"].(string)
	_, front := r["via"]
	var hop []byte
	if _, ok := r["hop"]; ok {
		hop = d("hop")
	}
	return objects.Auth(&node, objects.AuthRequest{Cert: d("cert"), SID: d("sid"), UserSig: sig, Source: src,
		User: string(d("user_raw")), Front: front, Hop: hop, Nonce: objects.HopNonce(hop)})
}

// alice reaches the PLC through both nodes with the lab kit's certificate, and each node's auth_ok record carries
// the user's signature over the session id, so it passes the auditor's check (V2) on its own.
func TestReachThroughTwoNodes(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	c, err := l.reach("ok")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c)
	c.Close()
	for _, id := range []string{"node-1", "node-3"} {
		r := l.last(id, "auth_ok")
		if r == nil {
			t.Fatalf("%s: no auth_ok", id)
		}
		if err := v2(l.states[id], r, r["user_sig"].(string)); err != nil {
			t.Fatalf("%s: auth_ok does not pass V2: %v", id, err)
		}
		forged := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 83))
		if v2(l.states[id], r, forged) == nil {
			t.Fatalf("%s: V2 passes with another signature", id)
		}
		if l.last(id, "open_ok") == nil {
			t.Fatalf("%s: no open_ok", id)
		}
	}
	if src := l.last("node-3", "auth_ok")["src"]; src != "10.0.1.10" {
		t.Fatalf("node-3 saw %v, want node-1's egress", src)
	}
}

// Every refusal certificate of the lab kit is refused at the node and with the code the kit names (T1, T2, T6, Z1).
func TestLabCertificatesAreRefused(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	for name, want := range vecgen.LabCerts {
		if want.Expect == "reach" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			_, err := l.reach(name)
			if err == nil {
				t.Fatal("reached the PLC")
			}
			r := l.last(want.At, "refused")
			if r == nil || r["reason"] != want.Expect {
				t.Fatalf("%s: last refusal %v, want %s", want.At, r, want.Expect)
			}
		})
	}
}

// node-3 admits only node-1's egress: a client going to it directly is refused (T5); a session channel and a remote
// forward are refused on node-1.
func TestOnlyTheTicketedPath(t *testing.T) {
	l := newLab(t, time.Now().Unix())
	if _, err := ssh.Dial("tcp", l.addr["node-3"], clientConfig(l.signer("ok"))); err == nil {
		t.Fatal("node-3 admitted a client directly")
	}
	c1, err := ssh.Dial("tcp", l.addr["node-1"], clientConfig(l.signer("ok")))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	var oce *ssh.OpenChannelError
	if _, err := c1.NewSession(); !errors.As(err, &oce) || oce.Reason != ssh.Prohibited {
		t.Fatalf("session channel: %v, want refused as prohibited", err)
	}
	if _, err := c1.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Fatal("a remote forward was set up")
	}
	if _, err := c1.Dial("tcp", "10.0.3.10:22"); err == nil {
		t.Fatal("node-1 opened the PLC directly, skipping inner")
	}
	if r := l.last("node-1", "open_refused"); r == nil || r["reason"] != "path_successor" {
		t.Fatalf("open_refused: %v", r)
	}
	if r := l.last("node-3", "refused"); r == nil || r["reason"] != "path_predecessor" {
		t.Fatalf("node-3 refusal of the direct client: %v, want path_predecessor (T5)", r)
	}
}

// A live stream closes when the certificate expires (Z1): the kit is issued so that "short" ends 3 s from now.
func TestLiveStreamClosesAtCertificateExpiry(t *testing.T) {
	l := newLab(t, time.Now().Unix()-57)
	c, err := l.reach("short")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c)
	err = within(10*time.Second, func() error { _, err := c.Read(make([]byte, 1)); return err })
	if err == nil || errors.Is(err, errTimeout) {
		t.Fatalf("stream still open 10 s later: %v", err)
	}
	c.Close()
}
