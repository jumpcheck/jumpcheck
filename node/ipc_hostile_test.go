package node

import (
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/node/ipc"
	"golang.org/x/crypto/ssh"
)

// P5 of SPEC-node-split 10: a compromised worker, played by the test over the IPC link of a real monitor. The
// subject is the monitor's side: what it signs, what it admits, and that it ends a worker that breaks section 4.

type hostile struct {
	t    *testing.T
	l    ipc.Link
	done chan struct{}
	cfg  ipc.Config
}

// hostileLab is a lab whose node-1 hands each connection to the test instead of a worker.
func hostileLab(t *testing.T, issued int64) (*lab, func() *hostile) {
	links := make(chan *hostile, 1)
	l := newLab(t, issued, func(id string, c *Config) {
		if id != "node-1" {
			return
		}
		c.Split = &Split{Start: func(net.Conn) (ipc.Link, func() error, error) {
			mon, wrk := ipc.Pipe()
			h := &hostile{t: t, l: wrk, done: make(chan struct{})}
			links <- h
			return mon, func() error { <-h.done; return nil }, nil
		}}
	})
	return l, func() *hostile {
		c, err := net.Dial("tcp", l.addr["node-1"])
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		h := <-links
		t.Cleanup(h.close)
		h.send(ipc.Hello{Build: "hostile"})
		cfg, ok := h.recv().(ipc.Config)
		if !ok {
			t.Fatal("no config")
		}
		h.cfg = cfg
		return h
	}
}

func (h *hostile) close() {
	select {
	case <-h.done:
	default:
		h.l.Close()
		close(h.done)
	}
}

func (h *hostile) send(m ipc.Msg) {
	h.t.Helper()
	b, err := ipc.Encode(m, ipc.Worker)
	if err != nil {
		h.t.Fatal(err)
	}
	h.raw(b)
}

func (h *hostile) raw(b []byte) {
	h.t.Helper()
	if err := h.l.Send(b, nil); err != nil {
		h.t.Fatal(err)
	}
}

// recv is the monitor's next message, or nil once the monitor has ended the link.
func (h *hostile) recv() ipc.Msg {
	h.t.Helper()
	m, c := h.recvConn()
	if c != nil {
		c.Close()
	}
	return m
}

// recvConn is recv with the socket a message carries (opened: the target).
func (h *hostile) recvConn() (ipc.Msg, net.Conn) {
	h.t.Helper()
	type got struct {
		b   []byte
		c   net.Conn
		err error
	}
	ch := make(chan got, 1)
	go func() { b, c, err := h.l.Recv(); ch <- got{b, c, err} }()
	select {
	case g := <-ch:
		if g.err != nil {
			return nil, nil
		}
		m, err := ipc.Decode(g.b, ipc.Monitor)
		if err != nil {
			h.t.Fatalf("the monitor sent %q: %v", g.b, err)
		}
		return m, g.c
	case <-time.After(5 * time.Second):
		h.t.Fatal("the monitor neither answered nor ended the link")
		return nil, nil
	}
}

func (h *hostile) alg() string {
	k, err := ssh.ParsePublicKey(h.cfg.HostKeys[0])
	if err != nil {
		h.t.Fatal(err)
	}
	return k.Type()
}

func (h *hostile) kex(hash []byte) ipc.Msg {
	h.send(ipc.KexSign{Alg: h.alg(), H: hash})
	return h.recv()
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// authFor is the auth message a real client's worker would send for session id sid.
func authFor(t *testing.T, l *lab, h *hostile, name string, sid []byte) ipc.Auth {
	s := l.signer(name)
	cert := s.PublicKey().Marshal()
	alg := s.PublicKey().Type()
	d := ssh.Marshal(struct{ S []byte }{sid})
	d = append(d, 50)
	d = append(d, ssh.Marshal(struct {
		User, Service, Method string
		Sign                  bool
		Alg                   string
		Key                   []byte
	}{"alice", "ssh-connection", "publickey", true, alg, cert})...)
	sig, err := s.Sign(rand.Reader, d)
	if err != nil {
		t.Fatal(err)
	}
	return ipc.Auth{UserRaw: []byte("alice"), Alg: alg, Cert: cert, UserSig: ssh.Marshal(sig),
		ClientVersion: []byte("SSH-2.0-hostile"), Kex: h.cfg.Kex[0]}
}

func TestHostileWorkerIPC(t *testing.T) {
	l, session := hostileLab(t, time.Now().Unix())
	n1 := l.nodes["node-1"]
	killed := func(name string, h *hostile, before int64) {
		t.Helper()
		if m := h.recv(); m != nil {
			t.Fatalf("%s: the monitor answered %#v, want the link ended", name, m)
		}
		if !eventually(func() bool { return n1.Count("ipc_violation") > before }) {
			t.Fatalf("%s: ipc_violation not counted", name)
		}
	}

	// kex_sign with an h of 33 bytes: outside the message's limits.
	h, before := session(), n1.Count("ipc_violation")
	b, err := jcss.Encode(jcss.Obj{"op": "kex_sign", "alg": h.alg(), "h": b64(random(33))})
	if err != nil {
		t.Fatal(err)
	}
	h.raw(b)
	killed("kex_sign of 33 bytes", h, before)

	// A second kex_sign before auth: an exchange-hash oracle (MW-2's bound).
	h, before = session(), n1.Count("ipc_violation")
	if _, ok := h.kex(random(32)).(ipc.Sig); !ok {
		t.Fatal("first kex_sign not signed")
	}
	h.send(ipc.KexSign{Alg: h.alg(), H: random(32)})
	killed("second kex_sign before auth", h, before)

	// A signature over anything but an exchange hash: there is no such op.
	for _, op := range []string{"heartbeat_sign", "hop_sign", "sign"} {
		h, before = session(), n1.Count("ipc_violation")
		b, _ := jcss.Encode(jcss.Obj{"op": op, "body": b64(random(32))})
		h.raw(b)
		killed(op, h, before)
	}

	// A real login, then a rekey at once: beyond the cap (MW-3), refused, the session lives on.
	a := session()
	sidA := random(32)
	if _, ok := a.kex(sidA).(ipc.Sig); !ok {
		t.Fatal("kex_sign not signed")
	}
	authA := authFor(t, l, a, "ok", sidA)
	a.send(authA)
	if m, ok := a.recv().(ipc.AuthOK); !ok {
		t.Fatalf("a valid auth: %#v, want auth_ok", m)
	}
	rr := n1.Count("kex_rekey_refused")
	if m := a.kex(random(32)); m == nil {
		t.Fatal("rekey beyond the cap: the link ended, want sig_refused")
	} else if _, ok := m.(ipc.SigRefused); !ok {
		t.Fatalf("rekey beyond the cap: %#v, want sig_refused", m)
	}
	if n1.Count("kex_rekey_refused") != rr+1 {
		t.Fatal("kex_rekey_refused not counted")
	}

	// MW-1: the recorded (user signature, certificate) of session A, replayed by another worker that had its own
	// exchange hash signed. The monitor verifies against the hash it signed for this worker: refused.
	r := session()
	if _, ok := r.kex(random(32)).(ipc.Sig); !ok {
		t.Fatal("kex_sign not signed")
	}
	r.send(authA)
	if m, ok := r.recv().(ipc.AuthRefused); !ok {
		t.Fatalf("replayed auth: %#v, want auth_refused", m)
	}
	// Replayed under session A's own id, which this worker has the monitor sign (the oracle of MW-2, bounded to one
	// hash per worker): A's session id is live, so the node refuses it a second time.
	r2 := session()
	if _, ok := r2.kex(sidA).(ipc.Sig); !ok {
		t.Fatal("kex_sign not signed")
	}
	r2.send(authA)
	if m, ok := r2.recv().(ipc.AuthRefused); !ok {
		t.Fatalf("auth replayed under session A's own id: %#v, want auth_refused (session id already used)", m)
	}
}

// MW-5: a worker that ignores the deadline. The test's worker logs in with a certificate that expires about 3 s
// later, opens a hop, and then ignores every message; the monitor still shuts the target down at the deadline and
// writes the close itself.
func TestDeadlineHoldsAgainstAWorkerThatIgnoresIt(t *testing.T) {
	l, session := hostileLab(t, time.Now().Unix()-57) // the lab's "short" certificate: about 3 s left
	h := session()
	sid := random(32)
	if _, ok := h.kex(sid).(ipc.Sig); !ok {
		t.Fatal("kex_sign not signed")
	}
	h.send(authFor(t, l, h, "short", sid))
	if m, ok := h.recv().(ipc.AuthOK); !ok {
		t.Fatalf("auth: %#v, want auth_ok", m)
	}
	h.send(ipc.Open{N: 0, Req: ssh.Marshal(struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}{"10.0.2.10", 22, "127.0.0.1", 50000})})
	m, target := h.recvConn()
	if _, ok := m.(ipc.Opened); !ok || target == nil {
		t.Fatalf("open: %#v, want opened with the target", m)
	}
	defer target.Close()
	go func() { // ignore everything the monitor says from here on: no close, no end of the channel
		for {
			if _, _, err := h.l.Recv(); err != nil {
				return
			}
		}
	}()
	start := time.Now()
	_ = target.SetReadDeadline(start.Add(15 * time.Second))
	buf := make([]byte, 512)
	var err error
	for err == nil {
		_, err = target.Read(buf)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the target was still open 15 s later: the deadline depends on the worker")
	}
	if !eventually(func() bool { cl := l.last("node-1", "close"); return cl != nil }) {
		t.Fatal("no close record at node-1")
	}
	if cl := l.last("node-1", "close"); cl["worker_reported"] != nil || cl["reason"] == "client" {
		t.Fatalf("close %v: want the monitor's own reason, not the worker's", cl)
	}
}
