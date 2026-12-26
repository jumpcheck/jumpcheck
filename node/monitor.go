package node

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/node/ipc"
	"golang.org/x/crypto/ssh"
)

// Split selects the process model of SPEC-node-split.md: with it, each connection is served by a worker that holds
// no key, state or record, and this process is the monitor. Without it (nil), the node serves connections itself.
type Split struct {
	// Start begins a worker for client and returns the monitor's end of its link and a function that waits for the
	// worker's end and returns its error. The worker owns client from here; the monitor keeps its own reference to
	// shut it down (MW-5).
	Start func(client net.Conn) (ipc.Link, func() error, error)
	procs bool // workers are processes: byte counts come from the kernel, sockets are shut down, not only closed
	// filterStart starts a filter process for a content-restricted channel (SPEC-node-split 5); nil runs the filter
	// in the monitor.
	filterStart func(target, peer net.Conn, ch uint64) (ipc.Link, func() error, error)
}

// InProcess runs each worker as a goroutine over an in-memory link: the whole protocol, guard and message limits
// included, without process separation (SPEC-node-split 6.5: development systems and tests).
func InProcess() *Split {
	return &Split{Start: func(client net.Conn) (ipc.Link, func() error, error) {
		mon, wrk := ipc.Pipe()
		done := make(chan error, 1)
		go func() { done <- RunWorker(client, ipc.NewPort(wrk, ipc.Worker, ipc.Monitor)) }()
		return mon, func() error { return <-done }, nil
	}}
}

// rekey cap of SPEC-node-split 4.3 (MW-3)
const (
	rekeyEvery = 600 * time.Second
	rekeyBytes = 1 << 30
)

// countConn counts the bytes read and written through it. The monitor hands it to a worker in place of the socket,
// so the close record's byte counts are the monitor's own (MW-8); a split across processes reads them from TCP_INFO
// instead.
type countConn struct {
	net.Conn
	rd, wr atomic.Int64
}

func (c *countConn) Read(p []byte) (int, error) {
	k, err := c.Conn.Read(p)
	c.rd.Add(int64(k))
	return k, err
}

func (c *countConn) Write(p []byte) (int, error) {
	k, err := c.Conn.Write(p)
	c.wr.Add(int64(k))
	return k, err
}

// Unwrap is the counted socket, for passing its descriptor.
func (c *countConn) Unwrap() net.Conn { return c.Conn }

// CloseWrite half-closes a TCP target, as the relay in one process does.
func (c *countConn) CloseWrite() error {
	if hc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return nil
}

// mChan is one open channel of a worker, as the monitor holds it.
type mChan struct {
	a     *admittedOpen
	cc    *countConn // the target, counted
	start time.Time
	done  chan struct{} // closed when the monitor forgets the channel
}

type mEvent struct {
	m      ipc.Msg
	c      net.Conn
	err    error
	open   *openDone
	end    *chanEnd
	expire bool // the handshake deadline
}

type openDone struct {
	n   uint64
	a   *admittedOpen
	pre []byte
}

type chanEnd struct {
	ch  uint64
	why string
}

// handleSplit is handle as the monitor: the same limits and the same records, with the SSH side in a worker.
func (n *Node) handleSplit(c net.Conn, src string, sem chan struct{}, a *arrival) {
	if a != nil {
		defer a.release()
	} else {
		defer n.release(src)
	}
	defer c.Close()
	defer n.recovered("handle") // the counter name of one process: a fault in one connection, counted
	slot := true
	freeSlot := func() {
		if slot {
			slot = false
			<-sem
		}
	}
	defer freeSlot()
	lg := &login{via: a}
	defer func() { // session ids and browser session keys live as long as their connection (N7, 12.3 step 11)
		n.mu.Lock()
		if lg.rawSID != nil {
			delete(n.cfg.State.Node.SIDs, string(lg.rawSID))
		}
		if lg.heldKey != "" {
			delete(n.sessKeys, lg.heldKey)
		}
		n.mu.Unlock()
	}()
	expectHop := false
	if a == nil && n.peers[src] && n.predAuthKey() { // H16: the monitor sends the nonce and keeps it (SR-3)
		lg.nonce = make([]byte, objects.HopNonceLen)
		_, _ = rand.Read(lg.nonce)
		if _, err := c.Write([]byte(hopNonceLine + base64.StdEncoding.EncodeToString(lg.nonce) + "\r\n")); err != nil {
			return
		}
		expectHop = true
	}
	client := &countConn{Conn: c}
	link, wait, err := n.cfg.Split.Start(client)
	if err != nil {
		n.count("worker_spawn_refused")
		return
	}
	port := ipc.NewPort(link, ipc.Monitor, ipc.Worker)
	m := &monitor{n: n, lg: lg, port: port, g: ipc.NewGuard(ipc.Worker), client: client, src: src,
		expectHop: expectHop, evs: make(chan mEvent), quit: make(chan struct{}), killCh: make(chan struct{}, 1),
		chans: map[uint64]*mChan{}, freeSlot: freeSlot}
	m.run()
	switch err := wait(); {
	case errors.Is(err, errBannerExit):
		n.count("banner_invalid")
	case err != nil && !m.exited: // an abnormal exit: killed, crashed, or a fault it reported
		n.count("worker_exit")
	}
}

type monitor struct {
	n         *Node
	lg        *login
	port      *ipc.Port
	g         *ipc.Guard
	client    *countConn
	src       string
	expectHop bool
	evs       chan mEvent // unbuffered: once the loop has ended, a post can only take the quit branch
	quit      chan struct{}
	killCh    chan struct{}
	chans     map[uint64]*mChan // by IPC channel number
	inflight  int
	limit     int
	freeSlot  func()
	sid       []byte // the bound session id: the first exchange hash this monitor signed (MW-1)
	lastSign  time.Time
	lastBytes int64
	live      bool // registered for re-evaluation
	exited    bool // the worker went away with channels open: counted once as worker_exit
	closeOnce sync.Once
}

func (m *monitor) post(e mEvent) {
	select {
	case m.evs <- e:
	case <-m.quit:
		if e.c != nil {
			e.c.Close()
		}
		if e.open != nil && e.open.a != nil { // admitted while the worker went away: its open_ok has a close
			m.n.closeRec(m.lg, e.open.a.ch0, m.endReason(), 0, 0, time.Now())
			m.n.forget(m.lg, e.open.a.ch0)
			e.open.a.out.Close()
		}
	}
}

func (m *monitor) run() {
	defer close(m.quit)
	go func() {
		for {
			msg, c, err := m.port.Recv()
			m.post(mEvent{m: msg, c: c, err: err})
			if err != nil {
				return
			}
		}
	}()
	hs := time.AfterFunc(m.n.cfg.Limits.Handshake, func() { m.post(mEvent{expire: true}) })
	defer hs.Stop()
	m.lg.kill = func() { // the session deadline or a bundle change (sync.go): never blocks
		select {
		case m.killCh <- struct{}{}:
		default:
		}
	}
	defer m.shutdown()
	for {
		select {
		case <-m.killCh:
			return
		case e := <-m.evs:
			switch {
			case e.expire:
				if m.g.State() != ipc.StSession {
					return
				}
			case e.err != nil:
				if errors.Is(e.err, ipc.ErrViolation) {
					m.n.count("ipc_violation")
				}
				return
			case e.open != nil:
				if !m.opened(e.open) {
					return
				}
			case e.end != nil:
				m.endChan(e.end.ch, e.end.why, true)
			default:
				if e.c != nil { // only the monitor attaches sockets
					e.c.Close()
					m.n.count("ipc_violation")
					return
				}
				if err := m.g.Recv(e.m); err != nil {
					m.n.count("ipc_violation")
					return
				}
				if !m.handle(e.m) {
					return
				}
			}
		}
	}
}

// send answers through the guard; false means the worker is gone or the monitor broke the protocol.
func (m *monitor) send(msg ipc.Msg, c net.Conn) bool {
	if err := m.g.Send(msg); err != nil {
		m.n.count("panic:monitor_protocol")
		if c != nil {
			c.Close()
		}
		return false
	}
	return m.port.Send(msg, c) == nil
}

func (m *monitor) handle(msg ipc.Msg) bool {
	n := m.n
	switch t := msg.(type) {
	case ipc.Hello:
		return m.send(ipc.Config{HostKeys: [][]byte{n.host.PublicKey().Marshal()}, Kex: n.kexFor(),
			AuthAlgs: n.authAlgos(), AuthTries: uint64(n.cfg.Limits.AuthTries),
			HandshakeMS: uint64(n.cfg.Limits.Handshake / time.Millisecond), ExpectHop: m.expectHop}, nil)
	case ipc.KexSign:
		return m.kexSign(t)
	case ipc.Auth:
		return m.auth(t)
	case ipc.Open:
		if len(m.chans)+m.inflight >= m.limit {
			n.count("open_refused:channels")
			return m.send(ipc.OpenRefused{N: t.N}, nil)
		}
		m.inflight++
		go m.admit(t)
		return true
	case ipc.Close:
		mc := m.chans[t.Ch]
		if mc == nil {
			return true // it crossed the monitor's end: the record is written
		}
		why, reported := t.Why, true
		if why == "client" && m.pastDeadline() {
			why, reported = m.lg.endWhy, false
		}
		m.forgetChanBy(t.Ch, why, reported)
		return true
	}
	return false
}

func (m *monitor) pastDeadline() bool {
	m.n.mu.Lock()
	defer m.n.mu.Unlock()
	return !m.lg.deadline.IsZero() && !time.Now().Before(m.lg.deadline)
}

// endReason is the close reason for channels the monitor ends because the worker or the session went away: the
// session's end reason once its deadline passed, else worker_exit (SPEC-node-split 3 step 9).
func (m *monitor) endReason() string {
	if m.pastDeadline() {
		return m.lg.endWhy
	}
	return "worker_exit"
}

func (m *monitor) kexSign(t ipc.KexSign) bool {
	n := m.n
	pub := n.host.PublicKey()
	if t.Alg != pub.Type() {
		n.count("ipc_violation")
		return false
	}
	if m.g.State() == ipc.StSession { // a rekey (MW-3): one per rekeyEvery or rekeyBytes, whichever comes first
		moved := m.moved()
		if time.Since(m.lastSign) < rekeyEvery && moved-m.lastBytes < rekeyBytes {
			n.count("kex_rekey_refused")
			return m.send(ipc.SigRefused{}, nil)
		}
		n.count("kex_rekey_signed")
	} else {
		m.sid = append([]byte(nil), t.H...) // the bound session id (MW-1)
	}
	signer, ok := n.host.(ssh.AlgorithmSigner)
	if !ok {
		return false
	}
	sig, err := signer.SignWithAlgorithm(rand.Reader, t.H, t.Alg)
	if err != nil {
		return false
	}
	m.lastSign, m.lastBytes = time.Now(), m.moved()
	return m.send(ipc.Sig{Sig: ssh.Marshal(sig)}, nil)
}

func (m *monitor) auth(t ipc.Auth) bool {
	n, lg := m.n, m.lg
	refused := func() bool {
		if !m.send(ipc.AuthRefused{}, nil) {
			return false
		}
		return m.g.State() != ipc.StDead
	}
	key, err := ssh.ParsePublicKey(t.Cert)
	cert, ok := key.(*ssh.Certificate)
	if err != nil || !ok || cert.Type() != t.Alg {
		_ = n.refuse(reason.CertMalformed, m.src)
		return refused()
	}
	lg.hop = t.Hop
	in := authIn{user: string(t.UserRaw), sid: m.sid, sig: t.UserSig, cert: cert, src: m.src,
		clientVersion: t.ClientVersion, kex: t.Kex, fromWorker: true}
	if err := n.authorize(lg, in); err != nil {
		return refused()
	}
	m.freeSlot()
	m.limit = n.cfg.Limits.Channels
	if lg.sess.Pos < len(lg.sess.Path)-1 { // the path comes from the ticket; a recheck does not change it
		m.limit = n.cfg.Limits.HopChannels
	}
	n.locked(func(st *objects.FleetState) { // from here a bundle load re-evaluates this login (Z2, F3)
		lg.chans = map[uint64]*liveChan{}
		lg.expiry = time.AfterFunc(time.Until(lg.deadline), lg.kill)
		n.live[lg] = true
		n.recheck(st, lg) // a bundle applied since the decision; a no-op otherwise
		st.Node.Session = nil
	})
	m.live = true
	until := time.Now().Add(time.Until(lg.deadline)).Unix()
	if until < 1700000000 {
		until = 1700000000
	}
	return m.send(ipc.AuthOK{Until: uint64(until)}, nil)
}

// admit runs step 13 and the dial off the event loop, then posts the result.
func (m *monitor) admit(t ipc.Open) {
	defer func() { // a fault in one open refuses that open only, and the worker still gets its answer (N2b)
		if r := recover(); r != nil {
			m.n.count("panic:open")
			m.post(mEvent{open: &openDone{n: t.N}})
		}
	}()
	n, lg := m.n, m.lg
	a, rf := n.admitOpen(lg, t.Req)
	var pre []byte
	if rf == nil && ruleKind(a.sess.Rule) == "hop" { // H16: the monitor makes the hop statement (MW-10)
		var err error
		if pre, err = n.hopHello(a.out, lg, a.sess, a.target); err != nil {
			a.refuse("connect_failed")
			a.out.Close()
			n.forget(lg, a.ch0)
			a = nil
		}
	}
	if a != nil && n.openOK(lg, a) != nil { // L9
		a.out.Close()
		n.forget(lg, a.ch0)
		a = nil
	}
	if rf != nil {
		a = nil
	}
	m.post(mEvent{open: &openDone{n: t.N, a: a, pre: pre}})
}

// opened answers an open: the target socket (or, for a content-restricted kind, a pipe to its filter), or a refusal.
func (m *monitor) opened(d *openDone) bool {
	m.inflight--
	if d.a == nil {
		return m.send(ipc.OpenRefused{N: d.n}, nil)
	}
	ch := m.g.NextCh()
	cc := &countConn{Conn: d.a.out}
	mc := &mChan{a: d.a, cc: cc, start: time.Now(), done: make(chan struct{})}
	m.chans[ch] = mc
	var give net.Conn = cc
	if ruleKind(d.a.sess.Rule) == "modbus" { // MW-4: the target stays with a filter; the worker gets a pipe
		if give = m.filter(ch, cc); give == nil {
			m.forgetChan(ch, m.endReason())
			return m.send(ipc.OpenRefused{N: d.n}, nil)
		}
	}
	go func() {
		select {
		case why := <-d.a.lc.stop: // re-evaluation at a bundle load ended this channel
			m.post(mEvent{end: &chanEnd{ch: ch, why: why}})
		case <-mc.done:
		}
	}()
	return m.send(ipc.Opened{N: d.n, Ch: ch, Pre: d.pre}, give)
}

// filter is the read-only Modbus filter between a worker and its target (SPEC-node-split 5): a process of its own
// where workers are processes, else here. Either way the worker never holds the target.
func (m *monitor) filter(ch uint64, target *countConn) net.Conn {
	mine, theirs, err := connPair()
	if err != nil {
		target.Close()
		return nil
	}
	if fs := m.n.cfg.Split.filterStart; fs != nil {
		link, wait, err := fs(target, mine, ch)
		mine.Close() // the filter holds its own duplicate
		if err != nil {
			m.n.count("worker_spawn_refused")
			theirs.Close()
			return nil
		}
		go m.watchFilter(ch, link, wait, m.chans[ch].done)
		return theirs
	}
	go func() {
		defer m.n.recovered("filter")
		_, err := modbusReadOnly(target, mine)
		if errors.Is(err, errViewViolation) { // nothing more reaches the target; the channel ends now
			m.n.count("view_violation:modbus")
			target.Close()
			mine.Close()
			m.post(mEvent{end: &chanEnd{ch: ch, why: "view_violation"}})
			return
		}
		_ = target.CloseWrite()
	}()
	go func() {
		_, _ = io.Copy(mine, target)
		mine.Close()
	}()
	return theirs
}

// watchFilter is the monitor's side of a filter process: hello and config, then at most one violation. A
// violation ends the channel with view_violation; a filter that breaks the protocol is counted and its channel ends
// as a departed process's would.
func (m *monitor) watchFilter(ch uint64, link ipc.Link, wait func() error, done chan struct{}) {
	port, g := ipc.NewPort(link, ipc.Monitor, ipc.Filter), ipc.NewGuard(ipc.Filter)
	stop := make(chan struct{})
	go func() { // the channel ended: a filter still up 2 s later is killed, even one that ignores end of file
		select {
		case <-done:
			port.Close()
		case <-stop:
		}
	}()
	defer func() {
		close(stop)
		port.Close() // a filter that outlives this by 2 s is killed
		_ = wait()
	}()
	broken := func() {
		m.n.count("filter_violation")
		m.post(mEvent{end: &chanEnd{ch: ch, why: m.endReason()}})
	}
	for {
		msg, c, err := port.Recv()
		if err != nil {
			if errors.Is(err, ipc.ErrViolation) {
				broken()
			}
			return
		}
		if c != nil || g.Recv(msg) != nil {
			if c != nil {
				c.Close()
			}
			broken()
			return
		}
		switch t := msg.(type) {
		case ipc.Hello:
			cfg := ipc.Config{}
			if g.Send(cfg) != nil || port.Send(cfg, nil) != nil {
				return
			}
		case ipc.Violation:
			if t.Ch != ch {
				broken()
				return
			}
			m.n.count("view_violation:modbus")
			m.post(mEvent{end: &chanEnd{ch: ch, why: "view_violation"}})
			return
		}
	}
}

// endChan is a channel the monitor ends: its target is shut down before the record (MW-5).
func (m *monitor) endChan(ch uint64, why string, notify bool) {
	mc := m.chans[ch]
	if mc == nil {
		return
	}
	shutdownConn(mc.cc)
	if notify {
		m.send(ipc.End{Ch: ch}, nil)
	}
	m.forgetChan(ch, why)
}

// forgetChan writes the close record of a channel whose target is already shut down or ended.
func (m *monitor) forgetChan(ch uint64, why string) { m.forgetChanBy(ch, why, false) }

// forgetChanBy is forgetChan; reported marks a reason the worker gave.
func (m *monitor) forgetChanBy(ch uint64, why string, reported bool) {
	mc := m.chans[ch]
	shutdownConn(mc.cc) // a worker's close: shut the target down before the record (SR-2)
	rd, wr := mc.cc.rd.Load(), mc.cc.wr.Load()
	if m.n.cfg.Split.procs { // the worker moved the bytes: the kernel counted them (MW-8)
		if r, w, ok := tcpBytes(mc.cc); ok {
			rd, wr = r, w
		}
	}
	mc.cc.Close()
	delete(m.chans, ch)
	close(mc.done)
	m.n.closeRecBy(m.lg, mc.a.ch0, why, rd, wr, mc.start, reported)
	m.n.forget(m.lg, mc.a.ch0)
}

// shutdown ends the worker: every open channel is closed with its record, the client and the link are closed.
func (m *monitor) shutdown() {
	m.closeOnce.Do(func() {
		why := m.endReason()
		if why == "worker_exit" && len(m.chans) > 0 {
			m.n.count("worker_exit")
			m.exited = true
		}
		for ch := range m.chans {
			m.forgetChan(ch, why)
		}
		shutdownConn(m.client)
		m.client.Close()
		m.port.Close()
		if m.live {
			n := m.n
			n.mu.Lock()
			delete(n.live, m.lg)
			m.lg.expiry.Stop()
			n.mu.Unlock()
			n.writeSuppressed(m.lg, m.lg.ref.take(0)) // what the last window counted
		}
	})
}

// moved is the bytes the client connection carried, for the rekey cap.
func (m *monitor) moved() int64 {
	if m.n.cfg.Split.procs {
		if r, w, ok := tcpBytes(m.client); ok {
			return r + w
		}
	}
	return m.client.rd.Load() + m.client.wr.Load()
}

// shutdownConn shuts a socket down in both directions before closing this reference: once a worker holds a
// duplicate, only shutdown reaches the shared socket (MW-5).
func shutdownConn(c net.Conn) {
	base := c
	for {
		u, ok := base.(ipc.Unwrapper)
		if !ok {
			break
		}
		base = u.Unwrap()
	}
	if s, ok := base.(interface {
		CloseRead() error
		CloseWrite() error
	}); ok {
		_ = s.CloseRead()
		_ = s.CloseWrite()
	}
}

// SplitOptions configure the process split.
type SplitOptions struct {
	// Unsandboxed runs workers without confinement or separation (-unsandboxed-dev, D3): development only.
	Unsandboxed bool
	// WorkerUID and WorkerGID are the fallback separation (6.3) where namespaces are refused; 0 means none.
	WorkerUID, WorkerGID uint32
	// Channels is the largest channel limit of a connection; RLIMIT_NOFILE is Channels + 8 (SR-1). Default 16.
	Channels int
	// ProbeFile is a file of the monitor's that the canary must not open in the fallback (6.4); default: a file the
	// monitor creates with mode 0600 for the probe.
	ProbeFile string

	trap bool   // tests: SIGSYS with a traceback instead of a silent kill
	noNS bool   // tests: skip namespaces, to exercise the fallback
	role string // tests: start children in this role instead of "worker"
}

// Isolation is what the probe showed, layer by layer (SPEC-node-split 6.4 and 9; the heartbeat member, J12).
type Isolation = objects.Isolation
