package node

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"github.com/jumpcheck/jumpcheck/node/ipc"
	"golang.org/x/crypto/ssh"
)

// The worker side of the split (SPEC-node-split.md): one connection's SSH transport and relays, and nothing else.
// It holds no key, no state and no record; it asks the monitor over its port for the one host-key signature of the
// key exchange, for the login decision and for every target. Its errors end its own connection only.

// buildID is what hello carries: the main module's version and VCS revision (section 4.2).
func buildID() string {
	id := "devel"
	if bi, ok := debug.ReadBuildInfo(); ok {
		id = bi.Main.Version
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				id += " " + s.Value
			}
		}
	}
	if len(id) > 128 {
		id = id[:128]
	}
	return id
}

// errBannerExit is how a worker reports a bad client banner: the monitor counts banner_invalid from the worker's
// end, as the node in one process counts it.
var errBannerExit = errors.New("worker: client banner invalid")

// workerPort demultiplexes the monitor's answers: one outstanding request other than open, opens by n, and end
// notices (section 4.1).
type workerPort struct {
	p       *ipc.Port
	mu      sync.Mutex
	req     chan ipc.Msg // the answer to the outstanding non-open request
	opens   map[uint64]chan openAnswer
	ends    map[uint64]func()
	nextN   uint64
	slots   chan uint64 // free open numbers 0 to 3
	dead    chan struct{}
	deadErr error
}

type openAnswer struct {
	m ipc.Msg
	c net.Conn
}

func newWorkerPort(p *ipc.Port) *workerPort {
	w := &workerPort{p: p, req: make(chan ipc.Msg, 1), opens: map[uint64]chan openAnswer{}, ends: map[uint64]func(){},
		slots: make(chan uint64, 4), dead: make(chan struct{})}
	for i := uint64(0); i < 4; i++ {
		w.slots <- i
	}
	go w.read()
	return w
}

func (w *workerPort) read() {
	defer close(w.dead)
	for {
		m, c, err := w.p.Recv()
		if err != nil {
			w.deadErr = err
			return
		}
		switch t := m.(type) {
		case ipc.Opened:
			w.deliverOpen(t.N, openAnswer{m, c})
		case ipc.OpenRefused:
			w.deliverOpen(t.N, openAnswer{m, nil})
		case ipc.End:
			w.mu.Lock()
			f := w.ends[t.Ch]
			delete(w.ends, t.Ch)
			w.mu.Unlock()
			if f != nil {
				f()
			}
		default:
			if c != nil {
				c.Close()
			}
			select {
			case w.req <- m:
			default: // an answer nobody asked for: the monitor broke the protocol; stop
				w.deadErr = fmt.Errorf("worker: unexpected %s", m.Op())
				return
			}
		}
	}
}

func (w *workerPort) deliverOpen(n uint64, a openAnswer) {
	w.mu.Lock()
	ch := w.opens[n]
	delete(w.opens, n)
	w.mu.Unlock()
	if ch == nil {
		if a.c != nil {
			a.c.Close()
		}
		return
	}
	ch <- a
}

// call sends a non-open request and waits for its answer.
func (w *workerPort) call(m ipc.Msg) (ipc.Msg, error) {
	if err := w.p.Send(m, nil); err != nil {
		return nil, err
	}
	select {
	case a := <-w.req:
		return a, nil
	case <-w.dead:
		return nil, fmt.Errorf("worker: monitor gone: %v", w.deadErr)
	}
}

// open asks for a target. It blocks while four opens are outstanding.
func (w *workerPort) open(req []byte) (ipc.Msg, net.Conn, error) {
	var n uint64
	select {
	case n = <-w.slots:
	case <-w.dead:
		return nil, nil, errors.New("worker: monitor gone")
	}
	defer func() { w.slots <- n }()
	ch := make(chan openAnswer, 1)
	w.mu.Lock()
	w.opens[n] = ch
	w.mu.Unlock()
	if err := w.p.Send(ipc.Open{N: n, Req: req}, nil); err != nil {
		return nil, nil, err
	}
	select {
	case a := <-ch:
		return a.m, a.c, nil
	case <-w.dead:
		return nil, nil, errors.New("worker: monitor gone")
	}
}

// proxySigner is the host key as the worker sees it: the public half from config, signatures from the monitor.
type proxySigner struct {
	pub ssh.PublicKey
	w   *workerPort
}

func (s *proxySigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *proxySigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(r, data, "")
}

func (s *proxySigner) SignWithAlgorithm(_ io.Reader, data []byte, alg string) (*ssh.Signature, error) {
	if alg == "" {
		alg = s.pub.Type()
	}
	a, err := s.w.call(ipc.KexSign{Alg: alg, H: data})
	if err != nil {
		return nil, err
	}
	sig, ok := a.(ipc.Sig)
	if !ok {
		return nil, errors.New("worker: host signature refused")
	}
	out := new(ssh.Signature)
	if err := ssh.Unmarshal(sig.Sig, out); err != nil {
		return nil, err
	}
	return out, nil
}

// RunWorker serves one client connection as a worker (SPEC-node-split 3 steps 4 to 9). It returns when the
// connection ends; errBannerExit when the client's first bytes were not an SSH banner.
func RunWorker(client net.Conn, p *ipc.Port) error {
	defer client.Close()
	defer p.Close()
	w := newWorkerPort(p)
	a, err := w.call(ipc.Hello{Build: buildID()})
	if err != nil {
		return err
	}
	cfg, ok := a.(ipc.Config)
	if !ok || len(cfg.HostKeys) == 0 {
		return errors.New("worker: no config")
	}
	pub, err := ssh.ParsePublicKey(cfg.HostKeys[0])
	if err != nil {
		return err
	}
	_ = client.SetDeadline(time.Now().Add(time.Duration(cfg.HandshakeMS) * time.Millisecond))
	var sig []byte
	bc := &bannerConn{Conn: client, hopOK: cfg.ExpectHop}
	sc := &ssh.ServerConfig{
		Config:                  ssh.Config{KeyExchanges: cfg.Kex, Ciphers: cipherAlgos, MACs: macAlgos},
		ServerVersion:           "SSH-2.0-jumpcheck",
		MaxAuthTries:            int(cfg.AuthTries),
		PublicKeyAuthAlgorithms: cfg.AuthAlgs,
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if _, ok := key.(*ssh.Certificate); !ok {
				return nil, errors.New("certificate required")
			}
			return &ssh.Permissions{}, nil // the decision is the monitor's, once the signature verified
		},
		AuthSignatureCallback: func(_ ssh.ConnMetadata, _ ssh.PublicKey, s []byte) { sig = s },
		VerifiedPublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey, p *ssh.Permissions,
			_ string) (*ssh.Permissions, error) {
			cert := key.(*ssh.Certificate)
			req := ipc.Auth{UserRaw: []byte(conn.User()), Alg: cert.Type(), Cert: cert.Marshal(), UserSig: sig,
				ClientVersion: conn.ClientVersion(), Hop: bc.hop}
			sig = nil
			if am, ok := conn.(ssh.AlgorithmsConnMetadata); ok {
				req.Kex = am.Algorithms().KeyExchange
			}
			if len(req.UserRaw) > 1024 || len(req.ClientVersion) > 255 || len(req.UserSig) == 0 {
				return nil, errors.New("refused") // outside the message's limits; the monitor decides everything else
			}
			a, err := w.call(req)
			if err != nil {
				return nil, err
			}
			if _, ok := a.(ipc.AuthOK); !ok {
				return nil, errors.New("refused")
			}
			return p, nil
		},
	}
	sc.AddHostKey(&proxySigner{pub: pub, w: w})
	conn, chans, reqs, err := ssh.NewServerConn(bc, sc)
	if bc.bad {
		return errBannerExit
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = client.SetDeadline(time.Time{})
	go workerRequests(reqs)                // a probe build answers probe requests here (SPEC-node-split 10)
	go func() { <-w.dead; conn.Close() }() // the monitor ended the session or died
	var wg sync.WaitGroup
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			_ = nc.Reject(ssh.Prohibited, "only direct-tcpip")
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			workerChannel(w, conn, nc)
		}()
	}
	wg.Wait()
	return nil
}

// workerChannel asks the monitor for one channel's target and relays it.
func workerChannel(w *workerPort, conn *ssh.ServerConn, nc ssh.NewChannel) {
	req := nc.ExtraData()
	if len(req) > 1024 {
		req = req[:1024] // the monitor parses it and refuses what it cannot (field_invalid), as one process does
	}
	a, out, err := w.open(req)
	if err != nil {
		_ = nc.Reject(ssh.Prohibited, "refused")
		return
	}
	op, ok := a.(ipc.Opened)
	if !ok { // SF-19: no code reaches the client
		_ = nc.Reject(ssh.Prohibited, "refused")
		return
	}
	if out == nil { // SR-1: an opened without its socket
		_ = w.p.Send(ipc.Close{Ch: op.Ch, Why: "target"}, nil)
		_ = nc.Reject(ssh.Prohibited, "refused")
		return
	}
	defer out.Close()
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = w.p.Send(ipc.Close{Ch: op.Ch, Why: "client"}, nil)
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	ended := make(chan struct{})
	var endOnce sync.Once
	w.mu.Lock()
	w.ends[op.Ch] = func() { endOnce.Do(func() { close(ended); out.Close(); ch.Close() }) }
	w.mu.Unlock()
	if op.Pre != nil {
		if _, err := ch.Write(op.Pre); err != nil {
			_ = w.p.Send(ipc.Close{Ch: op.Ch, Why: "client"}, nil)
			return
		}
	}
	done := make(chan string, 2)
	go func() {
		_, _ = io.Copy(out, ch)
		if hc, ok := out.(interface{ CloseWrite() error }); ok {
			_ = hc.CloseWrite()
		}
		done <- "client"
	}()
	go func() {
		_, _ = io.Copy(ch, out)
		_ = ch.CloseWrite()
		done <- "target"
	}()
	connEnd := make(chan struct{})
	go func() { _ = conn.Wait(); close(connEnd) }()
	why := ""
	for got := 0; why == ""; {
		select {
		case r := <-done:
			if got++; got == 2 {
				why = r
			}
		case <-connEnd:
			why = "client"
		case <-ended: // the monitor ended it and writes the record
			return
		}
	}
	out.Close()
	ch.Close()
	w.mu.Lock()
	delete(w.ends, op.Ch)
	w.mu.Unlock()
	_ = w.p.Send(ipc.Close{Ch: op.Ch, Why: why}, nil)
}
