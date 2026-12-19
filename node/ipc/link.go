package ipc

import (
	"errors"
	"io"
	"net"
	"sync"
)

// Link carries datagrams between the monitor and one worker or filter, each with at most one socket attached
// (section 4.1). On Linux it is a SEQPACKET socket pair with descriptor passing; Pipe is the in-memory link used
// where processes are not split (development systems and tests: section 6.5).
type Link interface {
	Send(b []byte, c net.Conn) error
	Recv() ([]byte, net.Conn, error)
	Close() error
}

type frame struct {
	b []byte
	c net.Conn
}

type pipeEnd struct {
	in, out chan frame
	done    chan struct{} // closed when either end closes
	once    *sync.Once
}

// Pipe returns two connected in-memory link ends. Closing either ends both: the other side's Recv returns io.EOF.
func Pipe() (Link, Link) {
	a, b := make(chan frame, 8), make(chan frame, 8)
	done, once := make(chan struct{}), &sync.Once{}
	return &pipeEnd{in: a, out: b, done: done, once: once}, &pipeEnd{in: b, out: a, done: done, once: once}
}

var errClosed = errors.New("ipc: link closed")

// errEOF is the peer's end: a zero-length SEQPACKET read without data, or a closed pipe.
var errEOF = io.EOF

func (p *pipeEnd) Send(b []byte, c net.Conn) error {
	if len(b) > MaxMsg {
		return errors.New("ipc: datagram over the cap")
	}
	select {
	case <-p.done:
		return errClosed
	default:
	}
	select {
	case p.out <- frame{append([]byte(nil), b...), c}:
		return nil
	case <-p.done:
		return errClosed
	}
}

func (p *pipeEnd) Recv() ([]byte, net.Conn, error) {
	select {
	case f := <-p.in:
		return f.b, f.c, nil
	case <-p.done:
		select { // deliver what was sent before the close
		case f := <-p.in:
			return f.b, f.c, nil
		default:
			return nil, nil, io.EOF
		}
	}
}

func (p *pipeEnd) Close() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

// Unwrapper is a net.Conn that wraps another (the monitor's counting wrapper).
type Unwrapper interface{ Unwrap() net.Conn }

// Port is one side's typed view of a Link: it encodes what it sends as role self and decodes what it receives as
// sent by role peer, so a malformed or misdirected message never reaches the caller as a message.
type Port struct {
	L          Link
	self, peer Role
	mu         sync.Mutex // serializes Send
}

// NewPort wraps l for role self talking to role peer.
func NewPort(l Link, self, peer Role) *Port { return &Port{L: l, self: self, peer: peer} }

// Send encodes m and sends it, with c attached when non-nil.
func (p *Port) Send(m Msg, c net.Conn) error {
	b, err := Encode(m, p.self)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.L.Send(b, c)
}

// Recv returns the next message and its attached socket. A message that does not decode is returned as an error
// wrapping ErrViolation; an attached socket then is closed here.
func (p *Port) Recv() (Msg, net.Conn, error) {
	b, c, err := p.L.Recv()
	if err != nil {
		return nil, nil, err
	}
	m, err := Decode(b, p.peer)
	if err != nil {
		if c != nil {
			c.Close()
		}
		return nil, nil, err
	}
	return m, c, nil
}

// Close closes the link.
func (p *Port) Close() error { return p.L.Close() }
