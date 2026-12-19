package node

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// Front configures the front listener (H15; ADR-0001 amendment 2; HTTPS front red team section 6.1). It is local
// node configuration (H-D5): a standard TCP-mode proxy on 443 terminates the outer TLS and hands raw SSH, optionally
// after one PROXY protocol v2 header, to this listener. The address a front claims carries no authority (H-D1): it
// is recorded as src_claimed and used only for this listener's per-source cap.
type Front struct {
	ID string // written to auth_ok.front (section 2 id grammar)
	// Sources are the exact addresses (IP literals as the topology writes them) a TCP front connects from. A source
	// that is a topology egress address or loopback stops ServeFront (front_disabled): a co-located front uses a unix
	// socket (H-D10), and a front must never be mistaken for a hop.
	Sources []string
	// UID is the peer uid a unix-socket front must run as (Linux only; elsewhere a unix front is refused).
	UID int
	// Proxy is "v2" (a strict PROXY v2 header is mandatory: TCP4 or TCP6, no TLVs, H-D7) or "none" (no claimed
	// address; the pool caps only).
	Proxy string
}

// front is the listener's own state: its pools never mix with the direct or the peer pools.
type front struct {
	cfg     Front
	sem     chan struct{}
	conns   atomic.Int64
	mu      sync.Mutex
	perSrc  map[string]int
	sources map[string]bool
}

// arrival is what handle knows about a front connection.
type arrival struct {
	front   *front
	claimed string // the address the PROXY header claimed ("" when none)
}

func (a *arrival) release() {
	f := a.front
	f.conns.Add(-1)
	if a.claimed == "" {
		return
	}
	k := srcKey(a.claimed)
	f.mu.Lock()
	if f.perSrc[k]--; f.perSrc[k] <= 0 {
		delete(f.perSrc, k)
	}
	f.mu.Unlock()
}

// srcKey groups IPv6 claims per /64, so one host cannot spread over its own prefix.
func srcKey(a string) string {
	ip := net.ParseIP(strings.Trim(a, "[]"))
	if ip == nil || ip.To4() != nil {
		return a
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// ServeFront accepts connections on a front listener until it fails. Only position 0 from client may log in here
// (front_scope otherwise); break-glass only where the bundle's break_glass.via_front is true (P3-D1).
func (n *Node) ServeFront(l net.Listener) error {
	fc := n.cfg.Front
	if fc == nil {
		return errors.New("node: ServeFront without Config.Front")
	}
	if fc.Proxy == "" {
		fc.Proxy = "v2"
	}
	if fc.Proxy != "v2" && fc.Proxy != "none" {
		return fmt.Errorf("node: front proxy %q: want v2 or none", fc.Proxy)
	}
	f := &front{cfg: *fc, sem: make(chan struct{}, n.cfg.Limits.FrontHandshakes), perSrc: map[string]int{},
		sources: map[string]bool{}}
	unix := l.Addr().Network() == "unix"
	if !unix && len(fc.Sources) == 0 {
		return errors.New("node: a TCP front listener needs Front.Sources")
	}
	for _, s := range fc.Sources {
		ip := net.ParseIP(strings.Trim(s, "[]"))
		if ip == nil || ip.IsLoopback() || n.peers[s] {
			n.count("front_disabled")
			return fmt.Errorf("node: front_disabled: source %q is not an address, is loopback or is an egress "+
				"address of the topology", s)
		}
		f.sources[s] = true
	}
	n.tick.Do(func() { go n.clockLoop() })
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		if f.conns.Add(1) > int64(n.cfg.Limits.FrontConns) {
			f.conns.Add(-1)
			n.count("conn_refused:front_conns")
			c.Close()
			continue
		}
		ok := false
		if unix {
			ok = peerUID(c, fc.UID)
		} else {
			ok = f.sources[n.cfg.Source(c.RemoteAddr())]
		}
		if !ok {
			f.conns.Add(-1)
			n.count("conn_refused:front_peer")
			c.Close()
			continue
		}
		select {
		case f.sem <- struct{}{}:
		default:
			f.conns.Add(-1)
			n.count("conn_refused:front_handshakes")
			c.Close()
			continue
		}
		go n.frontConn(c, f)
	}
}

// frontConn reads the PROXY header under the login deadline, applies the per-claimed-source cap, then hands the
// connection to handle.
func (n *Node) frontConn(c net.Conn, f *front) {
	a := &arrival{front: f}
	_ = c.SetDeadline(time.Now().Add(n.cfg.Limits.Handshake))
	if f.cfg.Proxy == "v2" {
		claimed, local, err := readProxyV2(c)
		switch {
		case err != nil:
			n.count("conn_refused:front_header")
		case local:
			n.count("front_local")
		default:
			a.claimed = claimed
		}
		if err != nil {
			f.conns.Add(-1)
			<-f.sem
			c.Close()
			return
		}
	}
	if a.claimed != "" {
		k := srcKey(a.claimed)
		f.mu.Lock()
		over := f.perSrc[k] >= n.cfg.Limits.FrontPerSource
		if !over {
			f.perSrc[k]++
		}
		f.mu.Unlock()
		if over {
			f.conns.Add(-1)
			<-f.sem
			n.count("conn_refused:front_per_source")
			c.Close()
			return
		}
	}
	n.serveConn(c, "", f.sem, a)
}

// proxyV2Sig is the PROXY protocol v2 signature.
var proxyV2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

// readProxyV2 reads exactly one strict PROXY v2 header: version 2, command PROXY with TCP over IPv4 (12 address
// bytes) or IPv6 (36), no TLVs; or command LOCAL with no addresses. It returns the claimed source as the topology
// writes addresses (IPv6 in brackets), or local for LOCAL.
func readProxyV2(r io.Reader) (src string, local bool, err error) {
	var h [16]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return "", false, err
	}
	if !bytes.Equal(h[:12], proxyV2Sig) || h[12]>>4 != 2 {
		return "", false, errors.New("front: not a PROXY v2 header")
	}
	n := int(binary.BigEndian.Uint16(h[14:16]))
	switch {
	case h[12]&0x0f == 0 && n == 0: // LOCAL: the proxy's own health check
		return "", true, nil
	case h[12]&0x0f != 1:
		return "", false, errors.New("front: PROXY v2 command not PROXY or LOCAL")
	case h[13] == 0x11 && n == 12: // TCP over IPv4
	case h[13] == 0x21 && n == 36: // TCP over IPv6
	default:
		return "", false, errors.New("front: PROXY v2 family, protocol or length not strict (TCP4 12, TCP6 36)")
	}
	b := make([]byte, n)
	if _, err = io.ReadFull(r, b); err != nil {
		return "", false, err
	}
	var ip net.IP
	if n == 12 {
		ip = net.IP(b[:4])
	} else {
		ip = net.IP(b[:16])
	}
	src = "[" + ip.String() + "]"
	if n == 12 {
		src = ip.To4().String()
	}
	// a claim the record format refuses (unspecified, documentation, broadcast ranges) would make the node write an
	// auth_ok that fails its own schema: refuse the connection instead
	if _, ok := objects.ParseAddress(src); !ok || ip.IsMulticast() {
		return "", false, errors.New("front: PROXY v2 source address class refused")
	}
	return src, false, nil
}
