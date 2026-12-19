package node

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// proxyV2 builds a PROXY v2 header for TCP over IPv4 from src to 10.0.1.1:22.
func proxyV2(src string) []byte {
	h := append([]byte(nil), proxyV2Sig...)
	h = append(h, 0x21, 0x11, 0, 12)
	h = append(h, net.ParseIP(src).To4()...)
	h = append(h, 10, 0, 1, 1)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(h, 50000), 22)
}

// frontLab is the lab with a front listener on node-1 and node-3; the front connects from 10.30.0.5 (the lab maps
// every loopback address but 127.0.0.2 there). It returns the front listeners' addresses.
func frontLab(t *testing.T) (*lab, map[string]string) {
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		c.Front = &Front{ID: "front-a", Sources: []string{"10.30.0.5"}}
	})
	fa := map[string]string{}
	for _, id := range []string{"node-1", "node-3"} {
		ln := listen(t, "127.0.0.1:0")
		n := l.nodes[id]
		go func() { _ = n.ServeFront(ln) }()
		fa[id] = ln.Addr().String()
	}
	return l, fa
}

// dialFront connects to a front listener and sends pre (a PROXY header, or nothing).
func dialFront(t *testing.T, addr string, pre []byte, local string) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second}
	if local != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(local)}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(pre); err != nil {
		t.Fatal(err)
	}
	return c
}

func waitCount(n *Node, k string, want int64) int64 {
	for end := time.Now().Add(5 * time.Second); n.Count(k) < want && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	return n.Count(k)
}

// H15: a client at position 0 comes in through the front; its auth_ok says via front, names the front and the
// claimed address, has no src, and passes V2. A hop position through a front is front_scope; a missing header,
// a wrong front address and a front source that is an egress address are refused.
func TestFrontListener(t *testing.T) {
	l, fa := frontLab(t)
	s := l.signer("ok")
	c := dialFront(t, fa["node-1"], proxyV2("81.82.83.84"), "")
	cc, chans, reqs, err := ssh.NewClientConn(c, fa["node-1"], clientConfig(s))
	if err != nil {
		t.Fatalf("client through the front: %v", err)
	}
	c1 := ssh.NewClient(cc, chans, reqs)
	defer c1.Close()
	hop, err := c1.Dial("tcp", "10.0.2.10:22")
	if err != nil {
		t.Fatal(err)
	}
	hc, hchans, hreqs, err := ssh.NewClientConn(hop, "10.0.2.10:22", clientConfig(s))
	if err != nil {
		t.Fatalf("node-3 after a front entry at node-1: %v", err)
	}
	c3 := ssh.NewClient(hc, hchans, hreqs)
	defer c3.Close()
	plc, err := c3.Dial("tcp", "10.0.3.10:22")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, plc)
	plc.Close()
	r := l.last("node-1", "auth_ok")
	if r["via"] != "front" || r["front"] != "front-a" || r["src_claimed"] != "81.82.83.84" || r["src"] != nil {
		t.Errorf("auth_ok via %v front %v src_claimed %v src %v", r["via"], r["front"], r["src_claimed"], r["src"])
	}
	if err := v2(l.states["node-1"], r, r["user_sig"].(string)); err != nil {
		t.Errorf("front auth_ok does not pass V2: %v", err)
	}

	// position 1 (node-3) straight through node-3's front: front_scope, never path_predecessor
	c = dialFront(t, fa["node-3"], proxyV2("81.82.83.84"), "")
	if _, _, _, err := ssh.NewClientConn(c, fa["node-3"], clientConfig(s)); err == nil {
		t.Error("a hop position logged in through a front")
	}
	if r := l.last("node-3", "refused"); r == nil || r["reason"] != "front_scope" {
		t.Errorf("node-3 refusal %v, want front_scope", r)
	}

	n := l.nodes["node-1"]
	dialFront(t, fa["node-1"], []byte("SSH-2.0-OpenSSH_9.9\r\n"), "").Close()
	if got := waitCount(n, "conn_refused:front_header", 1); got != 1 {
		t.Errorf("no header: conn_refused:front_header %d, want 1", got)
	}
	dialFront(t, fa["node-1"], proxyV2("81.82.83.84"), "127.0.0.2").Close() // maps to node-1's egress, not the front
	if got := waitCount(n, "conn_refused:front_peer", 1); got != 1 {
		t.Errorf("wrong front address: conn_refused:front_peer %d, want 1", got)
	}

	bad := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		c.Front = &Front{Sources: []string{"10.0.1.10"}} // node-1's egress address
	})
	done := make(chan error, 1)
	go func() { done <- bad.nodes["node-3"].ServeFront(listen(t, "127.0.0.1:0")) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "front_disabled") {
			t.Errorf("front source on an egress address: %v, want front_disabled", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("front source on an egress address: the listener serves")
	}
}

// H-D7: only a strict header passes: TCP4 with 12 or TCP6 with 36 address bytes, no TLVs; LOCAL has no address.
func TestReadProxyV2Strict(t *testing.T) {
	ok := proxyV2("81.82.83.84")
	tlv := append(append([]byte(nil), ok...), 0x04, 0, 1, 0)
	binary.BigEndian.PutUint16(tlv[14:16], 16)
	v6 := append(append([]byte(nil), proxyV2Sig...), 0x21, 0x21, 0, 36)
	v6 = append(append(v6, net.ParseIP("2a01:4f8::7").To16()...), make([]byte, 20)...)
	local := append(append([]byte(nil), proxyV2Sig...), 0x20, 0x00, 0, 0)
	udp := append([]byte(nil), ok...)
	udp[13] = 0x12
	v1 := []byte("PROXY TCP4 81.82.83.84 10.0.1.1 50000 22\r\n")
	zero := proxyV2("0.0.0.0")
	for _, c := range []struct {
		name  string
		in    []byte
		src   string
		local bool
		bad   bool
	}{
		{"tcp4", ok, "81.82.83.84", false, false},
		{"tcp6", v6, "[2a01:4f8::7]", false, false},
		{"local", local, "", true, false},
		{"tlv", tlv, "", false, true},
		{"udp", udp, "", false, true},
		{"v1 text", v1, "", false, true},
		{"unspecified source", zero, "", false, true},
		{"documentation source", proxyV2("198.51.100.7"), "", false, true},
	} {
		src, isLocal, err := readProxyV2(strings.NewReader(string(c.in)))
		if (err != nil) != c.bad || src != c.src || isLocal != c.local {
			t.Errorf("%s: %q %v %v", c.name, src, isLocal, err)
		}
	}
}

// H15: the front's per-claimed-source cap counts IPv4 addresses one by one and is its own map.
func TestFrontPerClaimedSource(t *testing.T) {
	l := newLab(t, time.Now().Unix(), func(id string, c *Config) {
		c.Front = &Front{Sources: []string{"10.30.0.5"}}
		c.Limits.FrontPerSource = 1
	})
	ln := listen(t, "127.0.0.1:0")
	n := l.nodes["node-1"]
	go func() { _ = n.ServeFront(ln) }()
	held := dialFront(t, ln.Addr().String(), proxyV2("81.82.83.84"), "") // holds the one slot (no SSH yet)
	defer held.Close()
	time.Sleep(100 * time.Millisecond)
	dialFront(t, ln.Addr().String(), proxyV2("81.82.83.84"), "").Close()
	if got := waitCount(n, "conn_refused:front_per_source", 1); got != 1 {
		t.Errorf("conn_refused:front_per_source %d, want 1", got)
	}
	other := dialFront(t, ln.Addr().String(), proxyV2("81.82.83.85"), "")
	defer other.Close()
	time.Sleep(100 * time.Millisecond)
	if got := n.Count("conn_refused:front_per_source"); got != 1 {
		t.Errorf("another claimed address was capped too: %d", got)
	}
}

// The per-source cap groups IPv6 claims per /64 and keeps IPv4 addresses apart.
func TestFrontSrcKey(t *testing.T) {
	if srcKey("[2a01:4f8:1:2::7]") != srcKey("[2a01:4f8:1:2:ffff::1]") {
		t.Error("two addresses of one /64 count apart")
	}
	if srcKey("[2a01:4f8:1:2::7]") == srcKey("[2a01:4f8:1:3::7]") || srcKey("81.82.83.84") == srcKey("81.82.83.85") {
		t.Error("addresses of different hosts count together")
	}
}
