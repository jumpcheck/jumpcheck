package node

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// F-8, P3-2: a prefix before the client's SSH banner (a PROXY header, a junk line) ends the connection; a plain
// client still authenticates.
func TestClientBannerMustComeFirst(t *testing.T) {
	l := newLab(t, time.Now().Unix(), func(string, *Config) {})
	cases := []struct{ name, pre string }{
		{"proxy v1 header", "PROXY TCP4 10.30.0.5 10.0.1.1 50000 22\r\n"},
		{"junk line", "hello\r\n"},
		{"ssh 1.99", "SSH-1.99-"},
	}
	for _, c := range cases {
		conn, err := net.Dial("tcp", l.addr["node-1"])
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "SSH-2.0-") {
			t.Fatalf("%s: server banner %q, %v", c.name, line, err)
		}
		_, _ = conn.Write([]byte(c.pre + "SSH-2.0-OpenSSH_9.9\r\n"))
		for err == nil { // drain until the node closes (it may have sent its key exchange init first)
			_, err = r.ReadByte()
		}
		conn.Close()
	}
	n := l.nodes["node-1"]
	deadline := time.Now().Add(5 * time.Second)
	for n.Count("banner_invalid") < int64(len(cases)) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := n.Count("banner_invalid"); got != int64(len(cases)) {
		t.Errorf("banner_invalid %d, want %d", got, len(cases))
	}
	conn, err := l.reach("ok")
	if err != nil {
		t.Fatalf("plain client: %v", err)
	}
	conn.Close()
}
