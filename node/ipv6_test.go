package node

import (
	"net"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// M2: IPv4-mapped, link-local and zoned addresses are not targets, whatever form the client writes them in. The
// mapped form of the PLC the ticket allows is refused like any other target the ticket does not name, and nothing
// is dialled.
func TestIPv6TargetHygiene(t *testing.T) {
	for _, target := range []string{
		"[::ffff:10.0.3.10]:22", "[::ffff:a00:30a]:22", "[::10.0.3.10]:22", // mapped and compatible forms of the PLC
		"[fe80::1]:22", "[fe80::1%eth0]:22", "[fe80::1%25eth0]:22", "fe80::1%eth0:22", // link-local, with zone ids
		"[fd00:3::10%eth0]:22", "[::1]:22", "[::]:22", "[ff02::1]:22",
	} {
		if objects.ParseTarget(target) {
			t.Errorf("%s parses as a target", target)
		}
	}
	l := newLab(t, time.Now().Unix())
	for _, target := range []string{"[::ffff:10.0.3.10]:22", "[fe80::1%eth0]:22"} {
		before := len(l.plcGot)
		if c, err := l.reachTo("ok", target); err == nil {
			c.Close()
			t.Errorf("%s opened", target)
		}
		if r := l.last("node-3", "open_refused"); r == nil {
			t.Errorf("%s: no open_refused record", target)
		}
		if len(l.plcGot) != before {
			t.Errorf("%s reached the target", target)
		}
	}
}

// M2: a source that arrives on an IPv6 address of the node as ::ffff:a.b.c.d is refused before the handshake; it is
// never read as the IPv4 address it embeds, which could be a predecessor's egress address.
func TestIPv4MappedSourceRefused(t *testing.T) {
	v6 := &net.TCPAddr{IP: net.ParseIP("fd00:2::10"), Port: 22}
	v4 := &net.TCPAddr{IP: net.ParseIP("10.0.2.10"), Port: 22}
	mapped := &net.TCPAddr{IP: net.ParseIP("::ffff:10.0.1.10"), Port: 40000}
	plain4 := &net.TCPAddr{IP: net.IPv4(10, 0, 1, 10).To4(), Port: 40000}
	plain6 := &net.TCPAddr{IP: net.ParseIP("fd00:1::10"), Port: 40000}
	for _, c := range []struct {
		name          string
		local, remote net.Addr
		want          bool
	}{
		{"mapped source on an IPv6 address", v6, mapped, true},
		{"IPv6 source on an IPv6 address", v6, plain6, false},
		{"IPv4 source on an IPv4 address", v4, plain4, false},
		{"IPv4 source in 16-byte form on an IPv4 address", v4, mapped, false},
	} {
		if got := mappedSource(c.local, c.remote); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if got := ipLiteral(mapped); got != "10.0.1.10" {
		t.Fatalf("ipLiteral(%v) = %s: the check above is what keeps this from matching an IPv4 entry", mapped, got)
	}
}
