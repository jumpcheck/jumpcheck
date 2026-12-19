package node

import (
	"context"
	"crypto/ed25519"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/internal/vecgen"
	"golang.org/x/crypto/ssh"
)

// N13: the node dials from its pinned egress address, so the next node sees the source the topology promises.
func TestEgressDialerBindsTheEgressAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		got <- c.RemoteAddr().(*net.TCPAddr).IP.String()
		c.Close()
	}()
	dial, _, err := egressDialer([]string{"127.0.0.2", "[::1]"}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(context.Background(), l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if ip := <-got; ip != "127.0.0.2" {
		t.Fatalf("the target saw %s, want the egress address 127.0.0.2", ip)
	}
}

func TestEgressDialerRefuses(t *testing.T) {
	if _, _, err := egressDialer([]string{"192.0.2.77"}, time.Second); err == nil ||
		!strings.Contains(err.Error(), "not on this host") {
		t.Fatalf("an egress address the host lacks must stop the node at start, got %v", err)
	}
	if _, _, err := egressDialer([]string{"node-1.example"}, time.Second); err == nil {
		t.Fatal("a name is not an egress address")
	}
	dial, _, err := egressDialer([]string{"127.0.0.1"}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dial(context.Background(), "[::1]:22"); err == nil ||
		!strings.Contains(err.Error(), "no egress address") {
		t.Fatalf("a target of a family with no egress address must not be dialed, got %v", err)
	}
}

// New uses the egress dialer when no Dial is given: the lab kit pins node-1's egress at 10.0.1.10, which this
// test host lacks, so the node must refuse to start rather than dial from another address.
func TestNodeWithoutItsEgressAddressDoesNotStart(t *testing.T) {
	kit := vecgen.LabKit(time.Now().Unix(), 3600)
	st, err := Load(kit["nodes/node-1/node.json"], time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.ParseRawPrivateKey(kit["nodes/node-1/hostkey"])
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(Config{State: st, HostKey: *k.(*ed25519.PrivateKey)})
	if err == nil || !strings.Contains(err.Error(), "10.0.1.10 is not on this host") {
		t.Fatalf("a node whose egress address is not local must not start, got %v", err)
	}
}

// Behind 1:1 NAT the topology's egress address is not on the host: EgressBind names the local address to dial
// from, and the node starts; a bind list with two addresses of one family is refused.
func TestEgressBindForNAT(t *testing.T) {
	kit := vecgen.LabKit(time.Now().Unix(), 3600)
	k, err := ssh.ParseRawPrivateKey(kit["nodes/node-1/hostkey"])
	if err != nil {
		t.Fatal(err)
	}
	start := func(bind ...string) error {
		st, err := Load(kit["nodes/node-1/node.json"], time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		_, err = New(Config{State: st, HostKey: *k.(*ed25519.PrivateKey), EgressBind: bind})
		return err
	}
	if err := start("127.0.0.1"); err != nil {
		t.Fatalf("a node with a local bind address for its NAT'd egress must start: %v", err)
	}
	if err := start("127.0.0.1", "127.0.0.2"); err == nil || !strings.Contains(err.Error(), "two addresses") {
		t.Fatalf("two IPv4 bind addresses must be refused, got %v", err)
	}
	if err := start("192.0.2.77"); err == nil || !strings.Contains(err.Error(), "not on this host") {
		t.Fatalf("a bind address the host lacks must be refused, got %v", err)
	}
}

// M1: a dual-stack egress set on a host with one family starts; the missing address is reported and stays pinned, so
// a dial of its family fails and is never made from another address. When no egress address is on the host, the node
// does not start.
func TestEgressDialerOneFamilyMissing(t *testing.T) {
	dial, missing, err := egressDialer([]string{"127.0.0.1", "[2001:db8::77]"}, time.Second)
	if err != nil {
		t.Fatalf("one family present must start: %v", err)
	}
	if len(missing) != 1 || missing[0] != "2001:db8::77" {
		t.Fatalf("missing %v, want [2001:db8::77]", missing)
	}
	if _, err := dial(context.Background(), "[2001:db8::1]:22"); err == nil {
		t.Fatal("dialed a target of the missing family")
	}
	if _, _, err := egressDialer([]string{"192.0.2.77", "[2001:db8::77]"}, time.Second); err == nil ||
		!strings.Contains(err.Error(), "not on this host") {
		t.Fatalf("no egress address on the host must stop the node at start, got %v", err)
	}
}
