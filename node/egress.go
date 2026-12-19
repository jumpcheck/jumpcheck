package node

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// egressDialer dials from the node's own pinned egress addresses only (N13): the next node's predecessor check
// (SPEC-formats 6.1 step 10) compares the source with this node's topology egress set, so a dial from any other
// address of the host would be refused there, and a dial from the egress address is what the topology promises.
// The address of the target's family is bound; a target of a family with no egress address is not dialed. Behind
// 1:1 NAT the node is given local bind addresses instead (Config.EgressBind); the NAT then supplies the source.
// One bundle serves IPv4-only, IPv6-only and dual-stack hosts (M1): the node does not start when none of its egress
// addresses is on the host; one that is not is returned in missing, stays pinned, and a dial of its family fails
// until the host has it (as a listen address is retried, Z5); it is never replaced by another address.
func egressDialer(egress []string, timeout time.Duration) (dial func(context.Context, string) (net.Conn, error),
	missing []string, err error) {
	var v4, v6 net.IP
	for _, e := range egress {
		ip := net.ParseIP(strings.Trim(e, "[]"))
		switch {
		case ip == nil:
			return nil, nil, errors.New("node: egress address is not an IP literal: " + e)
		case ip.To4() != nil && v4 != nil, ip.To4() == nil && v6 != nil:
			continue // the first of each family (New refuses an EgressBind with two of one family)
		case ip.To4() != nil:
			v4 = ip
		default:
			v6 = ip
		}
	}
	// Fail at start, not at the first open, when no egress address is one of this host's (a bind proves it).
	var firstErr error
	for _, ip := range []net.IP{v4, v6} {
		if ip == nil {
			continue
		}
		l, err := net.Listen("tcp", net.JoinHostPort(ip.String(), "0"))
		if err != nil {
			missing = append(missing, ip.String())
			if firstErr == nil {
				firstErr = errors.New("node: egress address " + ip.String() + " is not on this host: " + err.Error())
			}
			continue
		}
		_ = l.Close()
	}
	if n := len(missing); n > 0 && (n == 2 || v4 == nil || v6 == nil) {
		return nil, nil, firstErr
	}
	return func(ctx context.Context, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(host)
		from := v6
		if ip != nil && ip.To4() != nil {
			from = v4
		}
		if ip == nil || from == nil {
			return nil, errors.New("node: no egress address for " + addr)
		}
		d := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: from}}
		return d.DialContext(ctx, "tcp", addr)
	}, missing, nil
}

// oneEach refuses a bind list with more than one address of a family, or anything but IP literals: which source a
// dial takes must not depend on order.
func oneEach(bind []string) error {
	seen := map[bool]bool{}
	for _, b := range bind {
		ip := net.ParseIP(strings.Trim(b, "[]"))
		if ip == nil {
			return errors.New("node: egress bind address is not an IP literal: " + b)
		}
		if v4 := ip.To4() != nil; seen[v4] {
			return errors.New("node: egress bind holds two addresses of one family: " + strings.Join(bind, ","))
		} else {
			seen[v4] = true
		}
	}
	return nil
}
