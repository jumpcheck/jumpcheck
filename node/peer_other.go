//go:build !linux

package node

import "net"

// peerUID is false where the node cannot read the peer's credentials: a unix-socket front is refused there.
func peerUID(net.Conn, int) bool { return false }
