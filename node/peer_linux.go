package node

import (
	"net"
	"syscall"
)

// peerUID: the unix-socket peer runs as uid (SO_PEERCRED); anything else, or a non-unix connection, is false.
func peerUID(c net.Conn, uid int) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	match := false
	_ = raw.Control(func(fd uintptr) {
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		match = err == nil && int(cred.Uid) == uid
	})
	return match
}
