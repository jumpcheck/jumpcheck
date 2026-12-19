//go:build linux

package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// SeqLink is a Link over one end of an AF_UNIX SOCK_SEQPACKET socket pair: one message per datagram, at most one
// descriptor attached with SCM_RIGHTS (SPEC-node-split 4.1).
type SeqLink struct{ f *os.File }

// SeqPair returns the monitor's end as a Link and the child's end as a file to hand to the worker or filter.
func SeqPair() (*SeqLink, *os.File, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.SetNonblock(fds[0], true); err != nil { // through the runtime poller, so Close ends a blocked Recv
		unix.Close(fds[0])
		unix.Close(fds[1])
		return nil, nil, err
	}
	return &SeqLink{os.NewFile(uintptr(fds[0]), "ipc")}, os.NewFile(uintptr(fds[1]), "ipc-child"), nil
}

// NewSeqLinkFD wraps an inherited SEQPACKET socket (the worker's descriptor 1).
func NewSeqLinkFD(fd int) (*SeqLink, error) {
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	return &SeqLink{os.NewFile(uintptr(fd), "ipc")}, nil
}

// fileOf returns a duplicate of the socket behind c, to pass.
func fileOf(c net.Conn) (*os.File, error) {
	for {
		u, ok := c.(Unwrapper)
		if !ok {
			break
		}
		c = u.Unwrap()
	}
	fc, ok := c.(interface{ File() (*os.File, error) })
	if !ok {
		return nil, fmt.Errorf("ipc: %T cannot be passed", c)
	}
	return fc.File()
}

func (l *SeqLink) Send(b []byte, c net.Conn) error {
	if len(b) > MaxMsg {
		return errors.New("ipc: datagram over the cap")
	}
	var oob []byte
	if c != nil {
		f, err := fileOf(c)
		if err != nil {
			return err
		}
		defer f.Close()
		oob = unix.UnixRights(int(f.Fd()))
	}
	raw, err := l.f.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = raw.Write(func(fd uintptr) bool {
		serr = unix.Sendmsg(int(fd), b, oob, nil, 0)
		return serr != unix.EAGAIN
	})
	if err != nil {
		return err
	}
	return serr
}

func (l *SeqLink) Recv() ([]byte, net.Conn, error) {
	buf := make([]byte, MaxMsg+1)
	oob := make([]byte, unix.CmsgSpace(4*2)) // room for two: more than one is refused, not silently dropped
	raw, err := l.f.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	var k, ok, flags int
	var rerr error
	err = raw.Read(func(fd uintptr) bool {
		k, ok, flags, _, rerr = unix.Recvmsg(int(fd), buf, oob, unix.MSG_CMSG_CLOEXEC)
		return rerr != unix.EAGAIN
	})
	if err != nil {
		return nil, nil, err
	}
	if rerr != nil {
		return nil, nil, rerr
	}
	var fds []int
	if ok > 0 {
		cms, err := unix.ParseSocketControlMessage(oob[:ok])
		if err == nil {
			for _, cm := range cms {
				if r, err := unix.ParseUnixRights(&cm); err == nil {
					fds = append(fds, r...)
				}
			}
		}
	}
	closeAll := func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}
	if k == 0 && ok == 0 {
		return nil, nil, errEOF
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || k > MaxMsg || len(fds) > 1 {
		closeAll()
		return nil, nil, fmt.Errorf("%w: truncated datagram or more than one descriptor", ErrViolation)
	}
	var c net.Conn
	if len(fds) == 1 {
		f := os.NewFile(uintptr(fds[0]), "passed")
		c, err = net.FileConn(f) // duplicates the descriptor
		f.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("%w: passed descriptor is not a socket", ErrViolation)
		}
	}
	return buf[:k], c, nil
}

func (l *SeqLink) Close() error { return l.f.Close() }
