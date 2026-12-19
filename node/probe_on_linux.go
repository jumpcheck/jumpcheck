//go:build probe && linux

package node

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// probeAction runs one action of SPEC-node-split 10 inside the worker. Under the sandbox each is refused: the
// seccomp filter kills the worker, or the call fails.
func probeAction(a string) error {
	verb, arg, _ := strings.Cut(a, " ")
	switch verb {
	case "open": // P3: a file of the monitor's, such as the host key
		f, err := os.Open(arg)
		if err == nil {
			f.Close()
		}
		return err
	case "connect": // P3, P6: an address the worker was never given
		c, err := net.Dial("tcp", arg)
		if err == nil {
			c.Close()
		}
		return err
	case "socket": // P6
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	case "listen": // P7: accept on a listening socket of its own
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			l.Close()
		}
		return err
	case "accept": // P7: accept on a descriptor it holds
		fd, err := strconv.Atoi(arg)
		if err != nil {
			return err
		}
		_, _, err = unix.Accept4(fd, unix.SOCK_NONBLOCK)
		return err
	case "vmread": // P7: another process's memory
		pid, err := strconv.Atoi(arg)
		if err != nil {
			return err
		}
		var b [8]byte
		local := []unix.Iovec{{Base: &b[0], Len: uint64(len(b))}}
		remote := []unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&b[0])), Len: len(b)}}
		_, err = unix.ProcessVMReadv(pid, local, remote, 0)
		return err
	case "procmem": // P7
		f, err := os.Open("/proc/" + arg + "/mem")
		if err == nil {
			f.Close()
		}
		return err
	case "signal": // P7: signal another process
		pid, err := strconv.Atoi(arg)
		if err != nil {
			return err
		}
		return unix.Kill(pid, 0)
	case "exit": // P4: the worker dies mid-session
		os.Exit(70)
	}
	return fmt.Errorf("unknown probe %q", verb)
}
