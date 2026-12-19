//go:build linux

// Package sandbox confines a worker or filter process (SPEC-node-split 6.1 and 6.2): no new privileges, not
// dumpable, rlimits, Landlock with no rule, then a seccomp allowlist applied to every thread. Each step that fails
// refuses: a worker never runs with part of its confinement.
package sandbox

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Prepare applies steps 1 to 3 of 6.1: no new privileges on every thread, not dumpable (and no capability), and the
// rlimits.
// nofile is RLIMIT_NOFILE (the connection's channel limit plus 8, SR-1).
func Prepare(nofile uint64) error {
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		if e == syscall.ENOTSUP {
			return errors.New("no_new_privs: the binary was built with cgo; build with CGO_ENABLED=0")
		}
		return fmt.Errorf("no_new_privs: %w", e)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("dumpable: %w", err)
	}
	// Every capability dropped on every thread: the unit grants the monitor CAP_NET_BIND_SERVICE as an ambient
	// capability (port 22, box day 1), which a child inherits; emptying the permitted set also empties the ambient one.
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)),
		uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return fmt.Errorf("capabilities: %w", e)
	}
	for _, l := range []struct {
		res int
		max uint64
	}{{unix.RLIMIT_CORE, 0}, {unix.RLIMIT_FSIZE, 0}, {unix.RLIMIT_NOFILE, nofile}} {
		if err := unix.Setrlimit(l.res, &unix.Rlimit{Cur: l.max, Max: l.max}); err != nil {
			return fmt.Errorf("rlimit %d: %w", l.res, err)
		}
	}
	return nil
}

// LandlockABI is the kernel's Landlock ABI, 0 when Landlock is not available.
func LandlockABI() int {
	v, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if e != 0 {
		return 0
	}
	return int(v)
}

// ruleset is the attribute for an ABI: every filesystem right the ABI knows, TCP bind and connect from ABI 4, and
// signal and abstract unix socket scoping from ABI 6. The size passed grows with the ABI.
func ruleset(abi int) (unix.LandlockRulesetAttr, uintptr) {
	var a unix.LandlockRulesetAttr
	a.Handled_access_fs = 1<<13 - 1 // ABI 1: execute to make_sym
	if abi >= 2 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	size := uintptr(8)
	if abi >= 4 {
		a.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
		size = 16
	}
	if abi >= 6 {
		a.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
		size = 24
	}
	return a, size
}

// Landlock applies a ruleset with no rule to every thread (6.1 step 4) and returns the ABI. Needs Prepare first
// (no new privileges).
func Landlock() (int, error) {
	abi := LandlockABI()
	if abi < 1 {
		return 0, errors.New("landlock: not available")
	}
	a, size := ruleset(abi)
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&a)), size, 0)
	if e != 0 {
		return 0, fmt.Errorf("landlock ruleset (ABI %d): %w", abi, e)
	}
	defer unix.Close(int(fd))
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		return 0, fmt.Errorf("landlock restrict: %w", e)
	}
	return abi, nil
}

// Seccomp applies the filter of 6.2 to every thread (TSYNC). With trap, a call outside the allowlist raises SIGSYS
// in the calling thread instead of killing the process, so a test sees the Go traceback of the call; release code
// never sets it.
func Seccomp(trap bool) error {
	deny := uint32(unix.SECCOMP_RET_KILL_PROCESS)
	if trap {
		deny = unix.SECCOMP_RET_TRAP
	}
	prog := Program(deny)
	fp := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	r, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&fp)))
	if e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	if r != 0 { // TSYNC: the id of a thread that could not be synchronised (MW-13)
		return fmt.Errorf("seccomp: thread %d not synchronised", r)
	}
	return nil
}

// Apply runs the whole order of 6.1 and returns the Landlock ABI applied.
func Apply(nofile uint64, trap bool) (int, error) {
	if err := Prepare(nofile); err != nil {
		return 0, err
	}
	abi, err := Landlock()
	if err != nil {
		return 0, err
	}
	return abi, Seccomp(trap)
}
