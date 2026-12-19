//go:build linux

package sandbox

import (
	"golang.org/x/sys/unix"
)

// A rule allows one system call, with or without a check on its arguments.
type rule struct {
	name string
	nr   uint32
	// args: when not nil, each entry is a set of (argument index, value) pairs that must all hold, comparing the
	// whole 64-bit argument; the call is allowed when any entry holds. Otherwise the deny action applies.
	args [][]argEq
	// errno: answer with this error instead of allowing (clone3, ENOSYS).
	errno uint32
}

type argEq struct {
	i int
	v uint64
}

// Go's runtime starts threads with these clone flags and no others (runtime/os_linux.go).
const goCloneFlags = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_SYSVSEM |
	unix.CLONE_THREAD

// sockopts are the socket options the net package sets or reads on a socket it is handed (net.FileConn).
var sockopts = [][]argEq{
	{{1, unix.IPPROTO_TCP}, {2, unix.TCP_NODELAY}},
	{{1, unix.SOL_SOCKET}, {2, unix.SO_KEEPALIVE}},
	{{1, unix.IPPROTO_TCP}, {2, unix.TCP_KEEPIDLE}},
	{{1, unix.IPPROTO_TCP}, {2, unix.TCP_KEEPINTVL}},
	{{1, unix.IPPROTO_TCP}, {2, unix.TCP_KEEPCNT}},
	{{1, unix.SOL_SOCKET}, {2, unix.SO_TYPE}},
	{{1, unix.SOL_SOCKET}, {2, unix.SO_ERROR}},
	{{1, unix.SOL_SOCKET}, {2, unix.SO_DOMAIN}},
}

// Rules is the allowlist for this architecture and this process (tgkill only for its own thread group, MW-6).
func Rules() []rule {
	r := []rule{
		// memory
		{name: "mmap", nr: unix.SYS_MMAP}, {name: "munmap", nr: unix.SYS_MUNMAP},
		{name: "madvise", nr: unix.SYS_MADVISE}, {name: "mprotect", nr: unix.SYS_MPROTECT},
		// threads and signals
		{name: "futex", nr: unix.SYS_FUTEX},
		// the amd64 runtime adds CLONE_SETTLS in its assembly (runtime/sys_linux_amd64.s)
		{name: "clone", nr: unix.SYS_CLONE, args: [][]argEq{{{0, goCloneFlags}}, {{0, goCloneFlags | unix.CLONE_SETTLS}}}},
		{name: "clone3", nr: unix.SYS_CLONE3, errno: uint32(unix.ENOSYS)},
		{name: "sigaltstack", nr: unix.SYS_SIGALTSTACK}, {name: "rt_sigaction", nr: unix.SYS_RT_SIGACTION},
		{name: "rt_sigprocmask", nr: unix.SYS_RT_SIGPROCMASK}, {name: "rt_sigreturn", nr: unix.SYS_RT_SIGRETURN},
		{name: "restart_syscall", nr: unix.SYS_RESTART_SYSCALL},
		{name: "gettid", nr: unix.SYS_GETTID}, {name: "getpid", nr: unix.SYS_GETPID},
		{name: "tgkill", nr: unix.SYS_TGKILL, args: [][]argEq{{{0, uint64(unix.Getpid())}}}},
		{name: "sched_yield", nr: unix.SYS_SCHED_YIELD}, {name: "sched_getaffinity", nr: unix.SYS_SCHED_GETAFFINITY},
		{name: "nanosleep", nr: unix.SYS_NANOSLEEP}, {name: "clock_nanosleep", nr: unix.SYS_CLOCK_NANOSLEEP},
		{name: "clock_gettime", nr: unix.SYS_CLOCK_GETTIME},
		// the poller
		{name: "epoll_create1", nr: unix.SYS_EPOLL_CREATE1}, {name: "epoll_ctl", nr: unix.SYS_EPOLL_CTL},
		{name: "epoll_pwait", nr: unix.SYS_EPOLL_PWAIT}, {name: "eventfd2", nr: unix.SYS_EVENTFD2},
		{name: "getrandom", nr: unix.SYS_GETRANDOM},
		{name: "exit", nr: unix.SYS_EXIT}, {name: "exit_group", nr: unix.SYS_EXIT_GROUP},
		{name: "prctl", nr: unix.SYS_PRCTL, args: [][]argEq{{{0, unix.PR_SET_VMA}}}},
		// sockets already held
		{name: "read", nr: unix.SYS_READ}, {name: "write", nr: unix.SYS_WRITE},
		{name: "readv", nr: unix.SYS_READV}, {name: "writev", nr: unix.SYS_WRITEV},
		{name: "pread64", nr: unix.SYS_PREAD64},
		{name: "recvmsg", nr: unix.SYS_RECVMSG}, {name: "sendmsg", nr: unix.SYS_SENDMSG},
		{name: "recvfrom", nr: unix.SYS_RECVFROM}, {name: "sendto", nr: unix.SYS_SENDTO},
		{name: "shutdown", nr: unix.SYS_SHUTDOWN}, {name: "close", nr: unix.SYS_CLOSE},
		{name: "fcntl", nr: unix.SYS_FCNTL}, {name: "dup3", nr: unix.SYS_DUP3},
		{name: "getsockname", nr: unix.SYS_GETSOCKNAME}, {name: "getpeername", nr: unix.SYS_GETPEERNAME},
		{name: "getsockopt", nr: unix.SYS_GETSOCKOPT, args: sockopts},
		{name: "setsockopt", nr: unix.SYS_SETSOCKOPT, args: sockopts},
	}
	return append(r, archRules()...)
}

// BPF opcodes (linux/filter.h).
const (
	ldW  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
	jeqK = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	jgeK = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
	retK = unix.BPF_RET | unix.BPF_K
)

// seccomp_data: nr at 0, arch at 4, instruction pointer at 8, args from 16, eight bytes each (little endian on both
// architectures: the low word first).
func argLo(i int) uint32 { return uint32(16 + 8*i) }
func argHi(i int) uint32 { return uint32(16 + 8*i + 4) }

// Program builds the filter: the architecture first (anything else, and an x32 number, gets deny), then one block
// per rule; a call no rule allows gets deny.
func Program(deny uint32) []unix.SockFilter {
	st := func(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }
	jmp := func(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
	}
	p := []unix.SockFilter{
		st(ldW, 4),
		jmp(jeqK, auditArch, 1, 0),
		st(retK, deny),
		st(ldW, 0),
	}
	if x32Bit != 0 {
		p = append(p, jmp(jgeK, x32Bit, 0, 1), st(retK, deny))
	}
	for _, r := range Rules() {
		var body []unix.SockFilter
		switch {
		case r.errno != 0:
			body = []unix.SockFilter{st(retK, unix.SECCOMP_RET_ERRNO|r.errno)}
		case r.args == nil:
			body = []unix.SockFilter{st(retK, unix.SECCOMP_RET_ALLOW)}
		default:
			// each alternative: compare every (low, high) word; a mismatch skips to the next alternative; the
			// last alternative's mismatch reaches deny.
			for _, alt := range r.args {
				var blk []unix.SockFilter
				n := 4 * len(alt) // two loads and two compares per pair
				for k, a := range alt {
					rest := uint8(n - 4*k - 4 + 1) // from after this pair's last compare to past the allow
					blk = append(blk,
						st(ldW, argLo(a.i)), jmp(jeqK, uint32(a.v), 0, rest+2),
						st(ldW, argHi(a.i)), jmp(jeqK, uint32(a.v>>32), 0, rest))
				}
				blk = append(blk, st(retK, unix.SECCOMP_RET_ALLOW))
				body = append(body, blk...)
			}
			body = append(body, st(retK, deny))
		}
		// the number is reloaded before each block: an argument block overwrote the accumulator
		p = append(p, st(ldW, 0), jmp(jeqK, r.nr, 0, uint8(len(body))))
		p = append(p, body...)
	}
	return append(p, st(retK, deny))
}
