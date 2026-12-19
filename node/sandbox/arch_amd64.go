//go:build linux && amd64

package sandbox

import "golang.org/x/sys/unix"

const (
	auditArch = unix.AUDIT_ARCH_X86_64
	x32Bit    = 0x40000000 // __X32_SYSCALL_BIT: such numbers get deny (MW-13)
)

// archRules: calls only x86-64 has. The runtime sets a new thread's TLS with arch_prctl(ARCH_SET_FS).
func archRules() []rule {
	return []rule{
		{name: "epoll_wait", nr: unix.SYS_EPOLL_WAIT},
		{name: "arch_prctl", nr: unix.SYS_ARCH_PRCTL, args: [][]argEq{{{0, 0x1002}}}}, // ARCH_SET_FS
	}
}
