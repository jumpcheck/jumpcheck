package node

import "syscall"

// bootClock is seconds since boot, suspend included (sysinfo uptime is CLOCK_BOOTTIME); nobody can set it.
func bootClock() func() int64 {
	return func() int64 {
		var si syscall.Sysinfo_t
		if syscall.Sysinfo(&si) != nil {
			return 0
		}
		return int64(si.Uptime)
	}
}
