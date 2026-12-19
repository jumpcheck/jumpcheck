//go:build !linux

package node

import "time"

// bootClock is the process's monotonic clock where the node cannot read the kernel's boot clock; it may not count
// suspend, so the holdover floor can lag there (never lead).
func bootClock() func() int64 {
	start := time.Now()
	return func() int64 { return int64(time.Since(start) / time.Second) }
}
