package node

import "syscall"

// kernelSynced asks the kernel (adjtimex with no modes, which needs no privilege): TIME_ERROR or STA_UNSYNC means
// the clock is not synchronised.
func kernelSynced() bool {
	const timeError, staUnsync = 5, 0x0040
	var tx syscall.Timex
	state, err := syscall.Adjtimex(&tx)
	return err == nil && state != timeError && tx.Status&staUnsync == 0
}
