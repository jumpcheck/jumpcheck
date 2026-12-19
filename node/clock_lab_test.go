//go:build linux

package node

import (
	"os"
	"syscall"
	"testing"
)

// M5 on a box (the m5 lab script): the real kernel clock through systemClock. JC_M5_LAB=synced runs while chrony is
// synchronised over NTS (the driver checks chronyc first): declared authenticated, no time flag; not declared,
// time_unauthenticated. JC_M5_LAB=unsynced runs as root with chrony stopped: the test sets the kernel's STA_UNSYNC
// itself (chrony clears it again when the driver restarts it) and wants both flags even though authenticated is
// declared.
func TestM5HostClockOnTheBox(t *testing.T) {
	mode := os.Getenv("JC_M5_LAB")
	switch mode {
	case "synced":
		if got := heartbeatFlags(t, systemClock(true)); len(got) != 0 {
			t.Fatalf("synchronised and declared authenticated: flags %v, want none", got)
		}
		if got := heartbeatFlags(t, systemClock(false)); len(got) != 1 || !got["time_unauthenticated"] {
			t.Fatalf("synchronised, not declared: flags %v, want time_unauthenticated", got)
		}
	case "unsynced":
		const adjStatus, staUnsync = 0x0010, 0x0040
		var tx syscall.Timex
		if _, err := syscall.Adjtimex(&tx); err != nil {
			t.Fatal(err)
		}
		tx.Modes, tx.Status = adjStatus, tx.Status|staUnsync
		if _, err := syscall.Adjtimex(&tx); err != nil {
			t.Fatalf("setting STA_UNSYNC (root, chrony stopped): %v", err)
		}
		if kernelSynced() {
			t.Fatal("the kernel still reports a synchronised clock after STA_UNSYNC")
		}
		if got := heartbeatFlags(t, systemClock(true)); !got["time_unsynced"] || !got["time_unauthenticated"] {
			t.Fatalf("not synchronised, declared authenticated: flags %v, want time_unsynced and time_unauthenticated", got)
		}
	default:
		t.Skip("lab only: JC_M5_LAB=synced or unsynced, from the m5 lab script")
	}
}
