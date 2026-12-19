package node

// HostClock is the host clock as the node reads it (SPEC-formats 1.5, SF-18). The node runs no time protocol (M5).
type HostClock struct {
	Synced        bool // the kernel reports a synchronised clock
	Authenticated bool // the operator declared the host's time source authenticated (for example chrony with NTS)
}

// floorEvery is how often a raised time floor is persisted at most (section 1.5: at least every 300 seconds).
const floorEvery = 60

// systemClock reads the kernel's synchronised flag; authenticated is the operator's declaration, and counts only
// while the clock is synchronised.
func systemClock(authenticated bool) func() HostClock {
	return func() HostClock {
		s := kernelSynced()
		return HostClock{Synced: s, Authenticated: s && authenticated}
	}
}
