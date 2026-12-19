//go:build !linux

package node

// kernelSynced is false where the node cannot ask the kernel: the clock counts as unsynchronised, so a policy with
// on_unsynced refuse refuses opens and the wall clock never raises the floor.
func kernelSynced() bool { return false }
