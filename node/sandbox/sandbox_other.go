//go:build !linux

// Package sandbox confines worker and filter processes on Linux (SPEC-node-split 6); elsewhere it is unavailable
// and the node runs only with -unsandboxed-dev (6.5).
package sandbox
