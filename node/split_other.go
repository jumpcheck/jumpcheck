//go:build !linux

package node

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// ProcessSplit needs Linux (descriptor passing and the sandbox); elsewhere the split runs in process
// (SPEC-node-split 6.5).
func ProcessSplit(SplitOptions) (*Split, Isolation, error) {
	return nil, Isolation{}, errors.New("sandbox_unavailable: worker processes and their sandbox need Linux")
}

// MonitorStart has nothing to do outside Linux.
func MonitorStart() error { return nil }

// CanaryMain is Linux only.
func CanaryMain() int { return 2 }

// WorkerMain is Linux only.
func WorkerMain() int {
	fmt.Fprintln(os.Stderr, "worker processes run on Linux only")
	return 1
}

func connPair() (net.Conn, net.Conn, error) {
	a, b := net.Pipe()
	return a, b, nil
}

func tcpBytes(net.Conn) (int64, int64, bool) { return 0, 0, false }

// FilterMain is Linux only.
func FilterMain() int { return 2 }
