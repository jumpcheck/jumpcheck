//go:build !probe

package node

import "golang.org/x/crypto/ssh"

// workerRequests refuses every global request of a session. A probe build (-tags probe) replaces it; a release
// build holds no probe code (SPEC-node-split 10, SR-20).
func workerRequests(reqs <-chan *ssh.Request) { ssh.DiscardRequests(reqs) }
