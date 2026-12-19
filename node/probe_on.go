//go:build probe

package node

import "golang.org/x/crypto/ssh"

// ProbeRequest is the global request of a probe build: its payload names an action the worker runs inside its
// sandbox, mid-session (SPEC-node-split 10). The reply is true when the action succeeded (a probe that should have
// been refused), false with the error when it was refused; a killed worker sends no reply.
const ProbeRequest = "probe@jumpcheck"

func workerRequests(reqs <-chan *ssh.Request) {
	for r := range reqs {
		if r.Type != ProbeRequest {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
			continue
		}
		err := probeAction(string(r.Payload))
		if err != nil {
			_ = r.Reply(false, []byte(err.Error()))
		} else {
			_ = r.Reply(true, nil)
		}
	}
}
