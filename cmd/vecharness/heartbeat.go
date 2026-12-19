package main

import (
	"encoding/base64"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// heartbeatSeen is the controller's last accepted heartbeat per node, per context state (sequence vectors).
var heartbeatSeen = map[*objects.FleetState]map[string]*objects.HeartbeatSeen{}

func init() {
	verifiers["heartbeat"] = func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		if op != "verify" {
			return nil, nil, errNotYet
		}
		var proof []merkle.Hash
		if args != nil {
			if p, ok := args.Get("proof"); ok {
				for _, x := range p.Arr {
					b, _ := base64.StdEncoding.DecodeString(x.Str)
					var h merkle.Hash
					copy(h[:], b)
					proof = append(proof, h)
				}
			}
		}
		seen := heartbeatSeen[st]
		if seen == nil {
			seen = map[string]*objects.HeartbeatSeen{}
			heartbeatSeen[st] = seen
		}
		// The node is read before the check only to find its last heartbeat; a payload that does not parse has none.
		var last *objects.HeartbeatSeen
		if v, err := jcss.Parse(payloadOf(in), jcss.Options{MaxBytes: objects.HeartbeatCap}); err == nil {
			if n, ok := v.Get("node"); ok {
				last = seen[n.Str]
			}
		}
		hb, err := objects.VerifyHeartbeat(st, last, in, proof)
		if err != nil {
			return nil, nil, err
		}
		return nil, func() { s := hb.Seen; seen[hb.Node] = &s }, nil
	}
	verifiers["timereset"] = func(st *objects.FleetState, op string, in []byte, args *jcss.Value) ([]string, func(), error) {
		if op != "reset" {
			return nil, nil, errNotYet
		}
		r, err := objects.VerifyTimeReset(st, in)
		if err != nil {
			return nil, nil, err
		}
		return nil, func() { st.ApplyTimeReset(r) }, nil
	}
}

// payloadOf returns an envelope's payload, nil when it does not parse.
func payloadOf(in []byte) []byte {
	env, err := envelope.Parse(in, objects.HeartbeatCap)
	if err != nil {
		return nil
	}
	return env.Payload
}
