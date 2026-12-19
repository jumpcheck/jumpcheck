// Package node is the jump node (ADR-0002: Go on x/crypto/ssh, decided 2026-12-07): SSH in, certificate logins
// decided by objects.Auth (SPEC-formats 13.1 and 6.1, steps 1 to 12), each direct-tcpip open by objects.Open (step
// 13), TCP out to the pinned successor or target. It keeps the evidence of each login, the user's signature over the
// session id included, which stock sshd cannot give (ADR-0002).
//
// First cut (phase 2 start): one process, no privilege separation yet (P3, P4), no node log writer yet (records go
// to Config.Record), flood counters not built. Bundle sync: sync.go. See README.md.
package node

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// Version is the running binary's version, checked against the bundle's min_version (U1). Releases set it at build
// time (-ldflags "-X github.com/jumpcheck/jumpcheck/node.Version=x.y.z"); the default is the lab kit's version.
var Version = "1.1.0"

// File is the node's configuration as a lab kit writes it (nodes/<id>/node.json): the pinned fleet and genesis, the
// manifest and topology chains (envelopes), the bundle in force (envelope), the node id and the running version.
type File struct {
	Fleet      string   `json:"fleet"`
	Genesis    string   `json:"genesis"`
	Skew       int64    `json:"skew_s"`
	Node       string   `json:"node"`
	Version    string   `json:"version"`
	Bundle     []byte   `json:"bundle"`
	Manifests  [][]byte `json:"manifests"`
	Topologies [][]byte `json:"topologies"`
}

// Load verifies a node file at time now: both chains from the pinned genesis, each envelope at its own issue time,
// then the bundle for this node at now, and applies it. The returned state is ready for objects.Auth.
func Load(b []byte, now int64) (*objects.FleetState, error) {
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("node file: %w", err)
	}
	if f.Fleet == "" || f.Genesis == "" || f.Node == "" || f.Version == "" || f.Bundle == nil || len(f.Manifests) == 0 {
		return nil, errors.New("node file: fleet, genesis, node, version, bundle and manifests are required")
	}
	if f.Version != Version { // U1 checks the binary, not a field anyone can edit (walkthrough S1)
		return nil, fmt.Errorf("node file: version %q is not this binary's version %q: install the node file "+
			"made for this release, or the release the node file was made for", f.Version, Version)
	}
	st, err := objects.VerifyChains(f.Fleet, f.Genesis, f.Skew, f.Manifests, f.Topologies, now)
	if err != nil {
		return nil, err
	}
	st.Bundle = objects.BundleContext{Node: f.Node, Version: Version}
	st.Node.SIDs, st.Node.Spent = map[string]bool{}, map[string]bool{}
	bd, err := objects.VerifyBundle(st, st.Bundle, f.Bundle)
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	st.ApplyBundle(bd)
	return st, nil
}
