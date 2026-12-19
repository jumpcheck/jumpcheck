package node

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// persisted is what a node keeps across restarts (N7, decision 2026-12-07): the time floor of SPEC-formats 1.5, and
// each spent break-glass nonce with the time after which the certificate that spent it can no longer authenticate.
// Session ids are not kept: they are key-exchange hashes and live only as long as their connection.
type persisted struct {
	V     int   `json:"v"`
	Floor int64 `json:"floor"`
	// Bundle is the highest bundle serial applied (S1): a restart from an older node file is serial_rollback.
	Bundle uint64           `json:"bundle,omitempty"`
	Spent  map[string]int64 `json:"spent"` // b64 nonce -> unix time after which the entry is dropped
	// TAuth is the later of the last authenticated clock reading and the newest applied bundle's issued (island-mode
	// 7 rule 4, I22): the start of the holdover budget.
	TAuth int64 `json:"t_auth,omitempty"`
	// FreshUntil is set when the state file is created: until then the node refuses break-glass, because a box that
	// replaced another with the same node id cannot know the nonces the old box spent (walkthrough S2). It is one
	// certificate lifetime at the schema's maximum, so every certificate spent before the file existed has expired.
	FreshUntil int64 `json:"fresh_until,omitempty"`
	// Approval is the policy-approval ratchet (SPEC-formats 5.1, draft 7): written with Bundle in one save, so a
	// restart cannot take the node back to an older approval or forget a revocation the bundle key added.
	Approval *approvalState `json:"approval,omitempty"`
	// Boot counts the starts of this node (heartbeat boot_count, S5); Seq is the last heartbeat seq sent.
	Boot uint64 `json:"boot,omitempty"`
	// Live counts the channels with an open_ok and no close yet (SPEC-node-split 7, SR-13): at start a count above 0
	// is written as node_event unclosed before anything else, then cleared.
	Live int64  `json:"live,omitempty"`
	Seq  uint64 `json:"seq,omitempty"`
	// ResetNonce is the heartbeat's reset_nonce, replaced after each applied time reset (SPEC-formats 9).
	ResetNonce []byte `json:"reset_nonce,omitempty"`
	// Reset is an applied time reset waiting for its follow-up bundle: while it is set every access is refused
	// (reset_pending) and the floor is the reset's, whatever the bundle in force says.
	Reset   *objects.PendingReset `json:"reset,omitempty"`
	created bool
}

// approvalState is objects.ApprovalState as the state file holds it; deny entries are their JCS-S text.
type approvalState struct {
	Seq    uint64   `json:"seq"`
	Digest string   `json:"digest"`
	Grant  string   `json:"grant"`
	Issued int64    `json:"issued"`
	DenyHW []string `json:"deny_hw"`
}

func toApproval(a objects.ApprovalState) *approvalState {
	out := &approvalState{Seq: a.Seq, Digest: a.Digest, Grant: a.Grant, Issued: a.Issued, DenyHW: []string{}}
	for _, d := range a.DenyHW {
		out.DenyHW = append(out.DenyHW, string(d))
	}
	return out
}

func (a *approvalState) state() objects.ApprovalState {
	out := objects.ApprovalState{Seq: a.Seq, Digest: a.Digest, Grant: a.Grant, Issued: a.Issued}
	for _, d := range a.DenyHW {
		out.DenyHW = append(out.DenyHW, []byte(d))
	}
	return out
}

// freshFor is the quarantine of a new state file: the largest cert_ttl_max_s any bundle may set (SPEC-formats 5).
const freshFor = 86400

func (p *persisted) floor() int64 {
	if p == nil {
		return 0
	}
	return p.Floor
}

func (p *persisted) tAuth() int64 {
	if p == nil {
		return 0
	}
	return p.TAuth
}

// loadState reads the state file; a missing file is a fresh node. Any other error stops the node: starting without
// the spent nonces would let a break-glass certificate be used twice.
func loadState(path string) (*persisted, error) {
	p := &persisted{V: 1, Spent: map[string]int64{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		p.created = true
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, p); err != nil || p.V != 1 {
		return nil, errors.New("node state file unreadable: " + path + " (move it aside only if the spent " +
			"break-glass nonces in it are known to have expired)")
	}
	if p.Spent == nil {
		p.Spent = map[string]int64{}
	}
	return p, nil
}

// save writes the state atomically: a temporary file in the same directory, fsync, rename, fsync of the directory.
func (p *persisted) save(path string) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after the rename
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { // best effort: not every platform syncs a directory
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// prune drops nonces whose certificate expired before the time floor. It never uses the wall clock: a clock moved
// forward, pruned and moved back would make a spent break-glass certificate usable again (R12, 2026-12-08). The floor
// only falls through a signed time reset, and is capped at the bundle's not_after, so during break-glass nothing is
// pruned until the next bundle raises it.
func (p *persisted) prune(floor int64) {
	for k, until := range p.Spent {
		if floor >= until {
			delete(p.Spent, k)
		}
	}
}

func nonceKey(raw string) string { return base64.StdEncoding.EncodeToString([]byte(raw)) }
