package objects

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// Isolation is a node's worker isolation as its probe showed it at start (SPEC-node-split 6.4; heartbeat member
// `isolation`, J12).
type Isolation struct {
	Mode         string // split, dev_unsandboxed
	NS           []string
	UIDSeparated bool
	LandlockABI  int
	Seccomp      bool
}

func (i Isolation) String() string {
	return fmt.Sprintf("mode=%s ns=%s uid_separated=%v landlock_abi=%d seccomp=%v", i.Mode, strings.Join(i.NS, ","),
		i.UIDSeparated, i.LandlockABI, i.Seccomp)
}

// Obj is the heartbeat member.
func (i Isolation) Obj() map[string]any {
	// A set travels sorted ascending (SPEC-formats 1, Arrays), not in IsolationNS order: unsorted, every heartbeat of a
	// node with namespaces was refused as enc_not_canonical (box day 1, S5).
	names := []string{}
	for _, n := range IsolationNS {
		if slices.Contains(i.NS, n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	ns := make([]any, 0, len(names))
	for _, n := range names {
		ns = append(ns, n)
	}
	return map[string]any{"mode": i.Mode, "ns": ns, "uid_separated": i.UIDSeparated,
		"landlock_abi": int64(i.LandlockABI), "seccomp": i.Seccomp}
}

// isolationMinV is the policy member `isolation_min`: at least one of its members; `seccomp` and `uid_separated`
// only true.
func isolationMinV(v *jcss.Value) error {
	trueOnly := func(v *jcss.Value) error {
		if v.Kind != jcss.Bool || !v.Bool {
			return invalid()
		}
		return nil
	}
	s := schema{{"ns", false, setV(1, 4, enumV(IsolationNS...))}, {"landlock_abi", false, uintIn(1, 255)},
		{"seccomp", false, trueOnly}, {"uid_separated", false, trueOnly}}
	if err := s.members(v); err != nil {
		return err
	}
	if len(v.Obj) == 0 {
		return invalid()
	}
	return nil
}

// IsolationMeets reports whether iso meets a policy's `isolation_min` (absent: always). A node that is not split
// never meets a present minimum.
func IsolationMeets(policy *jcss.Value, iso Isolation) bool {
	if policy == nil {
		return true
	}
	min, ok := policy.Get("isolation_min")
	if !ok {
		return true
	}
	if iso.Mode != "split" {
		return false
	}
	if ns, ok := min.Get("ns"); ok {
		for _, want := range ns.Arr {
			found := false
			for _, have := range iso.NS {
				found = found || have == want.Str
			}
			if !found {
				return false
			}
		}
	}
	if a, ok := min.Get("landlock_abi"); ok && uint64(iso.LandlockABI) < a.Num {
		return false
	}
	if _, ok := min.Get("seccomp"); ok && !iso.Seccomp {
		return false
	}
	if _, ok := min.Get("uid_separated"); ok && !iso.UIDSeparated {
		return false
	}
	return true
}
