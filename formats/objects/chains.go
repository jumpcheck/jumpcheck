package objects

import (
	"fmt"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// VerifyChains verifies a manifest chain and a topology chain from the pinned genesis, each envelope at its own issue
// time, and returns the state with both stored and its clock set to now. A node adds its bundle; a bastion adapter
// (J13) needs only the chains.
func VerifyChains(fleet, genesis string, skew int64, manifests, topologies [][]byte, now int64) (*FleetState, error) {
	st := &FleetState{Fleet: fleet, Genesis: genesis, Skew: skew}
	issued := func(env []byte) error {
		e, err := envelope.Parse(env, BundleCap)
		if err != nil {
			return err
		}
		v, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: BundleCap})
		if err != nil {
			return err
		}
		if iv, ok := v.Get("issued"); ok {
			st.Now = int64(iv.Num)
		}
		return nil
	}
	for i, p := range manifests {
		if err := issued(p); err != nil {
			return nil, fmt.Errorf("manifest %d: %w", i+1, err)
		}
		m, err := VerifyManifest(st, p)
		if err != nil {
			return nil, fmt.Errorf("manifest %d: %w", i+1, err)
		}
		st.Manifests = append(st.Manifests, m.Payload)
	}
	for i, p := range topologies {
		if err := issued(p); err != nil {
			return nil, fmt.Errorf("topology %d: %w", i+1, err)
		}
		t, err := VerifyTopology(st, p)
		if err != nil {
			return nil, fmt.Errorf("topology %d: %w", i+1, err)
		}
		st.Topologies = append(st.Topologies, t.Payload)
	}
	st.Now = now
	return st, nil
}
