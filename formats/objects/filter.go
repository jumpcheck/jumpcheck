package objects

// FilterNote is the sentence the verdict of a filtered bundle carries (SPEC-formats 10.7.1).
const FilterNote = "The bundle shows that these records are in the log at the checkpoint. It does not show that the " +
	"log holds no other record of this principal: a withheld leaf key cannot be told apart from a record of someone else."

// selection tracks, per log, the sessions of the filtered principal (section 10.7.1). local holds the fingerprints of
// the fleet's own issuer CAs, from every accepted manifest: a node log's principal member is a certificate principal
// and carries no peer label, so the issuing CA is what tells the fleet's own bob from a partner's bob.
type selection struct {
	local map[string]bool
	sids  map[string]map[string]bool
}

func newSelection(st *FleetState) selection {
	s := selection{local: map[string]bool{}, sids: map[string]map[string]bool{}}
	for _, p := range st.Manifests {
		m, err := ParseManifest(p)
		if err != nil {
			continue
		}
		a, _ := m.V.Get("issuers")
		for i := range a.Arr {
			if k, _ := ParseKey(str(&a.Arr[i], "ca")); k != nil {
				s.local[Fingerprint(k.Pub.Marshal())] = true
			}
		}
	}
	return s
}

// take reports whether an opened record of log is selected by the filter for principal (a local principal: v1 has
// no federated filter). In a node log an auth_ok of the principal under one of the fleet's own issuer CAs selects
// itself and its session id; a later record with that sid is selected. In the ctl log only an approval of the
// principal is. Callers skip epoch leaves (nothing opened) and opener logs (in clear).
func (s selection) take(log string, r *Record, principal string) bool {
	v := r.V
	if log == "ctl" {
		return r.Kind == "approval" && str(v, "principal") == principal
	}
	if s.sids[log] == nil {
		s.sids[log] = map[string]bool{}
	}
	if r.Kind == "auth_ok" {
		if str(v, "principal") != principal || !s.local[str(v, "ca_fp")] {
			return false
		}
		s.sids[log][str(v, "sid")] = true
		return true
	}
	sid, ok := v.Get("sid")
	return ok && s.sids[log][sid.Str]
}
