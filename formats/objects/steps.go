package objects

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Digest is section 2's digest of the exact bytes.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// common are the members of section 1.3 every payload has.
var common = []string{"v", "typ", "fleet", "crit"}

// payloadSteps runs steps 4 to 6 and the member part of step 7 on a payload: JCS-S, typ then v, crit, then the
// object's members. The cross-member rules of step 7 are the caller's.
func payloadSteps(payload []byte, typ string, cap int, s schema) (*jcss.Value, error) {
	return steps(payload, typ, cap, append(schema{{"v", true, uintIn(1, 1)}, {"typ", true, strV(jcss.DefaultStr, nil)},
		{"fleet", true, fleetIDV()}}, s...), s)
}

// steps is payloadSteps with the full member table given (the policy has no fleet, section 5).
func steps(payload []byte, typ string, cap int, full, s schema) (*jcss.Value, error) {
	v, err := jcss.Parse(payload, jcss.Options{MaxBytes: cap})
	if err != nil {
		return nil, err
	}
	// Step 5: typ, then v.
	if t, ok := v.Get("typ"); !ok || t.Kind != jcss.String || t.Str != typ {
		return nil, reason.New(reason.TypeMismatch)
	}
	if ver, ok := v.Get("v"); ok && (ver.Kind != jcss.Number || ver.Num != 1) {
		return nil, reason.New(reason.VersionUnsupported)
	}
	// Step 6: crit.
	if err := critStep(v, s); err != nil {
		return nil, err
	}
	// Step 7, members (the common ones in the same pass).
	if err := full.members(v); err != nil {
		return nil, err
	}
	return v, nil
}

// critStep is step 6 (section 1.3): crit is a set of at most 16 names, each present and not a v1-known name
// (crit_invalid); a listed unknown member is one this verifier cannot enforce (unknown_critical).
func critStep(v *jcss.Value, s schema) error {
	c, ok := v.Get("crit")
	if !ok {
		return nil
	}
	if c.Kind != jcss.Array || len(c.Arr) == 0 || len(c.Arr) > 16 || jcss.CheckSet(c) != nil {
		return reason.New(reason.CritInvalid)
	}
	for _, n := range c.Arr {
		if n.Kind != jcss.String {
			return reason.New(reason.CritInvalid)
		}
		if _, present := v.Get(n.Str); !present || s.find(n.Str) != nil || isCommon(n.Str) {
			return reason.New(reason.CritInvalid)
		}
	}
	return reason.New(reason.UnknownCritical)
}

func isCommon(n string) bool {
	for _, c := range common {
		if c == n {
			return true
		}
	}
	return false
}

// window is step 9 for an object with issued and not_after (section 1.5): not yet valid, expired, then a window
// over its cap.
func window(issued, notAfter, now, skew, max int64) error {
	switch {
	case issued > now+skew:
		return reason.New(reason.NotYetValid)
	case now >= notAfter+skew:
		return reason.New(reason.Expired)
	case max > 0 && notAfter-issued > max:
		return reason.New(reason.LifetimeExceeded)
	}
	return nil
}

func num(v *jcss.Value, name string) int64 {
	m, _ := v.Get(name)
	if m == nil {
		return 0
	}
	return int64(m.Num)
}

func str(v *jcss.Value, name string) string {
	m, _ := v.Get(name)
	if m == nil {
		return ""
	}
	return m.Str
}
