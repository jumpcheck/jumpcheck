package objects

import (
	"regexp"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// The effective-access record (SPEC-formats 15) and the T1 pseudonym forms it and the export record share (section
// 14, draft change J6). Not signed per record: the file's digest is in an export leaf.

const (
	TypAccess = "jumpcheck-access-v1"
	AccessCap = 8192
)

// T1 pseudonyms: a prefix and the first 16 bytes of HMAC-SHA-256 under the reader's salt, as lowercase hex
// (SPEC-opener 5 made pn1: for principals and sn1: for session ids). pn1: names a person (principal or subject), kn1:
// a key fingerprint, tn1: a ticket id or its hash.
var (
	rePseudoPerson = regexp.MustCompile(`^pn1:[0-9a-f]{32}$`)
	rePseudoKey    = regexp.MustCompile(`^kn1:[0-9a-f]{32}$`)
	rePseudoTicket = regexp.MustCompile(`^tn1:[0-9a-f]{32}$`)
)

func accessSchema() schema {
	str255 := b64V(255, 0)
	any := func(*jcss.Value) error { return nil } // checked per tier below
	return schema{
		{"tier", true, enumV("t1", "t2")},
		{"grant_id", true, digestV()},
		{"principal", true, objV(schema{{"iss", true, str255}, {"sub", true, any}, {"name", true, any}})},
		{"holder_key_fp", false, any},
		{"target", true, targetV}, {"kind", true, enumV(ruleKinds...)}, {"rule", true, idV()},
		{"account", false, b64V(64, 0)},
		{"path", true, arrayV(1, 16, idV())},
		{"approvals", true, arrayV(0, 16, objV(schema{{"approver", true, idV()},
			{"type", true, enumV("fido", "agent", "keyclerk")},
			{"ref", true, objV(schema{{"log", true, logIDV}, {"leaf_index", true, uintIn(0, jcss.MaxInt)}})}}))},
		{"ticket", false, any},
		{"not_before", true, timeV()}, {"not_after", true, timeV()},
		{"threshold_s", true, uintIn(0, jcss.MaxInt)},
		{"grant", true, enumV("standing", "jit")},
		{"scope", true, enumV("view", "control")}, {"origin", true, enumV("native", "browser")},
		{"last_used", false, timeV()},
		{"use_count", true, uintIn(0, jcss.MaxInt)},
		{"evidence", true, arrayV(0, 8, objV(schema{{"log", true, logIDV}, {"leaf_index", true, uintIn(0, jcss.MaxInt)}}))},
		{"orphan", true, boolV}, {"self_approved", true, boolV}, {"break_glass", true, boolV},
		{"generated", true, timeV()},
	}
}

// VerifyAccess checks one line of an effective-access file: section 1.4 steps 5 to 7, the tier's identifier forms
// (at t1 a pseudonym, at t2 the clear value; a clear identifier at t1 is field_invalid), the ticket members together,
// and the derived grant label (field_invalid when it contradicts the window and threshold_s, SF-35).
func VerifyAccess(line []byte) (*jcss.Value, error) {
	v, err := payloadSteps(line, TypAccess, AccessCap, accessSchema())
	if err != nil {
		return nil, err
	}
	invalid := reason.New(reason.FieldInvalid)
	t1 := str(v, "tier") == "t1"
	p, _ := v.Get("principal")
	sub, _ := p.Get("sub")
	name, _ := p.Get("name")
	if sub.Kind != jcss.String || name.Kind != jcss.String {
		return nil, invalid
	}
	okSub := t1 && rePseudoPerson.MatchString(sub.Str) || !t1 && b64V(255, 0)(sub) == nil && !rePseudoPerson.MatchString(sub.Str)
	okName := t1 && rePseudoPerson.MatchString(name.Str) || !t1 && rePrinc.MatchString(name.Str)
	if !okSub || !okName {
		return nil, invalid
	}
	fp, hasFP := v.Get("holder_key_fp")
	tk, hasTicket := v.Get("ticket")
	if hasFP != hasTicket { // both exist exactly when a ticket exists
		return nil, reason.New(reason.FieldMissing)
	}
	if hasTicket {
		if fp.Kind != jcss.String || tk.Kind != jcss.String {
			return nil, invalid
		}
		okFP := t1 && rePseudoKey.MatchString(fp.Str) || !t1 && fpV()(fp) == nil
		okTk := t1 && rePseudoTicket.MatchString(tk.Str) || !t1 && reTicketID.MatchString(tk.Str)
		if !okFP || !okTk {
			return nil, invalid
		}
	}
	nb, na := num(v, "not_before"), num(v, "not_after")
	if na <= nb {
		return nil, invalid
	}
	if standing := na-nb > num(v, "threshold_s"); standing != (str(v, "grant") == "standing") {
		return nil, invalid
	}
	return v, nil
}
