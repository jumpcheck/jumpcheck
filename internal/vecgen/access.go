package vecgen

import (
	"encoding/hex"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// Effective-access record vectors (SPEC-formats 15, 17.4 row access; Q6, SF-35).

const typAccess = "jumpcheck-access-v1"

func (g *Gen) accessVectors() {
	t := g.newTicketKit()
	a := t.a
	const ctx = "cert-node-1" // structural checks only; the context is not read
	pn := func(s string) string { return "pn1:" + hexOf(sum("pseudonym:" + s)[:16]) }
	kn := func(s string) string { return "kn1:" + hexOf(sum("pseudonym-key:" + s)[:16]) }
	tn := func(s string) string { return "tn1:" + hexOf(sum("pseudonym-ticket:" + s)[:16]) }
	t2 := Obj{"v": 1, "typ": typAccess, "fleet": a.id, "tier": "t2", "grant_id": Digest([]byte("final segment payload")),
		"principal":     Obj{"iss": B64([]byte("https://idp.example")), "sub": B64([]byte("00u1alice")), "name": "alice"},
		"holder_key_fp": t.alice.FP(), "target": "10.0.3.10:22", "kind": "ssh", "rule": "ssh-plc", "path": []string{"edge"},
		"approvals": []any{Obj{"approver": "approver-carol", "type": "fido", "ref": Obj{"log": "ctl", "leaf_index": 4}}},
		"ticket":    t.tid, "not_before": tNow - 30*86400, "not_after": tNow + 86400, "threshold_s": 86400, "grant": "standing",
		"scope": "control", "origin": "native", "last_used": tNow - 3600, "use_count": 12,
		"evidence": []any{Obj{"log": "node-1", "leaf_index": 7}}, "orphan": false, "self_approved": false,
		"break_glass": false, "generated": tNow}
	jit := t2.with("not_before", tNB, "not_after", tNA, "grant", "jit")
	t1 := t2.with("tier", "t1", "principal", Obj{"iss": B64([]byte("https://idp.example")), "sub": pn("00u1alice"),
		"name": pn("alice")}, "holder_key_fp", kn(t.alice.FP()), "ticket", tn(t.tid))
	add := func(class, slug, desc string, o Obj, code string, cases ...string) {
		g.add(&Vector{Object: "access", Class: class, Slug: slug, Desc: desc, Context: ctx, Op: "verify", Input: Enc(o),
			Reason: code, Cases: append([]string{"Q6"}, cases...)})
	}
	add("valid", "standing", "a 31-day grant above threshold_s: standing", t2, "")
	add("valid", "jit", "a 20-minute grant: just in time", jit, "")
	add("valid", "pseudonym-at-t1", "t1: principal, subject, holder fingerprint and ticket as pseudonyms", t1, "", "SF-21")
	add("valid", "principal-at-t2", "t2: the clear principal, subject, fingerprint and ticket id", t2, "")
	add("valid", "sub-with-quote-b64", "a subject holding a quote, carried as base64", t2.with("principal",
		Obj{"iss": B64([]byte("https://idp.example")), "sub": B64([]byte(`al"ice`)), "name": "alice"}), "", "Q8")
	add("valid", "no-ticket", "a rule with no ticket yet: no holder fingerprint, no ticket", t2.with("holder_key_fp", nil,
		"ticket", nil), "")
	add("valid", "threshold-equal", "a window equal to threshold_s is jit (standing only above it)", t2.with(
		"not_before", tNow, "not_after", tNow+86400, "grant", "jit"), "", "SF-35")
	add("invalid", "missing-use-count", "a required member missing", t2.with("use_count", nil), reason.FieldMissing)
	add("invalid", "missing-generated", "a required member missing", t2.with("generated", nil), reason.FieldMissing)
	add("invalid", "fingerprint-without-ticket", "a holder fingerprint without a ticket", t2.with("ticket", nil), reason.FieldMissing)
	add("invalid", "t1-clear-holder-fp", "t1 with a clear holder fingerprint", t1.with("holder_key_fp", t.alice.FP()),
		reason.FieldInvalid, "SF-21")
	add("invalid", "t1-clear-principal", "t1 with a clear principal name", t1.with("principal", Obj{
		"iss": B64([]byte("https://idp.example")), "sub": pn("00u1alice"), "name": "alice"}), reason.FieldInvalid, "SF-21")
	add("invalid", "t1-clear-sub", "t1 with a clear subject", t1.with("principal", Obj{
		"iss": B64([]byte("https://idp.example")), "sub": B64([]byte("00u1alice")), "name": pn("alice")}), reason.FieldInvalid, "SF-21")
	add("invalid", "t1-clear-ticket", "t1 with the clear ticket id", t1.with("ticket", t.tid), reason.FieldInvalid, "SF-21")
	add("invalid", "t2-pseudonym-principal", "t2 with a pseudonym in place of the principal", t2.with("principal", Obj{
		"iss": B64([]byte("https://idp.example")), "sub": B64([]byte("00u1alice")), "name": pn("alice")}), reason.FieldInvalid)
	add("invalid", "grant-label-contradicts-window", "a 31-day grant labelled jit", t2.with("grant", "jit"),
		reason.FieldInvalid, "SF-35")
	add("invalid", "jit-labelled-standing", "a 20-minute grant labelled standing", jit.with("grant", "standing"),
		reason.FieldInvalid, "SF-35")
	add("invalid", "window-reversed", "not_after before not_before (labelled jit, so only the window rule refuses)",
		t2.with("not_before", tNow, "not_after", tNow-1, "grant", "jit"), reason.FieldInvalid)
	add("invalid", "ticket-without-fingerprint", "a ticket without its holder fingerprint", t2.with("holder_key_fp", nil),
		reason.FieldMissing)
	up := "pn1:" + strings.ToUpper(strings.TrimPrefix(pn("alice"), "pn1:"))
	add("invalid", "t1-pseudonym-uppercase", "t1 with an uppercase-hex pseudonym", t1.with("principal", Obj{
		"iss": B64([]byte("https://idp.example")), "sub": pn("00u1alice"), "name": up}), reason.FieldInvalid, "SF-21")
	add("invalid", "t1-pseudonym-short", "t1 with a pseudonym of 31 hex digits", t1.with("principal", Obj{
		"iss": B64([]byte("https://idp.example")), "sub": pn("00u1alice"), "name": pn("alice")[:35]}), reason.FieldInvalid, "SF-21")
	add("invalid", "t1-key-pseudonym-as-ticket", "t1 with a kn1: pseudonym in the ticket slot", t1.with("ticket",
		kn(t.tid)), reason.FieldInvalid, "SF-21")
	add("invalid", "t1-ticket-pseudonym-as-holder", "t1 with a tn1: pseudonym in the holder fingerprint slot",
		t1.with("holder_key_fp", tn(t.alice.FP())), reason.FieldInvalid, "SF-21")
	add("invalid", "t2-pseudonym-holder-fp", "t2 with a pseudonym holder fingerprint", t2.with("holder_key_fp",
		kn(t.alice.FP())), reason.FieldInvalid)
	add("invalid", "t2-pseudonym-ticket", "t2 with a pseudonym ticket", t2.with("ticket", tn(t.tid)), reason.FieldInvalid)
	add("invalid", "wrong-typ", "another typ", t2.with("typ", "jumpcheck-export-v1"), reason.TypeMismatch)
	add("invalid", "nine-evidence-refs", "nine evidence references (at most 8)", t2.with("evidence", func() []any {
		e := make([]any, 9)
		for i := range e {
			e[i] = Obj{"log": "node-1", "leaf_index": i}
		}
		return e
	}()), reason.SizeExceeded)
}
