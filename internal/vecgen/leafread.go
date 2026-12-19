package vecgen

import (
	"encoding/hex"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// readerHolder is fleet f's holder envelope (b64) registering k as a reader for principal.
func readerHolder(f *fleet, principal string, k *Key) string {
	p := Enc(Obj{"v": 1, "typ": nsHolder, "fleet": f.id, "principal": principal, "key_fp": k.FP(), "kind": "reader",
		"serial": 1, "enrolled": tNow - 86400, "not_after": tNow + 180*86400})
	return B64(Envelope(p, SSHSig(f.role["enrolment"], nsHolder, p, SigOpt{})))
}

// readRecord is an evidence_read record carrying the receipt over p signed by k, with the record's members from p.
func readRecord(p Obj, k *Key) Obj {
	pb := Enc(p)
	r := rec("evidence_read", "request_id", p["request_id"], "principal", p["reader"],
		"receipt", B64(Envelope(pb, SSHSig(k, nsReceipt, pb, SigOpt{}))),
		"reader", Obj{"iss": B64([]byte("https://idp.example")), "sub": B64([]byte(p["reader"].(string)))},
		"tier", p["tier"], "surface", p["surface"], "query_hash", p["query"], "logs", p["logs"], "from_idx", p["from_idx"])
	for src, dst := range map[string]string{"export_id": "export_id", "to_idx": "to_idx", "reason": "reason"} {
		if x, ok := p[src]; ok {
			r[dst] = x
		}
	}
	return r
}

const nsReadApproval = "jumpcheck-read-approval-v1"

// readApproval is the b64 read approval envelope (SPEC-formats 10.6.1) by k for the receipt payload p, as approver
// id at time t; uv false signs with user presence only.
func readApproval(p Obj, id string, k *Key, t int64, uv bool) string {
	return readApprovalWith(p, id, k, t, uv, nil)
}

// readApprovalWith is readApproval with its payload bent by mod first (nil: unchanged).
func readApprovalWith(p Obj, id string, k *Key, t int64, uv bool, mod func(Obj) Obj) string {
	o := Obj{"v": 1, "typ": nsReadApproval, "fleet": p["fleet"], "request_id": p["request_id"], "query": p["query"],
		"reader": p["reader"], "approver": id, "time": t}
	if mod != nil {
		o = mod(o)
	}
	ap := Enc(o)
	f := byte(0x05)
	if !uv {
		f = 0x01
	}
	return B64(Envelope(ap, SSHSig(k, nsReadApproval, ap, SigOpt{Flags: &f})))
}

// readVectors: evidence_read (the receipt checked again at the record's time) and export records in the ctl log.
func (k *leafKit) readVectors(e0, c0 []byte, files []Obj) {
	f := k.f
	erin := k.g.kr.Ed("reader-a-erin", "reader")
	// The genesis of this context names two read approvers: quinn, and erin herself (for the self-approval case).
	quinn := k.g.kr.SK("read-approver-a-quinn", "read_approver", "ssh:")
	erinRA := k.g.kr.SK("read-approver-a-erin", "read_approver", "ssh:")
	g1 := Enc(f.manifest(1, "", tG1Issued, tG1After).with("read_approvers", []any{
		Obj{"id": "read-quinn", "subject": "quinn", "key": quinn.Line()},
		Obj{"id": "read-erin", "subject": "erin", "key": erinRA.Line()}}))
	c := Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(g1), "manifests": []string{B64(g1)},
		"logs":    []any{Obj{"log": "node-1", "leaves": []string{B64(e0)}}, Obj{"log": "ctl", "leaves": []string{B64(c0)}}},
		"readers": set(readerHolder(f, "erin", erin))}
	fs := make([]any, len(files))
	for i, x := range files {
		fs[i] = x
	}
	c["key_files"] = fs
	k.g.context("leaf-a-readers", c)
	p := Obj{"v": 1, "typ": nsReceipt, "fleet": f.id, "request_id": hex.EncodeToString(sum("leaf-read-1")[:16]), "reader": "erin",
		"tier": "t2", "surface": "export", "query": Digest([]byte("bundle query")), "answer_key": B64(sum("leaf answer key")),
		"export_id": "audit-2026", "logs": set("ctl", "node-1"), "from_idx": 0, "to_idx": 41,
		"reason": B64([]byte("annual audit")), "nonce": B64(sum("leaf nonce")[:16]), "time": tNow - 310}
	ek := epochKey("ctl", 1)
	held := Obj{"keystore": set(k.audit.Name)}
	add := func(class, slug, desc string, r Obj, code string, cases ...string) {
		k.g.add(&Vector{Object: "leaf", Class: class, Slug: slug, Desc: desc, Context: "leaf-a-readers", Op: "append",
			Input: k.sealed("ctl", 1, 1, r, ek, nil, nil), Args: held, Reason: code, Cases: cases})
	}
	rt := int64(tNow - 310) // the receipt's time
	plain := readRecord(p, erin)
	good := plain.with("second", "read-quinn", "second_approval", readApproval(p, "read-quinn", quinn, rt-600, true))
	add("valid", "evidence-read", "an evidence_read whose receipt verifies against the record at its time, with its "+
		"read approval", good, "", "Q16", "Q4")
	add("invalid", "evidence-read-t2-no-approval", "a t2 evidence_read without a read approval", plain,
		reason.ReadSecondApprover, "Q4")
	add("invalid", "evidence-read-second-without-approval", "second without second_approval",
		plain.with("second", "read-quinn"), reason.LeafInvalid, "Q4")
	add("invalid", "evidence-read-self-approved", "the read approval is by the read approver whose subject is the reader",
		plain.with("second", "read-erin", "second_approval", readApproval(p, "read-erin", erinRA, rt-600, true)),
		reason.ReadSecondApprover, "Q4")
	add("invalid", "evidence-read-approval-other-query", "the read approval covers another query",
		plain.with("second", "read-quinn", "second_approval",
			readApproval(p.with("query", Digest([]byte("other query"))), "read-quinn", quinn, rt-600, true)),
		reason.ReceiptMismatch, "Q4")
	for _, c := range critCases() {
		add("invalid", "evidence-read-approval-"+c.slug, "the read approval has "+c.desc,
			plain.with("second", "read-quinn", "second_approval", readApprovalWith(p, "read-quinn", quinn, rt-600, true, c.mod)),
			c.code, "W3")
	}
	add("invalid", "evidence-read-approval-wrong-name", "quinn's key signs an approval naming read-erin",
		plain.with("second", "read-erin", "second_approval", readApproval(p, "read-erin", quinn, rt-600, true)),
		reason.SigKeyBinding, "Q4")
	add("invalid", "evidence-read-approval-no-uv", "the read approval is signed with user presence only",
		plain.with("second", "read-quinn", "second_approval", readApproval(p, "read-quinn", quinn, rt-600, false)),
		reason.SigNoPresence, "Q4")
	add("invalid", "evidence-read-approval-after-receipt", "the read approval is dated after the receipt plus skew",
		plain.with("second", "read-quinn", "second_approval", readApproval(p, "read-quinn", quinn, rt+skew+1, true)),
		reason.NotYetValid, "Q4")
	add("invalid", "evidence-read-approval-too-old", "the read approval is more than 86400 seconds older than the receipt",
		plain.with("second", "read-quinn", "second_approval", readApproval(p, "read-quinn", quinn, rt-86401, true)),
		reason.Expired, "Q4")
	add("invalid", "evidence-read-receipt-mismatch", "the record's query_hash differs from the receipt's query",
		good.with("query_hash", Digest([]byte("other"))), reason.ReceiptMismatch, "Q16")
	add("invalid", "evidence-read-unknown-key", "the receipt is signed by a key no reader holder registers",
		readRecord(p, k.g.kr.Ed("reader-unenrolled", "none")), reason.SigKeyUnknown, "Q16")
	add("invalid", "evidence-read-receipt-stale", "the record is written more than 300 seconds plus skew after the receipt",
		good.with("t", tNow-310+300+skew), reason.Expired, "Q16")
	add("invalid", "evidence-read-other-principal", "the record names principal frank; the receipt is erin's",
		good.with("principal", "frank"), reason.ReceiptMismatch, "Q16")
	ex := rec("export", "export_id", "audit-2026", "sink", "auditor-erin", "format", "auditor-bundle", "logs", set("ctl", "node-1"),
		"from_idx", 0, "to_idx", 41, "records", 42, "digest", Digest([]byte("SHA256SUMS")))
	add("valid", "export", "an export record of an auditor bundle", ex, "", "Q2")
	add("invalid", "export-format-unknown", "an export record with format zip", ex.with("format", "zip"), reason.LeafInvalid, "L5")
	k.g.add(&Vector{Object: "leaf", Class: "invalid", Slug: "export-in-node-log", Desc: "an export record in a node log",
		Context: "leaf-a-readers", Op: "append", Input: k.sealed("node-1", 1, 1, ex, epochKey("node-1", 1), nil, nil),
		Args: held, Reason: reason.LeafInvalid, Cases: []string{"L5"}})
}
