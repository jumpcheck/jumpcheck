package vecgen

import (
	"encoding/binary"
	"encoding/hex"
	"strconv"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// The opener (ADR-0019): its log, stored in clear (sections 10.1, 10.3, 10.4), and the answer statement inside the
// sealed answer (section 10.6). Written out here from the text, not taken from formats/objects.

const nsAnswer = "jumpcheck-answer-v1"

// clearLeaf is a stored leaf of an opener log: the record in clear, no sealed member.
func (k *leafKit) clearLeaf(log string, idx int, r Obj) []byte {
	return Enc(Obj{"v": 1, "typ": typLeaf, "fleet": k.f.id, "log": log, "idx": idx, "rec": r})
}

// openerVectors: the opening and answer records, their shape rules and the cross-check against the ctl log.
func (k *leafKit) openerVectors(e0, c0 []byte, files []Obj) {
	f, g := k.f, k.g
	erin := g.kr.Ed("reader-a-erin", "reader")
	p := Obj{"v": 1, "typ": nsReceipt, "fleet": f.id, "request_id": hex.EncodeToString(sum("opener-read-1")[:16]),
		"reader": "erin", "tier": "t1", "surface": "api", "query": Digest([]byte("opener query")),
		"answer_key": B64(X25519Pub("answer-a-1")), "logs": set("node-1"), "from_idx": 0, "to_idx": 41,
		"nonce": B64(sum("opener nonce")[:16]), "time": tNow - 310}
	read := readRecord(p, erin)
	pb := Enc(p)
	receipt := Envelope(pb, SSHSig(erin, nsReceipt, pb, SigOpt{})) // the same bytes readRecord carries
	ekc := epochKey("ctl", 1)
	ctlRead := k.sealed("ctl", 1, 1, read, ekc, nil, nil)
	fs := make([]any, len(files))
	for i, x := range files {
		fs[i] = x
	}
	ctx := func(name string, logs ...any) {
		g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(k.g1),
			"manifests": []string{B64(k.g1)}, "logs": logs, "key_files": fs,
			"readers": set(readerHolder(f, "erin", erin))})
	}
	lg := func(name string, leaves ...[]byte) Obj {
		b := make([]string, len(leaves))
		for i, x := range leaves {
			b[i] = B64(x)
		}
		return Obj{"log": name, "leaves": b}
	}
	opening := rec("opening", "purpose", "read", "request_id", p["request_id"], "receipt", Digest(receipt),
		"ctl_idx", 1, "logs", set("node-1"), "from_idx", 0, "to_idx", 41)
	answer := rec("answer", "opening", 0, "answer", Digest([]byte("rows")), "size", 4, "leaves", 42)
	ctx("leaf-a-opener", lg("node-1", e0), lg("ctl", c0, ctlRead))
	ctx("leaf-a-opener-no-ctl", lg("node-1", e0))
	ctx("leaf-a-opener-opened", lg("node-1", e0), lg("ctl", c0, ctlRead), lg("opn", k.clearLeaf("opn", 0, opening)))
	ctx("leaf-a-opener-answered", lg("node-1", e0), lg("ctl", c0, ctlRead),
		lg("opn", k.clearLeaf("opn", 0, opening), k.clearLeaf("opn", 1, answer)))

	held := Obj{"keystore": set(k.audit.Name)}
	add := func(class, slug, desc, c string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "leaf", Class: class, Slug: slug, Desc: desc, Context: c, Op: "append", Input: in,
			Args: held, Reason: code, Cases: cases})
	}
	op0 := func(r Obj) []byte { return k.clearLeaf("opn", 0, r) }
	add("valid", "opening-read", "an opener's opening for a read, matching the evidence_read at ctl_idx", "leaf-a-opener", op0(opening), "", "Q4", "Q16")
	add("valid", "opening-ctl-not-held", "an opening whose ctl leaf the verifier does not hold: not judged", "leaf-a-opener-no-ctl", op0(opening), "", "Q4")
	add("valid", "opening-detect", "an opening for the opener's own detection: no request, receipt or ctl index", "leaf-a-opener",
		op0(rec("opening", "purpose", "detect", "logs", set("node-1"), "from_idx", 0, "to_idx", 41)), "", "Q7")
	add("valid", "answer", "the answer to the opening at index 0", "leaf-a-opener-opened", k.clearLeaf("opn", 1, answer), "", "Q4")
	add("invalid", "opening-unlogged-request", "an opening whose request id is not the one the evidence_read at ctl_idx carries", "leaf-a-opener",
		op0(opening.with("request_id", hex.EncodeToString(sum("opener-read-2")[:16]))), reason.OpeningUnlogged, "Q16")
	add("invalid", "opening-unlogged-receipt", "an opening whose receipt digest is not that of the receipt at ctl_idx", "leaf-a-opener",
		op0(opening.with("receipt", Digest([]byte("other receipt")))), reason.OpeningUnlogged, "Q16")
	add("invalid", "opening-unlogged-not-a-read", "an opening whose ctl_idx names the ctl epoch leaf, not an evidence_read", "leaf-a-opener",
		op0(opening.with("ctl_idx", 0)), reason.OpeningUnlogged, "Q16")
	add("invalid", "opening-read-without-receipt", "a read opening without the receipt digest", "leaf-a-opener",
		op0(opening.with("receipt", nil)), reason.LeafInvalid, "Q4")
	add("invalid", "opening-detect-with-request", "a detect opening that names a request id", "leaf-a-opener",
		op0(rec("opening", "purpose", "detect", "request_id", p["request_id"], "logs", set("node-1"), "from_idx", 0, "to_idx", 41)), reason.LeafInvalid, "Q7")
	add("invalid", "answer-without-opening", "an answer naming an opening the log does not hold", "leaf-a-opener", op0(answer), reason.LeafInvalid, "Q4")
	add("invalid", "answer-twice", "a second answer to the same opening", "leaf-a-opener-answered", k.clearLeaf("opn", 2, answer), reason.LeafInvalid, "Q4")
	add("invalid", "opener-leaf-with-epoch", "an opener leaf that also carries an epoch number", "leaf-a-opener",
		Enc(Obj{"v": 1, "typ": typLeaf, "fleet": f.id, "log": "opn", "idx": 0, "epoch": 1, "rec": opening}), reason.LeafInvalid, "L5")
	add("invalid", "node-leaf-with-rec", "a node leaf with a record in clear", "leaf-a-opener",
		Enc(Obj{"v": 1, "typ": typLeaf, "fleet": f.id, "log": "node-1", "idx": 1, "rec": opening}), reason.LeafInvalid, "L5")
	add("invalid", "opening-in-node-log", "an opening record sealed in a node log", "leaf-a-opener",
		k.sealed("node-1", 1, 1, opening, epochKey("node-1", 1), nil, nil), reason.LeafInvalid, "L5")
	add("invalid", "evidence-read-in-opener-log", "an evidence_read record in an opener log", "leaf-a-opener", op0(read), reason.LeafInvalid, "L5")

	k.answerVectors(p, receipt, erin)
	k.openerRequestVectors()
}

// openerRequestVectors: op load of an opener request (section 10.8) with the body it covers.
func (k *leafKit) openerRequestVectors() {
	f, g := k.f, k.g
	aud := "https://controller.a.example"
	body := []byte(`{"max":4,"wait_s":20}`)
	nonce := B64(sum("opener request nonce")[:16])
	rq := Obj{"v": 1, "typ": "jumpcheck-opener-request-v1", "fleet": f.id, "opener": "opn", "op": "claim", "aud": aud,
		"time": tNow - 10, "nonce": nonce, "body": Digest(body)}
	signed := func(o Obj, keys ...*Key) []byte {
		b := Enc(o)
		sigs := make([][]byte, len(keys))
		for i, key := range keys {
			sigs[i] = SSHSig(key, "jumpcheck-opener-request-v1", b, SigOpt{})
		}
		return Envelope(b, sigs...)
	}
	args := func(b []byte, seen ...string) Obj {
		return Obj{"body": B64(b), "aud": aud, "seen": set(seen...)}
	}
	add := func(class, slug, desc string, in []byte, a Obj, code string, cases ...string) {
		g.add(&Vector{Object: "opener", Class: class, Slug: slug, Desc: desc, Context: "answer-a", Op: "load",
			Input: in, Args: a, Reason: code, Cases: cases})
	}
	add("valid", "claim", "a claim signed by the fleet's opener, covering its body", signed(rq, f.opener), args(body), "", "Q4")
	add("valid", "age-one-second-short", "a request 300 + skew_s - 1 seconds old",
		signed(rq.with("time", tNow-300-skew+1), f.opener), args(body), "", "Q4")
	add("invalid", "expired", "a request 300 + skew_s seconds old", signed(rq.with("time", tNow-300-skew), f.opener), args(body), reason.Expired, "Q4")
	add("invalid", "ahead", "a request skew_s + 1 seconds ahead", signed(rq.with("time", tNow+skew+1, "nonce", B64(sum("opener request nonce ahead")[:16])), f.opener), args(body), reason.NotYetValid, "Q4")
	add("invalid", "nonce-seen", "a nonce the controller saw in the last 300 seconds", signed(rq, f.opener), args(body, nonce), reason.RequestReplay, "Q4")
	add("invalid", "body-other", "a body other than the one the request covers", signed(rq, f.opener), args([]byte(`{"max":16,"wait_s":20}`)), reason.RequestMismatch, "Q4")
	add("invalid", "aud-other", "a request addressed to another controller",
		signed(rq.with("aud", "https://controller.b.example"), f.opener), args(body), reason.RequestMismatch, "Q4")
	add("invalid", "signed-by-bundle-key", "a request signed by the bundle key, which is no opener key", signed(rq, f.role["bundle"]), args(body), reason.SigKeyUnknown, "Q4")
	for _, c := range critCases() {
		add("invalid", c.slug, "a request with "+c.desc, signed(c.mod(rq), f.opener), args(body), c.code, "W3")
	}
	add("invalid", "other-opener", "a request naming opener opn-b, signed by opener opn", signed(rq.with("opener", "opn-b"), f.opener), args(body), reason.SigKeyBinding, "Q4")
	add("invalid", "op-unknown", "op delete, which is no operation", signed(rq.with("op", "delete"), f.opener), args(body), reason.FieldInvalid, "Q4")
	add("invalid", "two-signatures", "a request with two signature entries", signed(rq, f.opener, f.opener), args(body), reason.SizeExceeded, "Q4")
	add("invalid", "other-fleet", "a request for fleet b", signed(rq.with("fleet", g.fleetB.id), f.opener), args(body), reason.WrongFleet, "W2")
}

// answerFrame is the frame of section 10.6: statement and answer after their lengths, zeros up to the bucket
// (pad, when not 0, forces a larger frame).
func answerFrame(stmt, answer []byte, pad int) []byte {
	n := 1024
	for n < 8+len(stmt)+len(answer) {
		n *= 2
	}
	if pad > n {
		n = pad
	}
	out := make([]byte, n)
	binary.BigEndian.PutUint32(out, uint32(len(stmt)))
	copy(out[4:], stmt)
	binary.BigEndian.PutUint32(out[4+len(stmt):], uint32(len(answer)))
	copy(out[8+len(stmt):], answer)
	return out
}

// answerVectors: op open_answer, the reader opening and checking a sealed answer.
func (k *leafKit) answerVectors(p Obj, receipt []byte, erin *Key) {
	f, g := k.f, k.g
	ak := g.kr.X25519("answer-a-1", "answer")
	g.context("answer-a", Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(k.g1),
		"manifests": []string{B64(k.g1)}})
	id := p["request_id"].(string)
	rows := []byte(`{"rows":[{"node":"node-1","who":"pn1:00112233445566778899aabbccddeeff"}]}`)
	st := Obj{"v": 1, "typ": nsAnswer, "fleet": f.id, "request_id": id, "receipt": Digest(receipt), "log": "opn",
		"opening": 0, "answer_idx": 1, "answer": Digest(rows), "size": len(rows), "time": tNow - 200}
	signed := func(o Obj, keys ...*Key) []byte {
		b := Enc(o)
		sigs := make([][]byte, len(keys))
		for i, key := range keys {
			sigs[i] = SSHSig(key, nsAnswer, b, SigOpt{})
		}
		return Envelope(b, sigs...)
	}
	seal := func(seed, reqID string, frame []byte) []byte {
		return hpkeSeal(ak.Pub, "answer-"+seed, []byte("jumpcheck-answer-v1:"+f.id+":"+reqID), frame)
	}
	args := func(rcpt []byte) Obj { return Obj{"answer_key": ak.Name, "receipt": B64(rcpt)} }
	add := func(class, slug, desc string, in []byte, a Obj, code string, cases ...string) {
		g.add(&Vector{Object: "answer", Class: class, Slug: slug, Desc: desc, Context: "answer-a", Op: "open_answer",
			Input: in, Args: a, Reason: code, Cases: cases})
	}
	good := signed(st, f.opener)
	add("valid", "statement", "a sealed answer whose statement the fleet's opener signed", seal("1", id, answerFrame(good, rows, 0)), args(receipt), "", "Q4", "Q16")

	// A ctl-only read: the controller answers with an empty statement.
	cp := p.with("logs", set("ctl"), "request_id", hex.EncodeToString(sum("opener-read-ctl")[:16]))
	cpb := Enc(cp)
	ctlReceipt := Envelope(cpb, SSHSig(erin, nsReceipt, cpb, SigOpt{}))
	add("valid", "ctl-only-no-statement", "a read over the ctl log alone, answered without a statement",
		seal("2", cp["request_id"].(string), answerFrame(nil, rows, 0)), args(ctlReceipt), "", "Q4")

	add("invalid", "no-statement", "a read over node logs answered without a statement", seal("3", id, answerFrame(nil, rows, 0)), args(receipt), reason.AnswerInvalid, "Q4")
	nz := answerFrame(good, rows, 0)
	nz[len(nz)-1] = 1
	add("invalid", "padding-not-zero", "the last padding byte is 1", seal("4", id, nz), args(receipt), reason.AnswerInvalid, "Q4")
	add("invalid", "frame-not-bucket", "a frame of 2048 bytes where 1024 holds it", seal("5", id, answerFrame(good, rows, 2048)), args(receipt), reason.AnswerInvalid, "Q4")
	other := hex.EncodeToString(sum("opener-read-2")[:16])
	add("invalid", "sealed-for-other-request", "sealed under the info of another request id", seal("6", other, answerFrame(good, rows, 0)), args(receipt), reason.AnswerInvalid, "Q4")
	add("invalid", "signed-by-bundle-key", "a statement signed by the bundle key, which is no opener key",
		seal("7", id, answerFrame(signed(st, f.role["bundle"]), rows, 0)), args(receipt), reason.SigKeyUnknown, "Q4")
	add("invalid", "log-not-signer", "a statement naming opener opn-b, signed by opener opn's key",
		seal("8", id, answerFrame(signed(st.with("log", "opn-b"), f.opener), rows, 0)), args(receipt), reason.SigKeyBinding, "Q4")
	for i, c := range critCases() {
		add("invalid", c.slug, "a statement with "+c.desc, seal("crit-"+strconv.Itoa(i), id, answerFrame(signed(c.mod(st), f.opener), rows, 0)),
			args(receipt), c.code, "W3")
	}
	add("invalid", "two-signatures", "a statement with two signature entries",
		seal("9", id, answerFrame(signed(st, f.opener, f.opener), rows, 0)), args(receipt), reason.SizeExceeded, "Q4")
	add("invalid", "time-ahead", "a statement signed skew_s + 1 seconds in the future",
		seal("10", id, answerFrame(signed(st.with("time", tNow+skew+1), f.opener), rows, 0)), args(receipt), reason.NotYetValid, "Q4")
	add("invalid", "other-request-id", "a statement for another request id, sealed under this one",
		seal("11", id, answerFrame(signed(st.with("request_id", other), f.opener), rows, 0)), args(receipt), reason.ReceiptMismatch, "Q16")
	add("invalid", "other-receipt", "a statement over another receipt's digest",
		seal("12", id, answerFrame(signed(st.with("receipt", Digest([]byte("other receipt"))), f.opener), rows, 0)), args(receipt), reason.ReceiptMismatch, "Q16")
	add("invalid", "answer-digest", "a statement whose answer digest is not that of the answer bytes",
		seal("13", id, answerFrame(signed(st.with("answer", Digest([]byte("other rows"))), f.opener), rows, 0)), args(receipt), reason.AnswerMismatch, "Q4")
	add("invalid", "answer-size", "a statement whose size is one more than the answer's length",
		seal("14", id, answerFrame(signed(st.with("size", len(rows)+1), f.opener), rows, 0)), args(receipt), reason.AnswerMismatch, "Q4")
}
