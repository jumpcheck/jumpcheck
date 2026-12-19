package vecgen

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const nsReceipt = "jumpcheck-read-receipt-v1"

// receiptVectors: the read receipt of section 10.6, judged as the controller judges it (op read). The context
// carries the reader holders, the controller's open offers and the request ids already receipted in the ctl log.
func (g *Gen) receiptVectors() {
	t := g.newTicketKit()
	a := t.a
	erin := g.kr.Ed("reader-a-erin", "reader")
	frank := g.kr.SK("reader-a-frank", "reader", "ssh:")
	gina := g.kr.SK("reader-a-gina-web", "reader", "web:jumpcheck")
	stranger := g.kr.Ed("reader-unenrolled", "none")
	holder := func(principal, kind string, k *Key, enrolled, notAfter int64) string {
		p := Enc(Obj{"v": 1, "typ": nsHolder, "fleet": a.id, "principal": principal, "key_fp": k.FP(), "kind": kind,
			"serial": 1, "enrolled": enrolled, "not_after": notAfter})
		return B64(Envelope(p, SSHSig(a.role["enrolment"], nsHolder, p, SigOpt{})))
	}
	readers := set(holder("erin", "reader", erin, tNow-86400, tNow+180*86400),
		holder("frank", "reader", frank, tNow-86400, tNow+180*86400),
		holder("gina", "reader", gina, tNow-86400, tNow+180*86400),
		holder("henk", "reader", g.kr.Ed("reader-a-henk-expired", "reader"), tNow-200*86400, tNow-86400),
		holder("alice", "native", t.alice, tNow-86400, tNow+180*86400))
	henk := g.kr.Ed("reader-a-henk-expired", "reader")
	rid := func(n string) string { return hex.EncodeToString(sum("jumpcheck-test-request:" + n)[:16]) }
	q := Digest([]byte("query: node-1 0..41"))
	why := B64([]byte("incident INC-7"))
	// base is a receipt payload for an api read by reader of request id n, with a per-read answer key; offer is the
	// controller's side: the request id it issued and the reader's request (receipt first, nothing opened yet).
	base := func(n, reader string) Obj {
		return Obj{"v": 1, "typ": nsReceipt, "fleet": a.id, "request_id": rid(n), "reader": reader, "tier": "t1",
			"surface": "api", "query": q, "answer_key": B64(sum("answer-key:" + n)), "logs": set("node-1"), "from_idx": 0, "to_idx": 41,
			"nonce": B64(sum("nonce:" + n)[:16]), "time": tNow - 10}
	}
	offer := func(p Obj) Obj {
		o := Obj{}
		for _, k := range []string{"request_id", "reader", "tier", "surface", "query", "export_id", "logs", "from_idx", "to_idx", "reason"} {
			if x, ok := p[k]; ok {
				o[k] = x
			}
		}
		return o
	}
	t2 := base("t2", "erin").with("tier", "t2", "reason", why)
	cfg := base("config", "erin").with("surface", "config", "export_id", "siem-1")
	delete(cfg, "answer_key")
	delete(cfg, "to_idx")
	offers := []any{offer(base("api", "erin")), offer(t2), offer(cfg), offer(base("sk", "frank")),
		offer(base("bind", "frank")), offer(base("web", "gina")), offer(base("native", "alice")),
		offer(base("stranger", "erin")), offer(base("henk", "henk")), offer(base("seq", "erin")),
		offer(base("logged", "erin"))}
	for _, x := range []string{"old", "edge", "ahead"} {
		offers = append(offers, offer(base(x, "erin")))
	}
	g.context("receipt-a", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(t.g1),
		"manifests": []string{B64(t.g1)}, "readers": readers, "offers": offers, "receipted": []string{rid("logged")}})

	five := byte(0x05)
	env := func(p Obj, k *Key) []byte {
		o := SigOpt{}
		if k.Kind == KindSK {
			o = SigOpt{Flags: &five}
		}
		pb := Enc(p)
		return Envelope(pb, SSHSig(k, nsReceipt, pb, o))
	}
	add := func(class, slug, desc string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "receipt", Class: class, Slug: slug, Desc: desc, Context: "receipt-a", Op: "read",
			Input: in, Reason: code, Cases: cases})
	}
	add("valid", "t1", "a t1 api read receipt matching the offer", env(base("api", "erin"), erin), "", "Q16")
	add("valid", "t2-with-reason", "a t2 read with the reader's signed reason", env(t2, erin), "", "Q4")
	add("valid", "config-standing", "a standing config receipt: no answer key, no to_idx", env(cfg, erin), "", "Q5")
	add("valid", "sk-reader", "signed by an sk reader key (application ssh:)", env(base("sk", "frank"), frank), "", "Q16", "Z4")
	add("invalid", "t2-without-reason", "tier t2 without a reason", env(t2.with("reason", nil), erin), reason.ReadReasonMissing, "Q4")
	add("invalid", "config-without-export-id", "a config receipt without export_id", env(cfg.with("export_id", nil), erin), reason.FieldMissing, "Q5")
	add("invalid", "api-without-answer-key", "an api receipt without an answer key", env(base("api", "erin").with("answer_key", nil), erin), reason.FieldMissing, "Q16")
	add("invalid", "answer-key-short", "an answer key of 31 bytes", env(base("api", "erin").with("answer_key", B64(sum("k")[:31])), erin), reason.FieldInvalid, "Q16")
	add("invalid", "native-holder-key", "signed by a key registered as a native holder", env(base("native", "alice"), t.alice), reason.SigKeyUnknown, "Q16")
	add("invalid", "unenrolled-key", "signed by a key no holder registers", env(base("stranger", "erin"), stranger), reason.SigKeyUnknown, "Q16")
	add("invalid", "reader-expired", "signed by a reader whose holder is past not_after", env(base("henk", "henk"), henk), reason.SigKeyUnknown, "Q16")
	add("invalid", "other-readers-key", "frank's read signed with erin's reader key", env(base("bind", "frank"), erin), reason.SigKeyBinding, "Q16")
	add("invalid", "sk-application-not-ssh", "an sk reader key whose application does not start with ssh:", env(base("web", "gina"), gina), reason.SigAlgorithm, "Z4")
	two := func() []byte {
		pb := Enc(base("api", "erin"))
		return Envelope(pb, SSHSig(erin, nsReceipt, pb, SigOpt{}), SSHSig(erin, nsReceipt, pb, SigOpt{}))
	}()
	add("invalid", "two-signature-entries", "a receipt envelope with two signature entries", two, reason.SizeExceeded, "Q16")
	for _, c := range critCases() {
		add("invalid", c.slug, "a receipt with "+c.desc, env(c.mod(base("api", "erin")), erin), c.code, "W3")
	}
	add("invalid", "query-other", "a query digest other than the request's", env(base("api", "erin").with("query", Digest([]byte("other"))), erin), reason.ReceiptMismatch, "Q16")
	add("invalid", "scope-wider", "logs wider than the request", env(base("api", "erin").with("logs", set("ctl", "node-1")), erin), reason.ReceiptMismatch, "Q16")
	add("invalid", "tier-other", "tier t2 (with a reason) where the request was t1", env(base("api", "erin").with("tier", "t2", "reason", why), erin), reason.ReceiptMismatch, "Q16")
	add("invalid", "never-offered", "a request id the controller never issued", env(base("nope", "erin"), erin), reason.ReceiptReplay, "Q16")
	add("invalid", "already-receipted", "a request id the ctl log already has a receipt for", env(base("logged", "erin"), erin), reason.ReceiptReplay, "Q16")
	add("invalid", "time-300-plus-skew-old", "time 300 seconds plus skew_s before now", env(base("old", "erin").with("time", tNow-300-skew), erin), reason.Expired, "Q16")
	add("valid", "time-one-second-younger", "time 299 seconds plus skew_s before now", env(base("edge", "erin").with("time", tNow-299-skew), erin), "", "Q16")
	add("invalid", "time-ahead", "time ahead of now by skew_s + 1", env(base("ahead", "erin").with("time", tNow+skew+1), erin), reason.NotYetValid, "Q16")
	seqIn := env(base("seq", "erin"), erin)
	g.add(&Vector{Object: "receipt", Class: "sequence", Slug: "request-id-twice", Desc: "the same request id receipted twice",
		Context: "receipt-a", Cases: []string{"Q16"}, Steps: []Step{{Op: "read", Input: seqIn},
			{Op: "read", Input: env(base("seq", "erin").with("nonce", B64(sum("nonce:seq-2")[:16])), erin), Reason: reason.ReceiptReplay}}})
	// check_receipts (Q16): the reader's held receipts against a cosigned ctl head and the leaves it was handed.
	k := &leafKit{g: g, f: a, audit: g.kr.X25519("audit-a", "audit")}
	ek := epochKey("ctl", 1)
	inLog := env(base("held", "erin"), erin)
	oldP := base("old-held", "erin").with("time", tNow-3600-skew)
	oldHeld := env(oldP, erin)
	otherBytes := env(oldP.with("nonce", B64(sum("nonce:other")[:16])), erin)
	young := env(base("young", "erin"), erin)
	leafOf := func(idx int, p Obj, receipt []byte) []byte {
		return k.sealed("ctl", idx, 1, readRecord(p, erin).with("receipt", B64(receipt)), ek, nil, nil)
	}
	leaves := [][]byte{Enc(k.epochLeaf("ctl", 0, 1)), leafOf(1, base("held", "erin"), inLog), leafOf(2, oldP.with("nonce", B64(sum("nonce:other")[:16])), otherBytes)}
	hs := &hashStore{}
	for i, b := range leaves {
		x, err := tlog.StoredHashes(int64(i), b, hs)
		if err != nil {
			panic(err)
		}
		hs.h = append(hs.h, x...)
	}
	root, err := tlog.TreeHash(3, hs)
	if err != nil {
		panic(err)
	}
	name := a.origin + "/ctl"
	note := signNote(name+"\n3\n"+B64(root[:])+"\n", logSigner(name, a.ctlLog), cosigner{name: a.witn[0].Name + ".example", k: a.witn[0], t: tNow - 60})
	logged := func(idx int, badPath bool) Obj {
		pr, err := tlog.ProveRecord(3, int64(idx), hs)
		if err != nil {
			panic(err)
		}
		path := []string{}
		for _, h := range pr {
			path = append(path, B64(h[:]))
		}
		if badPath {
			path[0] = B64(sum("not a hash"))
		}
		salt := sum("jumpcheck-test-salt-v1:ctl:" + itoa(idx))[:16]
		lk, err := hkdf.Key(sha256.New, ek, salt, "jumpcheck-leaf-v1:"+a.id+":ctl:1:"+itoa(idx), 32)
		if err != nil {
			panic(err)
		}
		return Obj{"leaf": B64(leaves[idx]), "key": B64(lk), "index": idx, "path": path}
	}
	chk := func(class, slug, desc string, held []byte, lg []any, code string) {
		g.add(&Vector{Object: "receipt", Class: class, Slug: slug, Desc: desc, Context: "receipt-a", Op: "check_receipts",
			Input: held, Args: Obj{"checkpoint": B64(note), "logged": lg}, Reason: code, Cases: []string{"Q16"}})
	}
	both := []any{logged(1, false), logged(2, false)}
	chk("valid", "held-and-in-log", "a held receipt that a logged evidence_read carries byte for byte", inLog, both, "")
	chk("invalid", "held-not-in-log", "a held receipt older than the checkpoint interval plus skew, in no leaf", oldHeld, []any{logged(1, false)}, reason.ReceiptUnlogged)
	chk("valid", "held-young-not-in-log", "a held receipt younger than the checkpoint interval, not yet in the log", young, both, "")
	chk("invalid", "held-leaf-other-bytes", "the logged leaf carries the same read with other envelope bytes (another nonce)", oldHeld, both, reason.ReceiptUnlogged)
	chk("invalid", "held-proof-broken", "a handed leaf whose inclusion path does not reach the checkpoint", inLog, []any{logged(1, true)}, reason.InclusionInvalid)
}
