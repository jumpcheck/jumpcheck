package vecgen

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"strings"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Audit leaves (section 10). The derivations are written out here, not taken from formats/objects, so the library
// is checked against a second rendering of the text.

const typLeaf = "jumpcheck-leaf-v1"

type leafKit struct {
	g     *Gen
	f     *fleet
	audit *Key
	g1    []byte // genesis manifest payload
}

func sum(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func epochKey(log string, epoch int) []byte {
	return sum("jumpcheck-test-epoch-key-v1:" + log + ":" + itoa(epoch))
}

func mac(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func (k *leafKit) ekc(log string, epoch int, key []byte) []byte {
	return mac(key, "jumpcheck-epoch-kc-v1:"+k.f.id+":"+log+":"+itoa(epoch))
}

// epochLeaf is the first leaf of an epoch; node logs carry the clear state.
func (k *leafKit) epochLeaf(log string, idx, epoch int) Obj {
	o := Obj{"v": 1, "typ": typLeaf, "fleet": k.f.id, "log": log, "idx": idx, "epoch": epoch,
		"ekc": B64(k.ekc(log, epoch, epochKey(log, epoch))), "ekf": k.ekf(k.keyFile(log, epoch, log, epochKey(log, epoch)))}
	if log != "ctl" && !strings.HasPrefix(log, "bst-") { // ctl and bastion logs carry no state
		o["state"] = leafState()
	}
	return o
}

func leafState() Obj {
	return Obj{"bundle_serial": 7, "bundle_digest": Digest([]byte("bundle 7")), "manifest_serial": 1,
		"topology_serial": 1}
}

// sealed is a stored leaf carrying rec. mod changes the clear members before the ciphertext is made (so the AAD
// matches them); after changes them afterwards (so it does not).
func (k *leafKit) sealed(log string, idx, epoch int, rec Obj, ek []byte, mod, after func(Obj)) []byte {
	salt := sum("jumpcheck-test-salt-v1:" + log + ":" + itoa(idx))[:16]
	lk, err := hkdf.Key(sha256.New, ek, salt, "jumpcheck-leaf-v1:"+k.f.id+":"+log+":"+itoa(epoch)+":"+itoa(idx), 32)
	if err != nil {
		panic(err)
	}
	o := Obj{"v": 1, "typ": typLeaf, "fleet": k.f.id, "log": log, "idx": idx, "epoch": epoch, "salt": B64(salt),
		"kc": B64(mac(lk, "jumpcheck-leaf-kc-v1")), "ct": ""}
	if rec["kind"] == "bundle_apply" {
		o["state"] = leafState()
	}
	if mod != nil {
		mod(o)
	}
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], uint64(idx))
	b, _ := aes.NewCipher(lk)
	a, _ := cipher.NewGCM(b)
	o["ct"] = B64(a.Seal(nil, nonce, Enc(rec), Enc(o)))
	if after != nil {
		after(o)
	}
	return Enc(o)
}

// ekf is the epoch leaf's digest of its key file (J10).
func (k *leafKit) ekf(file []byte) string { h := sha256.Sum256(file); return B64(h[:]) }

// keyFile is the epoch key file of log/epoch, sealed to the audit key under the info of sealLog.
func (k *leafKit) keyFile(log string, epoch int, sealLog string, ek []byte) []byte {
	info := "jumpcheck-epoch-v1:" + k.f.id + ":" + sealLog + ":" + itoa(epoch)
	seal, n := hpkeSeal, 32
	if k.audit.Kind == KindXW {
		seal, n = hpkeSealHybrid, 1120
	}
	out := seal(k.audit.Pub, log+":"+itoa(epoch)+":"+sealLog, []byte(info), ek)
	return Enc(Obj{"v": 1, "typ": "jumpcheck-epoch-key-v1", "fleet": k.f.id, "log": log, "epoch": epoch,
		"enc": B64(out[:n]), "ct": B64(out[n:])})
}

// parseObj reads back a stored leaf the kit made (only to copy one member into another leaf).
func parseObj(b []byte) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		panic(err)
	}
	return m
}

func sid(n int) string { return B64(sum("jumpcheck-test-sid-v1:" + itoa(n))) }

func rec(kind string, kv ...any) Obj {
	return Obj{"v": 1, "kind": kind, "t": tNow - 300}.with(kv...)
}

func (g *Gen) leafVectors() {
	f := g.fleetA
	k := &leafKit{g: g, f: f, audit: g.kr.X25519("audit-"+f.name, "audit"), g1: Enc(f.manifest(1, "", tG1Issued, tG1After))}
	node, ctl := "node-1", "ctl"
	ek, ekc := epochKey(node, 1), epochKey(ctl, 1)
	ctx := func(name string, logs map[string][][]byte, files []Obj) {
		var ls []any
		for _, l := range []string{node, ctl} {
			if leaves, ok := logs[l]; ok {
				b := make([]string, len(leaves))
				for i, x := range leaves {
					b[i] = B64(x)
				}
				ls = append(ls, Obj{"log": l, "leaves": b})
			}
		}
		fs := make([]any, len(files))
		for i, x := range files {
			fs[i] = x
		}
		g.context(name, Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(k.g1),
			"manifests": []string{B64(k.g1)}, "logs": ls, "key_files": fs})
	}
	file := func(log string, epoch int, b []byte) Obj { return Obj{"log": log, "epoch": epoch, "file": B64(b)} }
	e0, c0 := Enc(k.epochLeaf(node, 0, 1)), Enc(k.epochLeaf(ctl, 0, 1))
	files := []Obj{file(node, 1, k.keyFile(node, 1, node, ek)), file(ctl, 1, k.keyFile(ctl, 1, ctl, ekc))}
	ctx("leaf-a", map[string][][]byte{node: {e0}, ctl: {c0}}, files)
	ctx("leaf-a-no-key-file", map[string][][]byte{node: {e0}, ctl: {c0}}, nil)
	ctx("leaf-a-empty", nil, files)
	other := k.keyFile(node, 1, "node-2", ek)
	ctx("leaf-a-wrap-other-log", nil, []Obj{file(node, 1, append([]byte{}, other...))})
	badEKC := k.keyFile(node, 1, node, epochKey("other", 1))
	ctx("leaf-a-ekc-mismatch", nil, []Obj{file(node, 1, badEKC)})

	held := Obj{"keystore": set(k.audit.Name)}
	add := func(class, slug, desc, c string, in []byte, args Obj, code string, cases ...string) {
		g.add(&Vector{Object: "leaf", Class: class, Slug: slug, Desc: desc, Context: c, Op: "append", Input: in,
			Args: args, Reason: code, Cases: cases})
	}
	n1 := func(r Obj) []byte { return k.sealed(node, 1, 1, r, ek, nil, nil) }
	c1 := func(r Obj) []byte { return k.sealed(ctl, 1, 1, r, ekc, nil, nil) }

	// Every kind this verifier opens, valid (auth_ok follows with the V2 checks).
	tid := strings.Repeat("ab", 16)
	kinds := []struct {
		slug string
		r    Obj
		ctl  bool
	}{
		{"ticket-use", rec("ticket_use", "sid", sid(1), "ticket_id", tid, "seg", 0, "holder_key_fp", f.approv[0].FP(),
			"scope", "control", "origin", "native", "ok", true, "approvers", set("approver-a1")), false},
		{"ticket-use-refused", rec("ticket_use", "sid", sid(1), "ticket_id", tid, "seg", 0, "holder_key_fp",
			f.approv[0].FP(), "scope", "control", "origin", "native", "ok", false, "reason", reason.TicketHolderMismatch,
			"approvers", set()), false},
		{"open-ok", rec("open_ok", "sid", sid(1), "ch", 0, "rule", "ssh-plc", "rule_kind", "ssh", "target", "10.0.3.10:22",
			"ticket_id", tid, "scope", "control", "origin", "native"), false},
		{"open-refused-raw-control-chars", rec("open_refused", "sid", sid(1), "reason", reason.RuleNoMatch,
			"target_raw", B64([]byte("10.0.3.10:22\x00\x1b[2J\r\n"))), false},
		{"close", rec("close", "sid", sid(1), "ch", 0, "reason", "client", "bytes_in", 1024, "bytes_out", 4096,
			"dur_ms", 61000), false},
		{"suppressed", rec("suppressed", "reason", reason.RuleNoMatch, "count", 40, "from", tNow-3600, "to", tNow), false},
		{"bundle-apply", rec("bundle_apply", "serial", 7, "digest", Digest([]byte("bundle 7")), "policy_hash",
			Digest([]byte("policy 7")), "manifest_serial", 1, "topology_serial", 1, "prev_serial", 6, "ok", true,
			"approval_seq", 3, "grant", Digest([]byte("grant 7")), "deny_hw", Digest([]byte("[]"))), false},
		{"break-glass", rec("break_glass", "sid", sid(2), "ca_fp", f.issuer.FP(), "serial", 9, "key_fp", f.approv[0].FP(),
			"rule", "ssh-plc", "after_s", 0), false},
		{"node-event", rec("node_event", "event", "start", "detail", Obj{"pid": 4242}), false},
		{"approval-deny", rec("approval", "ticket_id", tid, "seg", 0, "approver", "approver-a1", "type", "fido",
			"principal", "alice", "rule", "ssh-plc", "decision", "deny", "payload_digest", Digest([]byte("segment")),
			"reason_ref", "CHG-4411"), true},
		// appended: tests below index kinds by position
		{"open-ok-break-glass", rec("open_ok", "sid", sid(2), "ch", 0, "rule", "ssh-plc", "rule_kind", "ssh",
			"target", "10.0.3.10:22", "scope", "control", "origin", "native"), false}, // N7: no ticket
		{"close-break-glass-window", rec("close", "sid", sid(2), "ch", 0, "reason", "break_glass_window", "bytes_in", 10,
			"bytes_out", 20, "dur_ms", 1800000), false},
		// J12: the monitor and worker split
		{"close-worker-exit", rec("close", "sid", sid(1), "ch", 1, "reason", "worker_exit", "bytes_in", 10,
			"bytes_out", 20, "dur_ms", 5000), false},
		{"close-worker-reported", rec("close", "sid", sid(1), "ch", 2, "reason", "client", "bytes_in", 10,
			"bytes_out", 20, "dur_ms", 5000, "worker_reported", true), false},
		{"node-event-unclosed", rec("node_event", "event", "unclosed", "detail", Obj{"count": 3}), false},
	}
	for _, x := range kinds {
		in := n1(x.r)
		if x.ctl {
			in = c1(x.r)
		}
		add("valid", x.slug, "a "+x.r["kind"].(string)+" record, opened with the audit key", "leaf-a", in, held, "", "L5")
	}
	// J11: the same fleet with a hybrid audit key (MLKEM768-X25519). A key file sealed to it opens with its private
	// key; held under the X25519 key instead, the file is not one that key can open.
	kh := &leafKit{g: g, f: f, audit: g.kr.Hybrid("audit-"+f.name+"-pq", "audit")}
	kh.g1 = Enc(f.manifest(1, "", tG1Issued, tG1After).with("audit_key", B64(kh.audit.Pub), "audit_kem", KindXW))
	g.context("leaf-a-hybrid", Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(kh.g1),
		"manifests": []string{B64(kh.g1)}, "logs": []any{Obj{"log": node, "leaves": []string{B64(Enc(kh.epochLeaf(node, 0, 1)))}}},
		"key_files": []any{file(node, 1, kh.keyFile(node, 1, node, ek))}})
	g.context("leaf-a-hybrid-empty", Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(kh.g1),
		"manifests": []string{B64(kh.g1)}, "logs": []any{}, "key_files": []any{file(node, 1, kh.keyFile(node, 1, node, ek))}})
	openOK := kinds[2].r
	g.add(&Vector{Object: "leaf", Class: "valid", Slug: "hybrid-audit-key", Context: "leaf-a-hybrid", Op: "append",
		Desc:  "an open_ok record whose epoch key is sealed to a hybrid MLKEM768-X25519 audit key (J11), opened with it",
		Input: kh.sealed(node, 1, 1, openOK, ek, nil, nil), Args: Obj{"keystore": set(kh.audit.Name)}, Cases: []string{"L5"}})
	g.add(&Vector{Object: "leaf", Class: "invalid", Slug: "hybrid-key-file-x25519-key", Context: "leaf-a-hybrid-empty",
		Op: "append", Desc: "a hybrid fleet's epoch leaf, its key file held with an X25519 audit key: enc is the wrong size", Input: Enc(kh.epochLeaf(node, 0, 1)), Args: held,
		Reason: reason.LeafInvalid, Cases: []string{"L5"}})
	g.question("J11: the audit KEM is the manifest's `audit_kem` (absent: x25519). A key file's `enc` is that KEM's " +
		"encapsulation, 32 bytes for x25519 and 1120 for mlkem768x25519; a key file of the other size is leaf_invalid.")

	seg := Enc(Obj{"v": 1, "typ": nsTicket, "fleet": f.id, "ticket_id": tid, "seg": 0, "segs": 1})
	five := byte(0x05)
	approve := func(payload []byte, sig []byte) Obj {
		return rec("approval", "ticket_id", tid, "seg", 0, "approver", "approver-a1", "type", "fido", "principal",
			"alice", "rule", "ssh-plc", "decision", "approve", "payload_digest", Digest(seg), "payload", B64(payload),
			"sig", Obj{"t": "sshsig", "sig": B64(sig)})
	}
	good := SSHSig(f.approv[0], nsTicket, seg, SigOpt{Flags: &five})
	add("valid", "approval-approve", "an approve with the segment and the approver's signature (self-proving)", "leaf-a",
		c1(approve(seg, good)), held, "", "J1")
	add("invalid", "approval-sig-not-over-payload", "an approve whose signature covers another payload", "leaf-a",
		c1(approve(seg, SSHSig(f.approv[0], nsTicket, []byte("other"), SigOpt{Flags: &five}))), held,
		reason.LeafEvidenceInvalid, "J1")
	add("invalid", "approval-digest-mismatch", "an approve whose payload_digest is not the payload's digest", "leaf-a",
		c1(approve([]byte("other"), good)), held, reason.LeafEvidenceInvalid, "J1")
	add("invalid", "approval-deny-with-sig", "a deny that carries a payload and signature", "leaf-a",
		c1(approve(seg, good).with("decision", "deny")), held, reason.LeafInvalid, "J1")
	add("invalid", "record-in-wrong-log", "an approval record in a node log", "leaf-a", n1(approve(seg, good)), held,
		reason.LeafInvalid, "L5")

	// Stored-leaf checks, with and without the audit key.
	tu := kinds[0].r
	add("valid", "no-keystore", "a sealed leaf checked without the audit key: stored checks only", "leaf-a", n1(tu), nil, "", "L5")
	add("valid", "epoch-key-file-deleted-proofs-ok", "audit key held, epoch key file deleted: the leaf stays valid, closed", "leaf-a-no-key-file", n1(tu), held, "", "D1")
	add("valid", "epoch-leaf", "the first leaf of a log: an epoch leaf with state", "leaf-a-empty", e0, held, "", "D1")
	add("valid", "epoch-leaf-ctl", "the first leaf of the ctl log: an epoch leaf without state", "leaf-a-empty", c0, held, "", "D1")
	add("invalid", "idx-ne-position", "a leaf whose idx repeats the previous position", "leaf-a",
		k.sealed(node, 0, 1, tu, ek, nil, nil), held, reason.LeafInvalid, "SF-33")
	add("invalid", "index-missing", "a leaf at idx 2 where the log holds one leaf", "leaf-a",
		k.sealed(node, 2, 1, tu, ek, nil, nil), held, reason.LeafMissing, "L9")
	add("invalid", "salt-missing", "a sealed leaf without salt", "leaf-a", k.sealed(node, 1, 1, tu, ek, nil, func(o Obj) { delete(o, "salt") }), nil, reason.LeafInvalid, "SF-15")
	add("invalid", "wrong-kc", "a key commitment that does not match the leaf key", "leaf-a",
		k.sealed(node, 1, 1, tu, ek, nil, func(o Obj) { o["kc"] = B64(sum("other kc")) }), held, reason.LeafInvalid, "L5")
	add("invalid", "ct-tampered", "one byte of the ciphertext flipped (the GCM tag fails)", "leaf-a",
		k.sealed(node, 1, 1, tu, ek, nil, func(o Obj) {
			ct := []byte(o["ct"].(string))
			if ct[0] == 'A' {
				ct[0] = 'B'
			} else {
				ct[0] = 'A'
			}
			o["ct"] = string(ct)
		}), held, reason.LeafInvalid, "L5")
	add("invalid", "ct-of-other-index", "the ciphertext of the leaf at idx 2 placed in the leaf at idx 1", "leaf-a",
		k.sealed(node, 1, 1, tu, ek, nil, func(o Obj) {
			var other map[string]any = parseObj(k.sealed(node, 2, 1, tu, ek, nil, nil))
			o["ct"] = other["ct"]
		}), held, reason.LeafInvalid, "L5")
	// These two carry the digest of the bad file (a node signing what it sealed wrongly), so they reach the HPKE
	// and ekc checks; the digest check has its own vectors below.
	add("invalid", "ekc-mismatch", "a key file whose epoch key does not match the epoch leaf's ekc", "leaf-a-ekc-mismatch", Enc(k.epochLeaf(node, 0, 1).with("ekf", k.ekf(badEKC))), held, reason.LeafInvalid, "D1")
	add("invalid", "wrap-other-log", "a key file sealed for node-2, relabelled as node-1's", "leaf-a-wrap-other-log", Enc(k.epochLeaf(node, 0, 1).with("ekf", k.ekf(other))), held, reason.LeafInvalid, "D1")
	// J10 (red team 2026-12-12 R7): the epoch leaf names its key file, so a substituted file is refused with or
	// without the audit key.
	noEKF := k.epochLeaf(node, 0, 1)
	delete(noEKF, "ekf")
	add("invalid", "epoch-without-ekf", "an epoch leaf without ekf", "leaf-a-empty", Enc(noEKF), nil, reason.LeafInvalid, "D1")
	add("invalid", "ekf-mismatch", "a well-formed key file that is not the one the epoch leaf names", "leaf-a-empty", Enc(k.epochLeaf(node, 0, 1).with("ekf", B64(sum("another key file")))), held, reason.LeafInvalid, "D1")
	add("invalid", "ekf-mismatch-no-audit-key", "the same, checked without the audit key (as the controller does at upload)", "leaf-a-empty", Enc(k.epochLeaf(node, 0, 1).with("ekf", B64(sum("another key file")))), nil, reason.LeafInvalid, "D1")
	add("invalid", "bundle-apply-contradicts-state", "a bundle_apply record whose serial differs from the clear state", "leaf-a",
		n1(kinds[6].r.with("serial", 8)), held, reason.LeafInvalid, "SF-17")
	add("invalid", "state-on-other-kind", "a ticket_use leaf that carries a clear state", "leaf-a",
		k.sealed(node, 1, 1, tu, ek, func(o Obj) { o["state"] = leafState() }, nil), held, reason.LeafInvalid, "SF-17")
	add("invalid", "epoch-reused", "a second epoch leaf with the same epoch number", "leaf-a",
		Enc(k.epochLeaf(node, 1, 1)), held, reason.LeafInvalid, "D1")
	add("invalid", "no-epoch-leaf", "a sealed leaf in a log without an epoch leaf", "leaf-a-empty",
		k.sealed(node, 0, 1, tu, ek, nil, nil), nil, reason.LeafInvalid, "D1")
	add("invalid", "wrong-fleet", "a leaf of fleet b", "leaf-a", Enc(k.epochLeaf(node, 1, 2).with("fleet", g.fleetB.id)), nil, reason.WrongFleet, "W2")
	big := strings.Repeat("x", 24577-len(Enc(rec("node_event", "event", "start", "detail", Obj{"a": ""}))))
	add("invalid", "record-24577-bytes", "a record of 24577 bytes (refused by the ct cap, which is the record cap plus the 16-byte tag)", "leaf-a",
		n1(rec("node_event", "event", "start", "detail", Obj{"a": big})), held, reason.SizeExceeded, "L5")

	// Known answer (generator reading 45).
	kr := rec("node_event", "event", "start", "detail", Obj{"pid": 1})
	g.add(&Vector{Object: "leaf", Class: "produce", Slug: "known-answer", Desc: "fixed epoch key, salt and record give exact kc and ct",
		Op: "produce", Input: Enc(kr), Output: n1(kr), Cases: []string{"L5"},
		Args: Obj{"epoch_key": B64(ek), "salt": B64(sum("jumpcheck-test-salt-v1:" + node + ":1")[:16]), "log": node,
			"idx": 1, "epoch": 1, "fleet": f.id}})

	g.gap("leaf", "check_receipts against held receipts (jumpcheck-verify receipts, Q16)")
	k.proofVectors(e0, ek, tu)
	k.authVectors(e0, c0, files)
	k.readVectors(e0, c0, files)
	k.openerVectors(e0, c0, files)
	k.bastionVectors()
	k.warpgateVectors()
	k.teleportVectors()
}

type hashStore struct{ h []tlog.Hash }

func (s *hashStore) ReadHashes(idx []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(idx))
	for i, x := range idx {
		out[i] = s.h[x]
	}
	return out, nil
}

// proofVectors: inclusion proofs computed with golang.org/x/mod/sumdb/tlog (generator reading 42).
func (k *leafKit) proofVectors(e0, ek []byte, r Obj) {
	leaves := [][]byte{e0}
	for i := 1; i < 7; i++ {
		leaves = append(leaves, k.sealed("node-1", i, 1, r.with("ch", i), ek, nil, nil))
	}
	s := &hashStore{}
	for i, l := range leaves {
		hs, err := tlog.StoredHashes(int64(i), l, s)
		if err != nil {
			panic(err)
		}
		s.h = append(s.h, hs...)
	}
	proof := func(index, size int) Obj {
		root, err := tlog.TreeHash(int64(size), s)
		if err != nil {
			panic(err)
		}
		path := []string{}
		if index < size {
			p, err := tlog.ProveRecord(int64(size), int64(index), s)
			if err != nil {
				panic(err)
			}
			for _, h := range p {
				path = append(path, B64(h[:]))
			}
		}
		lh := tlog.RecordHash(leaves[index])
		return Obj{"index": index, "size": size, "path": path, "root": B64(root[:]), "leaf_hash": B64(lh[:])}
	}
	add := func(class, slug, desc string, in []byte, p Obj, code string, cases ...string) {
		k.g.add(&Vector{Object: "leaf", Class: class, Slug: slug, Desc: desc, Context: "leaf-a", Op: "verify",
			Input: in, Args: Obj{"proof": p}, Reason: code, Cases: cases})
	}
	add("valid", "inclusion", "leaf 3 of a log of 7, with its inclusion proof", leaves[3], proof(3, 7), "", "V4")
	add("valid", "inclusion-last", "the last leaf of a log of 7", leaves[6], proof(6, 7), "", "V4")
	add("valid", "inclusion-size-1", "the only leaf of a log of 1: empty path, head = leaf hash", leaves[0], proof(0, 1), "", "V4")
	flipped := append([]byte{}, leaves[3]...)
	flipped[len(flipped)-3] ^= 0x01
	add("invalid", "one-byte-flipped", "one byte of the stored leaf flipped", flipped, proof(3, 7), reason.LeafHashMismatch, "O4")
	p := proof(3, 7)
	add("invalid", "index-at-size", "index 7 in a log of 7", leaves[3], p.with("index", 7), reason.InclusionInvalid, "V4")
	add("invalid", "size-0", "a proof against a log of size 0", leaves[3], p.with("index", 0, "size", 0), reason.InclusionInvalid, "V4")
	add("invalid", "extra-proof-node", "the proof with one node too many", leaves[3],
		p.with("path", append(append([]string{}, p["path"].([]string)...), B64(sum("extra")))), reason.InclusionInvalid, "V4")
	add("invalid", "proof-node-changed", "one node of the proof replaced", leaves[3],
		p.with("path", append([]string{B64(sum("other"))}, p["path"].([]string)[1:]...)), reason.InclusionInvalid, "V4")
	add("invalid", "wrong-index", "the proof of leaf 3 presented as leaf 2's", leaves[3], p.with("index", 2), reason.InclusionInvalid, "V4")
}

// authLeaf is the ticket kit's valid authentication on node-1: its context, certificate and user signature.
type authLeaf struct {
	ctx   Obj
	node  node
	cert  []byte
	args  Obj
	user  *Key
	ca    *Key
	sid   []byte
	other func(sid []byte) []byte // the user's signature over another session id
}

// hostSig is an SSH signature blob by the host key over the session id.
// hostSigSID is the pre-N10 host_sig: an SSH signature over the session id alone (now refused).
func hostSigSID(k *Key, data []byte) []byte {
	return sshString(sshString(nil, []byte(KindEd)), ed25519.Sign(k.Priv, data))
}

// nsAuthOK is the namespace of an auth_ok record's host_sig (N10, decision 2026-12-07).
const nsAuthOK = "jumpcheck-auth-ok-v1"

// signAuthOK sets host_sig: the host key's SSHSIG over the record without host_sig.
func signAuthOK(r Obj, k *Key) Obj {
	o := Obj{}
	for n, v := range r {
		if n != "host_sig" {
			o[n] = v
		}
	}
	return r.with("host_sig", B64(SSHSig(k, nsAuthOK, Enc(o), SigOpt{})))
}

// authVectors: auth_ok and the V2 checks, against the ticket context of node-1 plus its logs.
func (k *leafKit) authVectors(e0, c0 []byte, files []Obj) {
	al := k.g.authLeaf
	c := al.ctx.clone()
	c["logs"] = []any{Obj{"log": "node-1", "leaves": []string{B64(e0)}}, Obj{"log": "ctl", "leaves": []string{B64(c0)}}}
	fs := make([]any, len(files))
	for i, x := range files {
		fs[i] = x
	}
	c["key_files"] = fs
	ek := epochKey("node-1", 1)
	base := rec("auth_ok", "t", tNow, "sid", B64(al.sid), "user_raw", B64([]byte("alice")),
		"alg", "ssh-ed25519-cert-v01@openssh.com", "cert", B64(al.cert), "user_sig", al.args["user_sig"],
		"host_key", B64(al.node.host.Blob()),
		"key_fp", al.user.FP(), "ca_fp", al.ca.FP(), "serial", 1001, "principal", "alice", "pred", "client",
		"src", "10.30.0.5")
	signed := func(r Obj) Obj { return signAuthOK(r, al.node.host) }
	base = signed(base)
	ok := k.sealed("node-1", 1, 1, base, ek, nil, nil)
	c2 := c.clone()
	c2["logs"] = []any{Obj{"log": "node-1", "leaves": []string{B64(e0), B64(ok)}}, Obj{"log": "ctl", "leaves": []string{B64(c0)}}}
	k.g.context("leaf-a-node", c)
	k.g.context("leaf-a-node-after-auth", c2)
	held := Obj{"keystore": set(k.audit.Name)}
	add := func(class, slug, desc, ctx string, r Obj, idx int, code string, cases ...string) {
		k.g.add(&Vector{Object: "leaf", Class: class, Slug: slug, Desc: desc, Context: ctx, Op: "append",
			Input: k.sealed("node-1", idx, 1, r, ek, nil, nil), Args: held, Reason: code, Cases: cases})
	}
	bad := reason.LeafEvidenceInvalid
	other := k.g.kr.Ed("host-a-stranger", "host")
	add("valid", "auth-ok", "an auth_ok whose certificate, ticket, user and host signatures all verify again", "leaf-a-node", base, 1, "", "V2")
	add("invalid", "auth-ok-user-sig-fabricated", "a user signature over another session id", "leaf-a-node",
		base.with("user_sig", B64(al.other(sum("other session")))), 1, bad, "V2")
	add("invalid", "auth-ok-host-key-not-pinned", "a host key the topology does not pin for node-1, signature valid", "leaf-a-node",
		signAuthOK(base.with("host_key", B64(other.Blob())), other), 1, bad, "V2")
	add("invalid", "auth-ok-host-sig-other-record", "the pinned host key's signature over the record with another src",
		"leaf-a-node", base.with("host_sig", signAuthOK(base.with("src", "10.30.0.6"), al.node.host)["host_sig"]), 1, bad,
		"V2", "N10")
	add("invalid", "auth-ok-host-sig-over-sid", "the pre-N10 host_sig: the host key's signature over the session id "+
		"alone, which every client receives in the key exchange", "leaf-a-node",
		base.with("host_sig", B64(hostSigSID(al.node.host, al.sid))), 1, bad, "V2", "N10")
	add("invalid", "auth-ok-host-sig-namespace", "the host key's SSHSIG over the record in another namespace",
		"leaf-a-node", base.with("host_sig", B64(SSHSig(al.node.host, nsTicket, func() []byte {
			o := Obj{}
			for n, v := range base {
				if n != "host_sig" {
					o[n] = v
				}
			}
			return Enc(o)
		}(), SigOpt{}))), 1, bad, "V2", "N10")
	add("invalid", "auth-ok-key-fp-differs", "key_fp names another key than the certificate's", "leaf-a-node",
		signed(base.with("key_fp", al.ca.FP())), 1, bad, "V2")
	add("invalid", "auth-ok-principal-differs", "principal differs from the certificate's", "leaf-a-node",
		signed(base.with("principal", "bob")), 1, bad, "V2")
	add("invalid", "auth-ok-cert-expired-at-t", "the record's time is after the certificate's validity", "leaf-a-node",
		signed(base.with("t", tT0+3600+skew+1)), 1, bad, "V2")
	add("valid", "auth-ok-kex-pq", "an auth_ok naming the post-quantum hybrid key exchange it was keyed with (H12)",
		"leaf-a-node", signed(base.with("kex", "mlkem768x25519-sha256")), 1, "", "V2", "H12")
	add("invalid", "auth-ok-kex-unknown", "an auth_ok naming a key exchange no node offers (H12)", "leaf-a-node",
		signed(base.with("kex", "diffie-hellman-group14-sha1")), 1, reason.LeafInvalid, "H12")
	add("valid", "auth-ok-worker-reported", "an auth_ok whose kex a worker process reported, not the monitor (J12)",
		"leaf-a-node", signed(base.with("kex", "mlkem768x25519-sha256").with("worker_reported", set("kex"))), 1, "", "P5")
	add("invalid", "auth-ok-worker-reported-other", "worker_reported naming a member a worker never reports (J12)",
		"leaf-a-node", signed(base.with("worker_reported", set("principal"))), 1, reason.LeafInvalid, "P5")
	add("invalid", "auth-ok-worker-reported-empty", "worker_reported as an empty set (J12: absent instead)",
		"leaf-a-node", signed(base.with("worker_reported", set())), 1, reason.LeafInvalid, "P5")
	front := func(r Obj) Obj {
		o := Obj{}
		for k, v := range r {
			if k != "src" {
				o[k] = v
			}
		}
		return o.with("via", "front").with("front", "front-a").with("src_claimed", "81.82.83.84")
	}
	add("valid", "auth-ok-via-front",
		"an auth_ok of a login on a front listener: via, front and src_claimed, no src (H15)", "leaf-a-node",
		signed(front(base)), 1, "", "V2", "H15")
	add("invalid", "auth-ok-via-front-with-src",
		"a front arrival that also names a src, which would carry authority (H15)", "leaf-a-node",
		signed(front(base).with("src", "10.30.0.5")), 1, bad, "V2", "H15")
	add("invalid", "auth-ok-sid-duplicate", "a second auth_ok with the same sid in one log", "leaf-a-node-after-auth", base, 2, bad, "SF-3")
	add("invalid", "auth-ok-cert-16385-bytes", "a cert member of 16385 bytes", "leaf-a-node",
		base.with("cert", B64(make([]byte, 16385))), 1, reason.SizeExceeded, "L5")
	k.g.gap("leaf", "auth_ok sid duplicate across two node logs (needs a second node's context)",
		"leaf-valid-user-raw-nonascii (a user name the certificate maps)", "leaf-valid-auth-ok-sk-user-sig")
}
