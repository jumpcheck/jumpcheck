package vecgen

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Export records (SPEC-formats 14, mapping table 1 of section 14.1). The mapping is written out here from the table,
// not taken from formats/objects, so MapLeaf is checked against a second rendering of the text.

const typExport = "jumpcheck-export-v1"

// exportLeaf is one held leaf the vectors export.
type exportLeaf struct {
	log    string
	idx    int
	rec    Obj
	stored []byte
	key    []byte
}

// exportOpts varies one record away from the table, for the refusal vectors.
type exportOpts struct {
	tier       string
	noKey      bool
	key        []byte // a leaf key other than the leaf's own
	size       int    // checkpoint size; 0: the held log's size
	root       []byte // checkpoint root; nil: the root at size
	index      int    // leaf_index; -1: the leaf's own
	ext        func(Obj)
	rec        func(Obj)
	bundleDig  string // "-" drops it
	clearOnT1  bool   // t1 with clear person values
	pseudoOnT2 bool   // t2 with a pseudonym session id
}

type exportKit struct {
	k      *leafKit
	logs   map[string][][]byte
	salt   []byte // the reader's salt at t1
	bdig   string // bundle_digest of node-1's state
	tidRaw string
}

func (x *exportKit) leafKey(log string, idx int, ek []byte) []byte {
	salt := sum("jumpcheck-test-salt-v1:" + log + ":" + itoa(idx))[:16]
	lk, err := hkdf.Key(sha256.New, ek, salt, "jumpcheck-leaf-v1:"+x.k.f.id+":"+log+":1:"+itoa(idx), 32)
	if err != nil {
		panic(err)
	}
	return lk
}

func rootOf(leaves [][]byte) []byte {
	s := &hashStore{}
	for i, l := range leaves {
		hs, err := tlog.StoredHashes(int64(i), l, s)
		if err != nil {
			panic(err)
		}
		s.h = append(s.h, hs...)
	}
	r, err := tlog.TreeHash(int64(len(leaves)), s)
	if err != nil {
		panic(err)
	}
	return r[:]
}

func (x *exportKit) pseudo(prefix, v string) string {
	return prefix + hex.EncodeToString(mac(x.salt, v)[:16])
}

func (x *exportKit) tidHash(tid string) string {
	h := sha256.Sum256([]byte("jumpcheck-tid-v1:" + x.k.f.id + ":" + tid))
	return "sha256:" + hex.EncodeToString(h[:])
}

// record maps one leaf with table 1.
func (x *exportKit) record(l exportLeaf, o exportOpts) []byte {
	t1 := o.tier == "t1"
	person := func(p string) string {
		if t1 && !o.clearOnT1 {
			return x.pseudo("pn1:", p)
		}
		return p
	}
	key := func(fp string) string {
		if t1 {
			return x.pseudo("kn1:", fp)
		}
		return fp
	}
	ticket := func(tid string) string {
		if t1 {
			return x.pseudo("tn1:", x.tidHash(tid))
		}
		return x.tidHash(tid)
	}
	session := func(sid string) string {
		if t1 || o.pseudoOnT2 {
			return x.pseudo("sn1:", "sid:"+l.log+":"+sid)
		}
		return sid
	}
	r := l.rec
	s := func(n string) string { return r[n].(string) }
	ctx, raw := Obj{}, Obj{}
	out := Obj{}
	class, category, activity, severity := 0, 0, 1, 1
	failed := false
	switch r["kind"] {
	case "open_ok":
		class, category = 4014, 4
		out["session"] = Obj{"uid": session(s("sid"))}
		out["connection_info"] = Obj{"uid": itoa(r["ch"].(int))}
		host, port, _ := strings.Cut(s("target"), ":")
		out["dst_endpoint"] = Obj{"ip": host, "port": atoi(port)}
		out["tunnel_type_id"], out["tunnel_type"] = 99, "SSH direct-tcpip"
		for _, n := range []string{"rule", "rule_kind", "scope", "origin"} {
			ctx[n] = r[n]
		}
		ctx["tid_hash"] = ticket(s("ticket_id"))
	case "close":
		class, category, activity = 4014, 4, 2
		out["session"] = Obj{"uid": session(s("sid"))}
		out["connection_info"] = Obj{"uid": itoa(r["ch"].(int))}
		out["traffic"] = Obj{"bytes_in": r["bytes_in"], "bytes_out": r["bytes_out"]}
		out["duration"] = r["dur_ms"]
		out["status_detail"] = r["reason"]
	case "break_glass":
		class, category, severity = 2004, 2, 4
		out["finding_info"] = Obj{"uid": l.log + ":" + itoa(l.idx), "title": "break-glass session"}
		ctx["sid"] = session(s("sid"))
		ctx["key_fp"] = key(s("key_fp"))
		ctx["rule"], ctx["after_s"] = r["rule"], r["after_s"]
		if !t1 {
			ctx["ca_fp"], ctx["serial"] = r["ca_fp"], r["serial"]
		}
	case "approval":
		class, category = 999*100000+3*1000+1, 3
		if r["decision"] == "deny" {
			activity = 2
		}
		out["actor"] = Obj{"user": Obj{"uid": person(s("approver"))}}
		out["user"] = Obj{"name": person(s("principal"))}
		ctx["tid_hash"] = ticket(s("ticket_id"))
		ctx["type"], ctx["seg"], ctx["rule"] = r["type"], r["seg"], r["rule"]
		if !t1 {
			ctx["payload_digest"] = r["payload_digest"]
		}
	case "auth_ok":
		class, category = 3002, 3
		out["session"] = Obj{"uid": session(s("sid"))}
		out["user"] = Obj{"name": person(s("principal")), "credential_uid": key(s("key_fp"))}
		out["is_remote"] = true
		out["auth_protocol_id"], out["auth_protocol"] = 99, "SSH certificate"
		copyIf(ctx, r, "alg", "kex", "pred", "via", "front", "pred_node")
		if !t1 {
			out["certificate"] = Obj{"serial_number": itoa(r["serial"].(int))}
			if src, ok := r["src"]; ok {
				out["src_endpoint"] = Obj{"ip": src}
			}
			ctx["ca_fp"] = r["ca_fp"]
			copyIf(raw, r, "user_raw", "client_version", "src_claimed", "hop")
		}
	case "ticket_use":
		class, category = 3003, 3
		if r["ok"] == false {
			severity, failed = 2, true
		}
		out["session"] = Obj{"uid": session(s("sid"))}
		out["user"] = Obj{"credential_uid": key(s("holder_key_fp"))}
		out["privileges"] = []any{r["scope"]}
		ctx["tid_hash"] = ticket(s("ticket_id"))
		ctx["seg"], ctx["origin"] = r["seg"], r["origin"]
		ap := []any{}
		for _, a := range r["approvers"].([]string) {
			ap = append(ap, person(a))
		}
		ctx["approvers"] = ap
	case "open_refused":
		class, category, severity, failed = 4014, 4, 2, true
		out["session"] = Obj{"uid": session(s("sid"))}
		copyIf(ctx, r, "rule")
		if !t1 {
			raw["target_raw"] = r["target_raw"]
		}
	case "suppressed":
		class, category, severity = 99901003, 1, 2
		out["count"] = r["count"]
		out["start_time"], out["end_time"] = r["from"].(int)*1000, r["to"].(int)*1000
		if sid, ok := r["sid"]; ok {
			out["session"] = Obj{"uid": session(sid.(string))}
		}
	case "bundle_apply":
		class, category = 99901001, 1
		if r["ok"] == false {
			severity, failed = 2, true
		}
		copyIf(ctx, r, "serial", "digest", "policy_hash", "manifest_serial", "topology_serial", "prev_serial",
			"approval_seq", "grant", "deny_hw")
	case "node_event":
		class, category = 99901002, 1
		activity = map[string]int{"start": 1, "clock_regress": 2, "time_reset": 3, "listen_retry": 4, "audit_low": 5,
			"epoch": 6}[s("event")]
		ctx["detail"] = r["detail"]
	case "evidence_read":
		class, category = 99906001, 6
		out["actor"] = Obj{"user": Obj{"name": person(s("principal"))}}
		copyIf(ctx, r, "tier", "surface", "logs", "from_idx", "to_idx", "request_id", "export_id")
		if !t1 {
			ctx["query_hash"] = r["query_hash"]
			raw["reader"] = r["reader"]
		}
	case "export":
		class, category = 99906002, 6
		copyIf(ctx, r, "export_id", "sink", "format", "logs", "from_idx", "to_idx", "records", "digest", "config_request")
	case "opening", "answer":
		class, category = 99906003, 6
		if r["kind"] == "answer" {
			activity = 2
		}
		copyIf(ctx, r, "purpose", "request_id", "receipt", "ctl_idx", "logs", "from_idx", "to_idx", "opening", "answer",
			"size", "leaves")
	default:
		panic("export vectors: no mapping for " + s("kind"))
	}
	out["class_uid"], out["category_uid"], out["activity_id"], out["severity_id"] = class, category, activity, severity
	out["type_uid"] = class*100 + activity
	out["time"] = r["t"].(int) * 1000
	out["status_id"] = 1
	if failed {
		out["status_id"] = 2
	}
	if rs, ok := r["reason"]; ok && r["kind"] != "close" && r["kind"] != "evidence_read" {
		out["status_code"] = rs
	}
	if len(raw) > 0 {
		out["jumpcheck_raw"] = raw
	}
	out["metadata"] = Obj{"version": "1.10.0", "uid": l.log + ":" + itoa(l.idx),
		"product":    Obj{"name": "Jumpcheck", "version": "0.1.0"},
		"extensions": []any{Obj{"name": "jumpcheck", "uid": "999", "version": "1.0.0"}}}
	nodeLog := l.log != "ctl" && !strings.HasPrefix(l.log, "opn")
	if nodeLog {
		out["device"] = Obj{"uid": l.log}
	}
	if len(ctx) > 0 {
		out["jumpcheck_ctx"] = ctx
	}
	held := x.logs[l.log]
	size := o.size
	if size == 0 {
		size = len(held)
	}
	root := o.root
	if root == nil {
		root = rootOf(held[:min(size, len(held))])
	}
	idx := l.idx
	if o.index >= 0 {
		idx = o.index
	}
	ext := Obj{"v": 1, "typ": typExport, "fleet": x.k.f.id, "log": l.log, "leaf_index": idx,
		"leaf_hash":  B64(func() []byte { h := tlog.RecordHash(l.stored); return h[:] }()),
		"checkpoint": Obj{"size": size, "root": B64(root)}, "map": 1, "tier": o.tier}
	if nodeLog && o.bundleDig != "-" {
		ext["bundle_digest"] = x.bdig
		if o.bundleDig != "" {
			ext["bundle_digest"] = o.bundleDig
		}
	}
	if t, ok := ctx["tid_hash"]; ok {
		ext["tid_hash"] = t
	}
	if !t1 && !o.noKey && l.key != nil {
		ext["leaf_key"] = B64(l.key)
		if o.key != nil {
			ext["leaf_key"] = B64(o.key)
		}
	}
	if o.ext != nil {
		o.ext(ext)
	}
	if r["kind"] == "break_glass" {
		out["jumpcheck_evidence"] = []any{ext}
	} else {
		out["jumpcheck"] = ext
	}
	if o.rec != nil {
		o.rec(out)
	}
	return Enc(out)
}

func copyIf(dst, src Obj, names ...string) {
	for _, n := range names {
		if v, ok := src[n]; ok {
			dst[n] = v
		}
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func (g *Gen) exportVectors() {
	f := g.fleetA
	k := &leafKit{g: g, f: f, audit: g.kr.X25519("audit-"+f.name, "audit"), g1: Enc(f.manifest(1, "", tG1Issued, tG1After))}
	node, ctl := "node-1", "ctl"
	ek, ekc := epochKey(node, 1), epochKey(ctl, 1)
	tid := strings.Repeat("ab", 16)
	al := g.authLeaf
	x := &exportKit{k: k, logs: map[string][][]byte{}, salt: sum("jumpcheck-test-reader-salt-v1"),
		bdig: leafState()["bundle_digest"].(string), tidRaw: tid}
	recs := []struct {
		log string
		r   Obj
	}{
		{node, rec("open_ok", "sid", sid(1), "ch", 0, "rule", "ssh-plc", "rule_kind", "ssh", "target", "10.0.3.10:22",
			"ticket_id", tid, "scope", "control", "origin", "native")},
		{node, rec("close", "sid", sid(1), "ch", 0, "reason", "client", "bytes_in", 1024, "bytes_out", 4096,
			"dur_ms", 61000)},
		{node, rec("break_glass", "sid", sid(2), "ca_fp", f.issuer.FP(), "serial", 9, "key_fp", f.approv[0].FP(),
			"rule", "ssh-plc", "after_s", 0)},
		{ctl, rec("approval", "ticket_id", tid, "seg", 0, "approver", "approver-a1", "type", "fido",
			"principal", "alice", "rule", "ssh-plc", "decision", "deny", "payload_digest", Digest([]byte("segment")))},
		{node, signAuthOK(rec("auth_ok", "sid", B64(al.sid), "user_raw", B64([]byte("alice")),
			"alg", "ssh-ed25519-cert-v01@openssh.com", "cert", B64(al.cert), "user_sig", al.args["user_sig"],
			"host_key", B64(al.node.host.Blob()), "key_fp", al.user.FP(), "ca_fp", al.ca.FP(), "serial", 1001,
			"principal", "alice", "pred", "client", "src", "10.30.0.5", "kex", "mlkem768x25519-sha256",
			"client_version", B64([]byte("SSH-2.0-OpenSSH_9.9"))), al.node.host)},
		{node, rec("ticket_use", "sid", sid(1), "ticket_id", tid, "seg", 0, "holder_key_fp", f.approv[0].FP(),
			"scope", "view", "origin", "browser", "ok", false, "reason", reason.TicketHolderMismatch,
			"approvers", set("approver-a1", "approver-a2"))},
		{node, rec("open_refused", "sid", sid(1), "reason", reason.RuleNoMatch, "target_raw",
			B64([]byte("10.0.3.10:22\x00\x1b[2J\r\n")), "rule", "ssh-plc")},
		{node, rec("suppressed", "reason", reason.RuleNoMatch, "count", 40, "from", tNow-3600, "to", tNow, "sid", sid(1))},
		{node, rec("bundle_apply", "serial", 7, "digest", Digest([]byte("bundle 7")), "policy_hash",
			Digest([]byte("policy 7")), "manifest_serial", 1, "topology_serial", 1, "prev_serial", 6, "ok", true,
			"approval_seq", 3, "grant", Digest([]byte("grant 7")), "deny_hw", Digest([]byte("[]")))},
		{node, rec("node_event", "event", "clock_regress", "detail", Obj{"by_ms": 1500, "source": "ntp"})},
		{ctl, readRecord(Obj{"v": 1, "typ": nsReceipt, "fleet": f.id, "request_id": hex.EncodeToString(sum("export-read-1")[:16]),
			"reader": "erin", "tier": "t2", "surface": "export", "query": Digest([]byte("export query")),
			"answer_key": B64(sum("export answer key")), "export_id": "siem-2026", "logs": set("ctl", "node-1"),
			"from_idx": 0, "to_idx": 41, "nonce": B64(sum("export nonce")[:16]), "time": tNow - 310},
			g.kr.Ed("reader-a-erin", "reader"))},
		{ctl, rec("export", "export_id", "siem-2026", "sink", "siem-a", "format", "ocsf-jsonl", "logs", set("ctl", "node-1"),
			"from_idx", 0, "to_idx", 41, "records", 42, "digest", Digest([]byte("export batch")))},
		{"opn", rec("opening", "purpose", "detect", "logs", set("node-1"), "from_idx", 0, "to_idx", 41)},
		{"opn", rec("answer", "opening", 0, "answer", Digest([]byte("rows")), "size", 4, "leaves", 42)},
	}
	x.logs[node] = [][]byte{Enc(k.epochLeaf(node, 0, 1))}
	x.logs[ctl] = [][]byte{Enc(k.epochLeaf(ctl, 0, 1))}
	var leaves []exportLeaf
	for _, e := range recs {
		if e.log == "opn" {
			idx := len(x.logs["opn"])
			st := k.clearLeaf("opn", idx, e.r)
			x.logs["opn"] = append(x.logs["opn"], st)
			leaves = append(leaves, exportLeaf{log: "opn", idx: idx, rec: e.r, stored: st})
			continue
		}
		ekey := ek
		if e.log == ctl {
			ekey = ekc
		}
		idx := len(x.logs[e.log])
		st := k.sealed(e.log, idx, 1, e.r, ekey, nil, nil)
		x.logs[e.log] = append(x.logs[e.log], st)
		leaves = append(leaves, exportLeaf{log: e.log, idx: idx, rec: e.r, stored: st, key: x.leafKey(e.log, idx, ekey)})
	}
	ls := []any{}
	for _, l := range []string{node, ctl, "opn"} {
		b := make([]string, len(x.logs[l]))
		for i, s := range x.logs[l] {
			b[i] = B64(s)
		}
		ls = append(ls, Obj{"log": l, "leaves": b})
	}
	g.context("export-a", Obj{"now": tNow, "skew_s": skew, "fleet": f.id, "genesis": Digest(k.g1),
		"manifests": []string{B64(k.g1)}, "logs": ls, "key_files": []any{},
		"heads": []any{Obj{"log": node, "size": len(x.logs[node])}, Obj{"log": ctl, "size": len(x.logs[ctl])},
			Obj{"log": "opn", "size": len(x.logs["opn"])}}})

	open, closeL, bg, appr := leaves[0], leaves[1], leaves[2], leaves[3]
	t2 := exportOpts{tier: "t2", index: -1}
	t1 := exportOpts{tier: "t1", index: -1}
	with := func(o exportOpts, f func(*exportOpts)) exportOpts { f(&o); return o }
	add := func(class, slug, desc string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "export", Class: class, Slug: slug, Desc: desc, Context: "export-a", Op: "verify",
			Input: in, Reason: code, Cases: cases})
	}

	add("valid", "open-ok-t2", "a Tunnel Activity Open record with its leaf key: compared by value", x.record(open, t2), "", "Q1")
	add("valid", "close-t2", "a Tunnel Activity Close record with traffic and duration", x.record(closeL, t2), "", "Q1")
	add("valid", "break-glass-finding", "a break_glass leaf as a Detection Finding with one evidence entry",
		x.record(bg, t2), "", "Q1", "Q7")
	add("valid", "approval-t2", "an approval in the ctl log, an extension class with no device or bundle_digest",
		x.record(appr, t2), "", "Q1")
	add("valid", "open-ok-t2-no-key", "a t2 record without leaf_key: existence and position only",
		x.record(open, with(t2, func(o *exportOpts) { o.noKey = true })), "", "Q1")
	add("valid", "open-ok-t1", "a t1 record: pseudonyms, no leaf key; existence and position only",
		x.record(open, t1), "", "Q1", "SF-21")
	add("valid", "approval-t1", "a t1 approval: approver and principal as pn1:, no payload_digest",
		x.record(appr, t1), "", "SF-21")
	add("valid", "older-checkpoint", "a checkpoint below the newest head that still includes the leaf",
		x.record(open, with(t2, func(o *exportOpts) { o.size = 2 })), "", "Q3")
	// Re-serialised by a carrier: other member order and whitespace, same values.
	base := string(x.record(open, t2))
	moved := strings.Replace(base, `"activity_id":1,`, "", 1)
	moved = "{\n  " + strings.ReplaceAll(strings.TrimSuffix(moved[1:], "}"), `,"`, ",\n  \"") + ",\n  \"activity_id\": 1\n}"
	add("valid", "reserialised", "the same record with other member order and whitespace: accepted by value",
		[]byte(moved), "", "Q1", "SF-35")

	add("invalid", "mapped-member-altered", "the destination port changed after export (Q1)",
		x.record(open, with(t2, func(o *exportOpts) {
			o.rec = func(r Obj) { r["dst_endpoint"] = Obj{"ip": "10.0.3.10", "port": 23} }
		})), reason.ExportMismatch, "Q1")
	add("invalid", "member-added", "a member the table does not produce",
		x.record(open, with(t2, func(o *exportOpts) { o.rec = func(r Obj) { r["message"] = "hello" } })),
		reason.ExportMismatch, "Q1")
	add("invalid", "severity-raised", "the severity changed",
		x.record(closeL, with(t2, func(o *exportOpts) { o.rec = func(r Obj) { r["severity_id"] = 5 } })),
		reason.ExportMismatch, "Q1")
	add("invalid", "wrong-leaf-index", "leaf_index points at the next leaf",
		x.record(open, with(t2, func(o *exportOpts) { o.index = 2 })), reason.LeafHashMismatch, "Q1")
	add("invalid", "checkpoint-at-index", "checkpoint size equal to leaf_index",
		x.record(closeL, with(t2, func(o *exportOpts) { o.size = 2 })), reason.FieldInvalid, "Q1")
	add("invalid", "checkpoint-root-wrong", "a checkpoint root that is not the log's root at that size",
		x.record(open, with(t2, func(o *exportOpts) { o.root = sum("not a root") })), reason.InclusionInvalid, "Q1")
	add("invalid", "checkpoint-beyond-head", "a checkpoint larger than the newest cosigned head held",
		x.record(open, with(t2, func(o *exportOpts) { o.size = 99; o.root = sum("future") })), reason.InclusionInvalid, "Q1")
	add("invalid", "ticket-id-for-hash", "the ticket id in place of its hash",
		x.record(open, with(t2, func(o *exportOpts) { o.ext = func(e Obj) { e["tid_hash"] = tid } })),
		reason.FieldInvalid, "SF-21")
	add("invalid", "t1-clear-sub", "a t1 record with the clear principal and approver",
		x.record(appr, with(t1, func(o *exportOpts) { o.clearOnT1 = true })), reason.FieldInvalid, "SF-21")
	add("invalid", "t1-with-leaf-key", "a t1 record carrying a leaf key",
		x.record(open, with(t1, func(o *exportOpts) { o.ext = func(e Obj) { e["leaf_key"] = B64(open.key) } })),
		reason.FieldInvalid, "SF-21")
	add("invalid", "t1-clear-tid", "a t1 record with the clear tid_hash",
		x.record(open, with(t1, func(o *exportOpts) { o.ext = func(e Obj) { e["tid_hash"] = x.tidHash(tid) } })),
		reason.FieldInvalid, "SF-21")
	add("invalid", "t2-pseudonym", "a t2 record with a pseudonym session id",
		x.record(closeL, with(t2, func(o *exportOpts) { o.pseudoOnT2 = true })), reason.FieldInvalid, "SF-21")
	add("invalid", "bundle-digest-not-newest", "a bundle_digest that is not the newest state at or below the index",
		x.record(open, with(t2, func(o *exportOpts) { o.bundleDig = Digest([]byte("bundle 6")) })),
		reason.ExportMismatch, "Q1")
	add("invalid", "bundle-digest-missing", "a node-log record without the bundle_digest its log has",
		x.record(open, with(t1, func(o *exportOpts) { o.bundleDig = "-" })), reason.ExportMismatch, "Q1")
	add("invalid", "leaf-key-other-leaf", "the leaf key of another leaf",
		x.record(open, with(t2, func(o *exportOpts) { o.key = closeL.key })), reason.LeafInvalid, "Q1")
	add("invalid", "wrong-fleet", "an extension naming another fleet",
		x.record(open, with(t2, func(o *exportOpts) { o.ext = func(e Obj) { e["fleet"] = g.fleetB.id } })),
		reason.WrongFleet)
	add("invalid", "map-2", "a mapping table this verifier does not have",
		x.record(open, with(t2, func(o *exportOpts) { o.ext = func(e Obj) { e["map"] = 2 } })), reason.FieldInvalid)
	add("invalid", "typ-other", "an extension with another typ",
		x.record(open, with(t2, func(o *exportOpts) { o.ext = func(e Obj) { e["typ"] = typLeaf } })), reason.TypeMismatch)
	dup := x.record(closeL, t2)
	add("invalid", "duplicate-member", "a duplicated member name: a carrier could show one value and verify another",
		append([]byte(`{"severity_id":5,`), dup[1:]...), reason.EncDuplicateKey, "Q1")
	add("invalid", "no-extension", "an OCSF record with no jumpcheck member", []byte(`{"class_uid":4014}`),
		reason.FieldMissing, "Q1")

	// The other rows of table 1, valid by value at t2, and the t1 forms that differ.
	auth, tuse, refused, supp, apply, event, read, exp, opening, answer := leaves[4], leaves[5], leaves[6], leaves[7],
		leaves[8], leaves[9], leaves[10], leaves[11], leaves[12], leaves[13]
	for _, e := range []struct {
		slug, desc string
		l          exportLeaf
	}{
		{"auth-ok-t2", "an Authentication Logon with certificate serial, source and raw members", auth},
		{"ticket-use-refused-t2", "an Authorize Session that failed: severity 2, status 2 and its reason", tuse},
		{"open-refused-t2", "a refused open: Tunnel Activity Open with status Failure and target_raw kept as base64", refused},
		{"suppressed-t2", "a Refusal Summary (extension class) with count and window", supp},
		{"bundle-apply-t2", "a Policy Bundle Apply (extension class) on a leaf that carries its own state", apply},
		{"node-event-t2", "a Node Event, activity clock_regress", event},
		{"evidence-read-t2", "an Evidence Read with query_hash and reader in clear", read},
		{"export-t2", "an Evidence Export record", exp},
		{"opening", "an Evidence Opening: the leaf is in clear, so it compares by value with no key", opening},
		{"answer", "an Evidence Opening answer, by value with no key", answer},
	} {
		add("valid", e.slug, e.desc, x.record(e.l, t2), "", "Q1")
	}
	add("valid", "auth-ok-t1", "a t1 Authentication: pn1:, kn1:, sn1:; no certificate, source or raw members",
		x.record(auth, t1), "", "SF-21")
	add("valid", "evidence-read-t1", "a t1 Evidence Read: principal as pn1:, no query_hash or reader",
		x.record(read, t1), "", "SF-21")
	add("valid", "ticket-use-t1", "a t1 Authorize Session: approvers and holder key as pseudonyms",
		x.record(tuse, t1), "", "SF-21")
	add("valid", "opening-t1", "an opener-log record at t1: still compared by value (no personal member)",
		x.record(opening, t1), "", "Q1")
	// A controller detection: its own members are assertions; each evidence leaf verifies on its own.
	var e1, e2 Obj
	x.record(auth, with(t2, func(o *exportOpts) { o.ext = func(e Obj) { e1 = e } }))
	x.record(refused, with(t2, func(o *exportOpts) { o.ext = func(e Obj) { e2 = e } }))
	det := func(entries ...any) []byte {
		return Enc(Obj{"class_uid": 2004, "category_uid": 2, "activity_id": 1, "type_uid": 200401, "severity_id": 3,
			"status_id": 1, "time": (tNow - 100) * 1000, "finding_info": Obj{"uid": "det-0001", "title": "refused_after_auth"},
			"metadata": Obj{"version": "1.10.0", "uid": "det-0001", "product": Obj{"name": "Jumpcheck", "version": "0.1.0"},
				"extensions": []any{Obj{"name": "jumpcheck", "uid": "999", "version": "1.0.0"}}},
			"jumpcheck_evidence": entries})
	}
	add("valid", "controller-detection", "a Detection Finding over two leaves: each evidence entry opens; the "+
		"finding's members are controller assertions", det(e1, e2), "", "Q7", "Q15")
	bad := e2.clone()
	bad["leaf_hash"] = e1["leaf_hash"]
	add("invalid", "controller-detection-evidence-wrong", "one evidence entry points at the wrong leaf",
		det(e1, bad), reason.LeafHashMismatch, "Q7")

	add("invalid", "auth-ok-raw-decoded", "user_raw decoded into a string instead of kept as base64 (Q8)",
		x.record(auth, with(t2, func(o *exportOpts) {
			o.rec = func(r Obj) { r["jumpcheck_raw"].(Obj)["user_raw"] = "alice" }
		})), reason.ExportMismatch, "Q8")
	add("invalid", "t1-raw-member", "a t1 record with jumpcheck_raw",
		x.record(auth, with(t1, func(o *exportOpts) {
			o.rec = func(r Obj) { r["jumpcheck_raw"] = Obj{"user_raw": B64([]byte("alice"))} }
		})),
		reason.FieldInvalid, "SF-21")
	add("invalid", "t1-source-address", "a t1 Authentication with the source address",
		x.record(auth, with(t1, func(o *exportOpts) { o.rec = func(r Obj) { r["src_endpoint"] = Obj{"ip": "10.30.0.5"} } })),
		reason.FieldInvalid, "SF-21")
	add("invalid", "t1-query-hash", "a t1 Evidence Read with query_hash",
		x.record(read, with(t1, func(o *exportOpts) {
			o.rec = func(r Obj) { r["jumpcheck_ctx"].(Obj)["query_hash"] = Digest([]byte("export query")) }
		})), reason.FieldInvalid, "SF-21")
	add("invalid", "t1-clear-approver", "a t1 Authorize Session with a clear approver id",
		x.record(tuse, with(t1, func(o *exportOpts) {
			o.rec = func(r Obj) { r["jumpcheck_ctx"].(Obj)["approvers"] = []any{"approver-a1"} }
		})), reason.FieldInvalid, "SF-21")
	add("invalid", "opener-leaf-with-key", "a leaf_key on a clear opener-log leaf, which has no key",
		x.record(opening, with(t2, func(o *exportOpts) { o.ext = func(e Obj) { e["leaf_key"] = B64(open.key) } })),
		reason.FieldInvalid, "Q1")
	add("invalid", "opening-t1-altered", "an opener-log record at t1 with an altered range: caught by value",
		x.record(opening, with(t1, func(o *exportOpts) { o.rec = func(r Obj) { r["jumpcheck_ctx"].(Obj)["to_idx"] = 40 } })),
		reason.ExportMismatch, "Q1")
	add("invalid", "node-event-activity", "a Node Event with another activity than its event",
		x.record(event, with(t2, func(o *exportOpts) { o.rec = func(r Obj) { r["activity_id"] = 1; r["type_uid"] = 9990100201 } })),
		reason.ExportMismatch, "Q1")
}
