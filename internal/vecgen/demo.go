package vecgen

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"crypto/hkdf"
	"golang.org/x/mod/sumdb/tlog"
)

// The demo scenario: vendor alice reaches the PLC at 10.0.3.10:22 over two hops
// (node-1 in group edge, then node-3 in group inner) on a ticket that two approvers, carol and dave, signed. The
// evidence is packed as an auditor bundle (SPEC-formats section 10.7) that verifies offline.

// DemoCreated is when the demo bundle is made: after the certificate's valid_before + skew, so its auth_ok leaf
// keys may be disclosed (section 10.5).
const DemoCreated = tNow + 3600

// DemoOpts bends the demo bundle's release for refusal tests (S5); the zero value is the valid bundle.
type DemoOpts struct {
	ReadAfter   bool   // the evidence_read is logged after created (receipt after the content)
	QueryOf     []byte // the bytes the receipt's query digests, instead of the export request
	AnswerOf    []byte // the bytes the answer statement digests, instead of SHA256SUMS
	NoAnswer    bool   // no release/answer.json
	AnswerLater bool   // the answer statement is signed after created + 86400
	// HalfQuorum gives the fleet a second witness while the quorum stays 1: k = n/2, which is accepted with the
	// warning quorum_below_majority (H7). Pin DemoGenesisWith(o) for such a bundle.
	HalfQuorum bool
	// Filter makes a filtered bundle (SPEC-formats 10.7.1) for this principal: node-1's log gains a node_event
	// record, which belongs to no session, so its key is withheld; the statement and the receipted export request
	// name the filter. FilterLeak discloses that key anyway (refused: auditor_bundle_invalid).
	Filter     string
	FilterLeak bool
	// Statement adds members to statement.json as given (draft 8 J3 withheld and newest), nil values deleting.
	Statement Obj
	// CertBefore, when not 0, is alice's certificate valid_before (default tT0 + 3600): a later one keeps her auth_ok
	// sealed past DemoCreated, so this bundle's own release is refused, but a fleet loaded from it tests withholding.
	CertBefore uint64
	// WaiveReadApproval: manifest 2 sets read_approval_waived, so a T2 read needs no read approver (10.6.1).
	WaiveReadApproval bool
	// Bastion: topology 1 lists the bastion adapter bst-ovh, log key "log-a-bst-ovh" (J13, case V5).
	Bastion bool
	// BastionLog: as Bastion, and the bundle carries bst-ovh's log, opened (bastionDemoRecords).
	BastionLog bool
}

func certBefore(o DemoOpts) uint64 {
	if o.CertBefore != 0 {
		return o.CertBefore
	}
	return tT0 + 3600
}

// demoGen is the generator of the demo fleet, bent as o says.
func demoGen(o DemoOpts) *Gen {
	g := newGen()
	g.fleetA, g.fleetB = g.newFleet("a", 3, 2), g.newFleet("b", 3, 2)
	g.waiveReadApproval = o.WaiveReadApproval
	g.demoBastion = o.Bastion || o.BastionLog
	if o.HalfQuorum {
		g.fleetA.witn = append(g.fleetA.witn, g.kr.Ed("witness-a2", "witness"))
	}
	return g
}

// DemoBundle returns the files of the demo auditor bundle, by path.
func DemoBundle() map[string][]byte { return DemoBundleWith(DemoOpts{}) }

// DemoBundleWith is DemoBundle with the release bent as o says.
func DemoBundleWith(o DemoOpts) map[string][]byte {
	g := demoGen(o)
	t := g.newTicketKit()
	a := t.a
	n1, n3 := t.ns[0], t.ns[2]
	files := map[string][]byte{}
	sigFiles := func(path string, payload []byte, sigs ...[]byte) {
		files[path] = payload
		for i, s := range sigs {
			name := path + ".sig"
			if i > 0 {
				name += "." + itoa(i+1)
			}
			files[name] = Armor(s)
		}
	}

	// The chains: genesis and manifest 2 (which lists the approvers), topology 1.
	r1, r2 := a.roots[0], a.roots[1]
	sigFiles("manifests/0001.json", t.g1, SSHSig(r1, nsManifest, t.g1, SigOpt{}), SSHSig(r2, nsManifest, t.g1, SigOpt{}))
	sigFiles("manifests/0002.json", t.p2, SSHSig(r1, nsManifest, t.p2, SigOpt{}), SSHSig(r2, nsManifest, t.p2, SigOpt{}))
	sigFiles("topologies/0001.json", t.t1, SSHSig(a.topo[0], nsTopology, t.t1, SigOpt{}), SSHSig(a.topo[1], nsTopology, t.t1, SigOpt{}))

	// The bundles in force: node-1 may hop to inner; node-3 serves the PLC from edge on two fido approvals.
	appr := Obj{"k": 2, "types": []string{"fido"}}
	pol1 := t.policy(n1, []any{rule("hop-inner", "alice", "hop", "inner")})
	pol3 := t.policy(n3, []any{rule("ssh-plc-inner", "alice", "ssh", "10.0.3.10:22").with("pred", []string{"edge"}).with("approvals", appr)})
	bundles := map[string][]byte{n1.id: t.bundleEnv(n1, pol1, tBIssued, 1), n3.id: t.bundleEnv(n3, pol3, tBIssued, 1)}
	for n, env := range bundles {
		files["bundles/"+n+"/1.json"] = env
	}

	// The ticket: one segment, path edge then inner, change reference CHG-4411, signed by carol and dave.
	to := Obj{"kind": "ssh", "rule": "ssh-plc-inner", "target": "10.0.3.10:22"}
	s := t.seg().with("path", []string{"edge", "inner"}, "to", to, "reason_ref", "CHG-4411")
	segs, route := withRoute(s)
	segP := Enc(segs[0])
	cs, ds := SSHSig(t.carol, nsTicket, segP, t.uv), SSHSig(t.dave, nsTicket, segP, t.uv)
	c := container([]string{a.id}, [][]byte{Envelope(segP, cs, ds)}, route)
	cert := certBlob(t.alice, a.issuer, certOpt{Serial: 1001, KeyID: "jc1:" + a.id + ":issuer-a:" + t.tid,
		Principals: []string{"alice"}, After: tT0, Before: certBefore(o),
		Ext: []certExt{{Name: "ticket-v1@" + extDom, Data: c}}})
	const alg = "ssh-ed25519-cert-v01@openssh.com"

	k := &leafKit{g: g, f: a, audit: g.kr.X25519("audit-a", "audit")}
	type log struct {
		name   string
		leaves [][]byte
		keys   map[int][]byte
	}
	newLog := func(name string, state Obj) *log {
		ek := epochKey(name, 1)
		o := Obj{"v": 1, "typ": typLeaf, "fleet": a.id, "log": name, "idx": 0, "epoch": 1, "ekc": B64(k.ekc(name, 1, ek)),
			"ekf": k.ekf(k.keyFile(name, 1, name, ek))}
		if state != nil {
			o["state"] = state
		}
		return &log{name: name, leaves: [][]byte{Enc(o)}, keys: map[int][]byte{}}
	}
	appendRec := func(l *log, r Obj) {
		idx := len(l.leaves)
		l.leaves = append(l.leaves, k.sealed(l.name, idx, 1, r, epochKey(l.name, 1), nil, nil))
		salt := sum("jumpcheck-test-salt-v1:" + l.name + ":" + itoa(idx))[:16]
		lk, err := hkdf.Key(sha256.New, epochKey(l.name, 1), salt, "jumpcheck-leaf-v1:"+a.id+":"+l.name+":1:"+itoa(idx), 32)
		if err != nil {
			panic(err)
		}
		l.keys[idx] = lk
	}
	hop := func(n node, sidSeed, src, pred string, at int64) *log {
		pb := parseObj(bundles[n.id])["payload"].(string)
		wp, _ := base64.StdEncoding.DecodeString(pb)
		l := newLog(n.id, Obj{"bundle_serial": 1, "bundle_digest": Digest(wp), "manifest_serial": 2, "topology_serial": 1})
		sid := sum("jumpcheck-demo-sid:" + sidSeed)
		us := userSig(t.alice, sid, "alice", alg, cert, nil)
		appendRec(l, signAuthOK(rec("auth_ok", "t", at, "sid", B64(sid), "user_raw", B64([]byte("alice")), "alg", alg,
			"cert", B64(cert), "user_sig", B64(us), "host_key", B64(n.host.Blob()),
			"key_fp", t.alice.FP(), "ca_fp", a.issuer.FP(), "serial", 1001, "principal", "alice", "pred", pred, "src", src),
			n.host))
		appendRec(l, rec("ticket_use", "t", at, "sid", B64(sid), "ticket_id", t.tid, "seg", 0, "holder_key_fp", t.alice.FP(),
			"scope", "control", "origin", "native", "ok", true, "approvers", set("approver-carol", "approver-dave")))
		target, kind, ruleID := "10.0.2.10:22", "hop", "hop-inner"
		if n.id == n3.id {
			target, kind, ruleID = "10.0.3.10:22", "ssh", "ssh-plc-inner"
		}
		appendRec(l, rec("open_ok", "t", at+1, "sid", B64(sid), "ch", 0, "rule", ruleID, "rule_kind", kind, "target", target,
			"ticket_id", t.tid, "scope", "control", "origin", "native"))
		appendRec(l, rec("close", "t", at+421, "sid", B64(sid), "ch", 0, "reason", "client", "bytes_in", 48213,
			"bytes_out", 9120, "dur_ms", 420000))
		return l
	}
	l1 := hop(n1, "hop-1", "10.30.0.5", "client", tNow-300)
	l3 := hop(n3, "hop-2", "10.0.1.10", "node-1", tNow-298)
	if o.Filter != "" {
		appendRec(l1, rec("node_event", "t", tNow-200, "event", "audit_low", "detail", Obj{"free_pct": 9}))
		if !o.FilterLeak {
			delete(l1.keys, len(l1.leaves)-1)
		}
	}
	logs := []*log{l1, l3}
	var bstKey *Key
	if o.BastionLog {
		bl := newLog("bst-ovh", nil)
		for _, r := range bastionDemoRecords(tNow - 400) {
			appendRec(bl, r)
		}
		_, bstKey = g.bastionEntry(a)
		logs = append(logs, bl)
	}
	ctl := newLog("ctl", nil)
	for _, ap := range []struct {
		id  string
		sig []byte
	}{{"approver-carol", cs}, {"approver-dave", ds}} {
		appendRec(ctl, rec("approval", "t", tNow-900, "ticket_id", t.tid, "seg", 0, "approver", ap.id, "type", "fido",
			"principal", "alice", "rule", "ssh-plc-inner", "decision", "approve", "payload_digest", Digest(segP),
			"payload", B64(segP), "sig", Obj{"t": "sshsig", "sig": B64(ap.sig)}))
	}

	// Per log: leaves, leaf keys, and cosigned checkpoints (node-1 twice, with the consistency proof between them).
	w := cosigner{name: a.witn[0].Name + ".example", k: a.witn[0], t: DemoCreated - 600}
	var stmtLogs []any
	for _, l := range append([]*log{ctl}, logs...) {
		dir := "logs/" + l.name + "/"
		st := &hashStore{}
		for i, b := range l.leaves {
			files[dir+"leaves/"+itoa(i)+".json"] = b
			hs, err := tlog.StoredHashes(int64(i), b, st)
			if err != nil {
				panic(err)
			}
			st.h = append(st.h, hs...)
		}
		for i, key := range l.keys {
			files[dir+"keys/"+itoa(i)+".key"] = []byte(base64.StdEncoding.EncodeToString(key) + "\n")
		}
		logKey := a.ctlLog
		for _, n := range t.ns {
			if n.id == l.name {
				logKey = n.log
			}
		}
		if l.name == "bst-ovh" {
			logKey = bstKey
		}
		head := func(size int) {
			h, err := tlog.TreeHash(int64(size), st)
			if err != nil {
				panic(err)
			}
			name := a.origin + "/" + l.name
			files[dir+"checkpoints/"+itoa(size)+".txt"] = signNote(name+"\n"+itoa(size)+"\n"+B64(h[:])+"\n", logSigner(name, logKey), w)
		}
		size := len(l.leaves)
		if l == l1 {
			head(3)
			p, err := tlog.ProveTree(int64(size), 3, st)
			if err != nil {
				panic(err)
			}
			var b strings.Builder
			for _, h := range p {
				b.WriteString(B64(h[:]) + "\n")
			}
			files[dir+"consistency/3-"+itoa(size)+".txt"] = []byte(b.String())
		}
		head(size)
		stmtLogs = append(stmtLogs, Obj{"log": l.name, "size": size})
	}
	sort.Slice(stmtLogs, func(i, j int) bool { return stmtLogs[i].(Obj)["log"].(string) < stmtLogs[j].(Obj)["log"].(string) })
	stmt := Obj{"v": 1, "typ": "jumpcheck-auditor-bundle-v1", "fleet": a.id, "genesis": Digest(t.g1),
		"export_id": "demo-export-1", "created": DemoCreated, "logs": stmtLogs, "withheld": 0}
	exportReq := Obj{"export_id": "demo-export-1", "logs": stmtLogs}
	if o.Filter != "" {
		stmt["filter"] = Obj{"principal": o.Filter}
		exportReq["filter"] = Obj{"principal": o.Filter}
	}
	for k, v := range o.Statement {
		stmt = stmt.with(k, v)
	}
	files["statement.json"] = Enc(stmt)

	// The auditor erin, a reader holder; she asks for the bundle and signs a receipt over its SHA256SUMS.
	erin := g.kr.Ed("reader-a-erin", "reader")
	hb, _ := base64.StdEncoding.DecodeString(readerHolder(a, "erin", erin))
	files["readers/erin.json"] = hb
	files["SHA256SUMS"] = sumsOf(files)

	// The release (S5, receipt first): erin receipts the export request (export_id and the logs with their sizes)
	// before anything is opened; the controller logs evidence_read at t_r <= created; the opener then opens, builds
	// the bundle and signs the answer statement over SHA256SUMS; the controller logs export after created. Both
	// leaves continue the ctl log past the bundle's ctl size; a new cosigned ctl head covers them.
	old := len(ctl.leaves)
	var names []string
	top, total := 0, 0
	for _, x := range stmtLogs {
		names = append(names, x.(Obj)["log"].(string))
		top, total = max(top, x.(Obj)["size"].(int)), total+x.(Obj)["size"].(int)
	}
	reqID := hex.EncodeToString(sum("demo-release")[:16])
	query, tRead := Enc(exportReq), int64(DemoCreated-120)
	if o.QueryOf != nil {
		query = o.QueryOf
	}
	if o.ReadAfter {
		tRead = DemoCreated + 60
	}
	p := Obj{"v": 1, "typ": nsReceipt, "fleet": a.id, "request_id": reqID,
		"reader": "erin", "tier": "t2", "surface": "export", "query": Digest(query),
		"answer_key": B64(sum("demo answer key")), "export_id": "demo-export-1", "logs": set(names...),
		"from_idx": 0, "to_idx": top - 1, "reason": B64([]byte("annual access audit 2026")),
		"nonce": B64(sum("demo nonce")[:16]), "time": tRead - 30}
	rr := readRecord(p, erin).with("t", tRead, "second", "read-quinn",
		"second_approval", readApproval(p, "read-quinn", t.quinn, tRead-600, true))
	appendRec(ctl, rr)
	appendRec(ctl, rec("export", "t", DemoCreated+91, "export_id", "demo-export-1", "sink", "auditor-erin",
		"format", "auditor-bundle", "logs", set(names...), "from_idx", 0, "to_idx", top-1, "records", total,
		"digest", Digest(files["SHA256SUMS"])))
	rel := map[string][]byte{}
	rb, _ := base64.StdEncoding.DecodeString(rr["receipt"].(string))
	rel["release/receipt.json"] = rb
	answered, tAns := files["SHA256SUMS"], int64(DemoCreated+30)
	if o.AnswerOf != nil {
		answered = o.AnswerOf
	}
	if o.AnswerLater {
		tAns = DemoCreated + 86400 + 1
	}
	ans := Enc(Obj{"v": 1, "typ": nsAnswer, "fleet": a.id, "request_id": reqID, "receipt": Digest(rb), "log": "opn",
		"opening": 0, "answer_idx": 1, "answer": Digest(answered), "size": len(answered), "time": tAns})
	if !o.NoAnswer {
		rel["release/answer.json"] = Envelope(ans, SSHSig(a.opener, nsAnswer, ans, SigOpt{}))
	}
	st := &hashStore{}
	for i, b := range ctl.leaves {
		hs, err := tlog.StoredHashes(int64(i), b, st)
		if err != nil {
			panic(err)
		}
		st.h = append(st.h, hs...)
		if i >= old {
			rel["release/ctl/leaves/"+itoa(i)+".json"] = b
			rel["release/ctl/keys/"+itoa(i)+".key"] = []byte(base64.StdEncoding.EncodeToString(ctl.keys[i]) + "\n")
		}
	}
	size := len(ctl.leaves)
	h, err := tlog.TreeHash(int64(size), st)
	if err != nil {
		panic(err)
	}
	name := a.origin + "/ctl"
	w2 := cosigner{name: w.name, k: w.k, t: DemoCreated + 600}
	rel["release/ctl/checkpoint.txt"] = signNote(name+"\n"+itoa(size)+"\n"+B64(h[:])+"\n", logSigner(name, a.ctlLog), w2)
	pr, err := tlog.ProveTree(int64(size), int64(old), st)
	if err != nil {
		panic(err)
	}
	var cb strings.Builder
	for _, x := range pr {
		cb.WriteString(B64(x[:]) + "\n")
	}
	rel["release/ctl/consistency.txt"] = []byte(cb.String())
	rel["release/SHA256SUMS"] = sumsOf(rel)
	for k, v := range rel {
		files[k] = v
	}
	return files
}

// sumsOf is sha256sum output over every file of m except SHA256SUMS files, sorted by path.
func sumsOf(m map[string][]byte) []byte {
	var paths []string
	for p := range m {
		if !strings.HasSuffix(p, "SHA256SUMS") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var sums strings.Builder
	for _, p := range paths {
		h := sha256.Sum256(m[p])
		sums.WriteString(hex.EncodeToString(h[:]) + "  " + p + "\n")
	}
	return []byte(sums.String())
}

// WriteDemo writes the demo bundle into dir, which must not exist yet or be a previous demo bundle.
func WriteDemo(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	for p, b := range DemoBundle() {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// DemoGenesis is the genesis digest the auditor pins for the demo fleet.
func DemoGenesis() string { return DemoGenesisWith(DemoOpts{}) }

// DemoGenesisWith is the genesis digest of the demo fleet bent as o says.
func DemoGenesisWith(o DemoOpts) string {
	g := demoGen(o)
	return Digest(Enc(g.fleetA.manifest(1, "", tG1Issued, tG1After)))
}

// DemoStrayReceipt is a receipt erin signed for a read the demo's ctl log does not hold (signed at DemoCreated+120),
// for testing receipt_unlogged.
func DemoStrayReceipt() []byte {
	g := newGen()
	g.fleetA, g.fleetB = g.newFleet("a", 3, 2), g.newFleet("b", 3, 2)
	a := g.fleetA
	erin := g.kr.Ed("reader-a-erin", "reader")
	pb := Enc(Obj{"v": 1, "typ": nsReceipt, "fleet": a.id, "request_id": hex.EncodeToString(sum("demo-stray")[:16]),
		"reader": "erin", "tier": "t1", "surface": "api", "query": Digest([]byte("stray query")),
		"answer_key": B64(sum("stray answer key")), "logs": set("node-1"), "from_idx": 0, "to_idx": 4,
		"nonce": B64(sum("stray nonce")[:16]), "time": DemoCreated + 120})
	return Envelope(pb, SSHSig(erin, nsReceipt, pb, SigOpt{}))
}

// DemoKeyFiles are the demo logs' epoch key files ("<log>/<epoch>"), sealed to the demo fleet's audit key: what the
// nodes and the ledger hand the controller, for an opener to fetch.
func DemoKeyFiles() map[string][]byte { return DemoKeyFilesWith(DemoOpts{}) }

// DemoKeyFilesWith is DemoKeyFiles for the bundle DemoBundleWith(o) makes: with o.BastionLog, bst-ovh's too.
func DemoKeyFilesWith(o DemoOpts) map[string][]byte {
	g := newGen()
	g.fleetA, g.fleetB = g.newFleet("a", 3, 2), g.newFleet("b", 3, 2)
	k := &leafKit{g: g, f: g.fleetA, audit: g.kr.X25519("audit-a", "audit")}
	out := map[string][]byte{}
	logs := []string{"ctl", "node-1", "node-3"}
	if o.BastionLog {
		logs = append(logs, "bst-ovh")
	}
	for _, l := range logs {
		out[l+"/1"] = k.keyFile(l, 1, l, epochKey(l, 1))
	}
	return out
}

// CalendarFleet is the demo fleet's chains and bundles plus a second bundle for node-1 that accepts fleet b
// (label partner-b: acceptance to tNow+60 days, b's issuer CA to refresh at tNow+30 days, b's holder bob to tNow+200
// days), for the fleet calendar (objects.Calendar). Its genesis is DemoGenesis.
func CalendarFleet() map[string][]byte {
	files := map[string][]byte{}
	for p, b := range DemoBundle() {
		for _, dir := range []string{"manifests/", "topologies/", "bundles/"} {
			if len(p) > len(dir) && p[:len(dir)] == dir {
				files[p] = b
			}
		}
	}
	g := newGen()
	g.fleetA, g.fleetB = g.newFleet("a", 3, 2), g.newFleet("b", 3, 2)
	t := g.newTicketKit()
	a, b := t.a, t.b
	n1 := t.ns[0]
	bobB := g.kr.Ed("holder-b-bob", "holder")
	ap := Enc(Obj{"v": 1, "typ": nsAcceptance, "fleet": a.id, "serial": 1, "withdrawn": false, "peer": b.id,
		"peer_genesis": Digest(Enc(b.manifest(1, "", tG1Issued, tG1After))), "label": "partner-b",
		"peer_cas":       []any{Obj{"ca": b.issuer.Line(), "refresh_after": tNow + 30*86400}},
		"peer_enrolment": roleObj(1, b.role["enrolment"]), "peer_egress": []string{"10.20.0.1"},
		"principals": []string{"bob"}, "entry_nodes": []string{"node-1"}, "rules": []string{"ssh-plc-peer"},
		"cert_ttl_max_s": 14400, "not_before": tNow - 86400, "not_after": tNow + 60*86400})
	hp := Enc(Obj{"v": 1, "typ": nsHolder, "fleet": b.id, "principal": "bob", "key_fp": bobB.FP(), "kind": "native",
		"serial": 1, "enrolled": tNow - 86400, "not_after": tNow + 200*86400})
	pol := t.policy(n1, []any{rule("ssh-plc", "alice", "ssh", "10.0.3.10:22"),
		rule("ssh-plc-peer", "partner-b/bob", "ssh", "10.0.3.10:22")})
	pol = withAccs(pol, B64(Envelope(ap, SSHSig(a.role["federation"], nsAcceptance, ap, SigOpt{})))).with(
		"holders", append(t.holders(), B64(Envelope(hp, SSHSig(b.role["enrolment"], nsHolder, hp, SigOpt{})))))
	pol = pol.with("limits", pol["limits"].(Obj).with("cert_ttl_max_s", 86400))
	files["bundles/"+n1.id+"/2.json"] = t.bundleEnv(n1, pol, tBIssued+3600, 2)
	return files
}

// CalendarNow is the time the CalendarFleet's dates are set from (tNow).
func CalendarNow() int64 { return tNow }

// DemoReadApproval is a read approval (SPEC-formats 10.6.1) by the demo fleet's read approver read-quinn, with user
// verification, for a request of reader at time t: what the approver's tool signs before the reader's receipt.
func DemoReadApproval(requestID, query, reader string, t int64) []byte {
	g := newGen()
	g.fleetA, g.fleetB = g.newFleet("a", 3, 2), g.newFleet("b", 3, 2)
	quinn := g.kr.SK("read-approver-a-quinn", "read_approver", "ssh:")
	b, _ := base64.StdEncoding.DecodeString(readApproval(Obj{"fleet": g.fleetA.id, "request_id": requestID,
		"query": query, "reader": reader}, "read-quinn", quinn, t, true))
	return b
}
