package vecgen

import (
	"encoding/json"
	"encoding/pem"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"
)

// LabCert is one client certificate of a lab kit and what the nodes must do with it.
type LabCert struct {
	Key    string `json:"key"`    // client key file under client/
	Expect string `json:"expect"` // "reach", or the refusal code a node gives
	At     string `json:"at"`     // the node that refuses ("" for reach)
	Case   string `json:"case"`   // acceptance case
}

// LabCerts are the certificates of LabKit by name (client/<name>-cert.pub).
var LabCerts = map[string]LabCert{
	"ok":           {Key: "alice", Expect: "reach", Case: "demo"},
	"ok6":          {Key: "alice", Expect: "reach", Case: "M1"}, // the PLC over IPv6: node-3 dials [fd00::310]:22
	"short":        {Key: "alice", Expect: "reach", Case: "Z1"}, // valid 60 s from the kit's time: the live channel closes
	"expired":      {Key: "alice", Expect: "cert_expired", At: "node-1", Case: "Z1"},
	"one-approval": {Key: "alice", Expect: "approvals_insufficient", At: "node-3", Case: "T1"},
	"other-holder": {Key: "bob", Expect: "ticket_holder_mismatch", At: "node-1", Case: "T2"},
	"reordered":    {Key: "alice", Expect: "rule_no_match", At: "node-1", Case: "T6"}, // edge comes second: no rule fits
	"rdp":          {Key: "alice", Expect: "reach", Case: "G1"},
	"https":        {Key: "alice", Expect: "reach", Case: "K2"},
	"vnc":          {Key: "alice", Expect: "reach", Case: "G3"},
	"modbus":       {Key: "alice", Expect: "reach", Case: "P2"}, // read-only: the node passes function codes 1 to 4
	// Certificate abuse (prior art: Teleport CVE-2025-49825, x/crypto CVE-2024-45337); the codes are checked by
	// TestLabCertificatesAreRefused.
	"user-signed": {Key: "alice", Expect: "cert_ca_unknown", At: "node-1", Case: "C1"},
	"host-type":   {Key: "alice", Expect: "cert_type", At: "node-1", Case: "C1"},
	"crit-option": {Key: "alice", Expect: "cert_critical_option", At: "node-1", Case: "C1"},
	"principal":   {Key: "alice", Expect: "ticket_principal_mismatch", At: "node-1", Case: "C1"},
	"bad-ca-sig":  {Key: "alice", Expect: "sig_invalid", At: "node-1", Case: "C1"},
	// the ticket ends at the kit time, the certificate an hour later
	"short-ticket": {Key: "alice", Expect: "reach", Case: "J1"},
	// Break-glass for node-3's ssh-plc-inner rule (N7), valid only around LabBreakGlassAt: at the kit's own time it is
	// not valid yet. Node tests move node-3's clock into the window and log in at node-3 directly.
	"break-glass": {Key: "alice", Expect: "not_yet_valid", At: "node-1", Case: "N7"},
}

// LabBreakGlassAt is when the kit's break-glass certificate works: half an hour past the bundles' not_after (the
// bundles are issued an hour before the kit's time and last 7 days), inside node-3's max_after_s of an hour.
func LabBreakGlassAt(now int64) int64 { return now - 3600 + 7*86400 + 1800 }

// LabTargets are the targets of LabKit by certificate: the PLC's SSH (over IPv4, and over IPv6 for M1) and
// Modbus/TCP, an HMI's RDP and HTTPS, a panel's VNC.
var LabTargets = map[string][2]string{ // name -> kind, host:port
	"ok": {"ssh", "10.0.3.10:22"}, "ok6": {"ssh", "[fd00::310]:22"}, "rdp": {"rdp", "10.0.3.11:3389"},
	"https": {"https", "10.0.3.12:443"}, "vnc": {"vnc", "10.0.3.13:5900"}, "modbus": {"modbus", "10.0.3.14:502"},
}

// labRuleID is node-3's rule for a target of LabTargets.
func labRuleID(target string) string {
	return map[string]string{"ok": "ssh-plc-inner", "ok6": "ssh-plc6-inner", "rdp": "rdp-hmi-inner",
		"https": "https-hmi-inner", "vnc": "vnc-panel-inner", "modbus": "modbus-plc-inner"}[target]
}

// LabKit is the demo fleet (fleet a: node-1 in edge, node-3 in inner, the PLC at 10.0.3.10:22) issued at now, for
// running real nodes: the chains, each node's bundle and host key, three serial-2 bundles for node-3 for sync tests
// (bundle-deny.env denies the ok certificate, bundle-no-rdp.env drops the RDP rule, bundle-same.env re-signs serial
// 1's policy, bundle-short.env too but ends five seconds after now, skew included), alice's and bob's keys and the
// certificates of LabCerts, valid for ttl seconds from a minute before now (at most 3600: the bundles'
// cert_ttl_max_s). All keys are the test keys of SPEC-formats 17.1: never use them for anything else.
func LabKit(now, ttl int64) map[string][]byte {
	if ttl < 120 || ttl > 3600 {
		panic("vecgen: lab kit ttl is 120 to 3600 seconds")
	}
	g := newGen()
	g.fleetA, g.fleetB = g.newFleet("a", 3, 2), g.newFleet("b", 3, 2)
	t := g.newTicketKitAt(now - tNow)
	a := t.a
	n1, n2, n3 := t.ns[0], t.ns[1], t.ns[2]
	files := map[string][]byte{}
	appr := Obj{"k": 2, "types": []string{"fido"}}
	var inner, innerNoRDP []any
	for _, name := range []string{"https", "modbus", "rdp", "ok", "ok6", "vnc"} { // rule ids sorted: https-, modbus-, rdp-, ssh-plc-, ssh-plc6-, vnc-
		k, tg := LabTargets[name][0], LabTargets[name][1]
		r := rule(labRuleID(name), "alice", k, tg).with("pred", []string{"edge"}).with("approvals", appr)
		if k == "modbus" { // P2: read-only, enforced by the node
			r = r.with("scope", "view", "view_enforced", "node")
		}
		inner = append(inner, r)
		if k != "rdp" {
			innerNoRDP = append(innerNoRDP, r)
		}
	}
	pols := map[string]Obj{
		n1.id: t.policy(n1, []any{rule("hop-inner", "alice", "hop", "inner")}),
		n2.id: t.policy(n2, []any{rule("hop-inner", "alice", "hop", "inner")}), // H1: node-1's sibling in edge
		n3.id: t.policy(n3, inner).with("break_glass", Obj{"max_after_s": 3600, "rules": []string{"ssh-plc-inner"}}),
	}
	nodes := map[string]any{}
	r1, r2 := a.roots[0], a.roots[1]
	m1 := Envelope(t.g1, SSHSig(r1, nsManifest, t.g1, SigOpt{}), SSHSig(r2, nsManifest, t.g1, SigOpt{}))
	m2 := Envelope(t.p2, SSHSig(r1, nsManifest, t.p2, SigOpt{}), SSHSig(r2, nsManifest, t.p2, SigOpt{}))
	t1 := Envelope(t.t1, SSHSig(a.topo[0], nsTopology, t.t1, SigOpt{}), SSHSig(a.topo[1], nsTopology, t.t1, SigOpt{}))
	for _, n := range []node{n1, n2, n3} {
		cfg := Obj{"skew_s": skew, "fleet": a.id, "genesis": Digest(t.g1), "manifests": []string{B64(m1), B64(m2)},
			"topologies": []string{B64(t1)}, "node": n.id, "version": "1.1.0",
			"bundle": B64(t.bundleEnv(n, pols[n.id], now-3600, 1))}
		files["nodes/"+n.id+"/node.json"] = Enc(cfg)
		files["nodes/"+n.id+"/hostkey"] = privPEM(n.host, n.id)
		files["nodes/"+n.id+"/logkey"] = privPEM(n.log, n.id+"-log") // the member's log_vkey: signs the node's checkpoints
		nodes[n.id] = map[string]any{"group": n.group, "listen": n.listen, "egress": n.egress}
	}
	// known_hosts pins each node's host key at its listen addresses: clients check the nodes (MITM between hops).
	var kh []byte
	for _, n := range []node{n1, n2, n3} {
		pk, err := ssh.NewPublicKey(n.host.Priv.Public())
		if err != nil {
			panic(err)
		}
		hosts := ""
		for _, a := range n.listen {
			h, _, _ := strings.Cut(strings.TrimPrefix(a, "["), "]:")
			h = strings.TrimSuffix(h, ":22")
			if hosts != "" {
				hosts += ","
			}
			hosts += h
		}
		kh = append(kh, []byte(hosts+" "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))))...)
		kh = append(kh, '\n')
	}
	files["client/known_hosts"] = kh
	// S6: the timereset role's test key signs a reset in the node tests (the node's nonce is random, so the reset
	// cannot be made here), and node-1's follow-up bundle is issued a minute before now, inside the reset's bounds.
	files["fleet/timereset"] = privPEM(a.role["timereset"], "timereset-a")
	// H1: the chains in the auditor layout (SPEC-formats 10.7), for jumpcheck-verify config and calendar.
	files["fleet/manifests/0001.json"], files["fleet/manifests/0002.json"] = t.g1, t.p2
	files["fleet/topologies/0001.json"] = t.t1
	for i, s := range []([]byte){SSHSig(r1, nsManifest, t.g1, SigOpt{}), SSHSig(r2, nsManifest, t.g1, SigOpt{})} {
		files["fleet/manifests/0001.json"+sigName(i)] = Armor(s)
	}
	for i, s := range []([]byte){SSHSig(r1, nsManifest, t.p2, SigOpt{}), SSHSig(r2, nsManifest, t.p2, SigOpt{})} {
		files["fleet/manifests/0002.json"+sigName(i)] = Armor(s)
	}
	for i, s := range []([]byte){SSHSig(a.topo[0], nsTopology, t.t1, SigOpt{}), SSHSig(a.topo[1], nsTopology, t.t1, SigOpt{})} {
		files["fleet/topologies/0001.json"+sigName(i)] = Armor(s)
	}
	files["nodes/node-1/bundle-after-reset.env"] = t.bundleEnv(n1, pols[n1.id], now-60, 2)
	files["client/alice"] = privPEM(t.alice, "alice")
	files["client/bob"] = privPEM(t.bob, "bob")

	ticketUntil := func(na int64, path []string, target string, signers ...*Key) []byte {
		tg := LabTargets[target]
		to := Obj{"kind": tg[0], "rule": labRuleID(target), "target": tg[1]}
		s := t.seg().with("path", path, "to", to, "reason_ref", "LAB", "not_before", now-60, "not_after", na)
		if tg[0] == "modbus" { // a view rule takes a view ticket (R12)
			s = s.with("scope", "view")
		}
		segs, route := withRoute(s)
		p := Enc(segs[0])
		sigs := make([][]byte, len(signers))
		for i, k := range signers {
			sigs[i] = SSHSig(k, nsTicket, p, t.uv)
		}
		return container([]string{a.id}, [][]byte{Envelope(p, sigs...)}, route)
	}
	ticket := func(path []string, target string, signers ...*Key) []byte {
		return ticketUntil(now-60+ttl, path, target, signers...)
	}
	both := ticket([]string{"edge", "inner"}, "ok", t.carol, t.dave)
	type spec struct {
		key           *Key
		c             []byte
		after, before int64
		edit          func(*certOpt, **Key) // abuse cases: change the options or the signing key
	}
	specs := map[string]spec{
		"ok":           {t.alice, both, now - 60, now - 60 + ttl, nil},
		"short":        {t.alice, both, now - 60, now + 60, nil},
		"expired":      {t.alice, both, now - 7200, now - 3600, nil},
		"one-approval": {t.alice, ticket([]string{"edge", "inner"}, "ok", t.carol), now - 60, now - 60 + ttl, nil},
		"other-holder": {t.bob, both, now - 60, now - 60 + ttl, nil},
		"reordered":    {t.alice, ticket([]string{"inner", "edge"}, "ok", t.carol, t.dave), now - 60, now - 60 + ttl, nil},
		"ok6":          {t.alice, ticket([]string{"edge", "inner"}, "ok6", t.carol, t.dave), now - 60, now - 60 + ttl, nil},
		"rdp":          {t.alice, ticket([]string{"edge", "inner"}, "rdp", t.carol, t.dave), now - 60, now - 60 + ttl, nil},
		"https":        {t.alice, ticket([]string{"edge", "inner"}, "https", t.carol, t.dave), now - 60, now - 60 + ttl, nil},
		"vnc":          {t.alice, ticket([]string{"edge", "inner"}, "vnc", t.carol, t.dave), now - 60, now - 60 + ttl, nil},
		"modbus": {t.alice, ticket([]string{"edge", "inner"}, "modbus", t.carol, t.dave), now - 60, now - 60 + ttl,
			nil},
		"user-signed": {t.alice, both, now - 60, now - 60 + ttl, func(_ *certOpt, ca **Key) { *ca = t.alice }},
		"host-type":   {t.alice, both, now - 60, now - 60 + ttl, func(o *certOpt, _ **Key) { o.CertType = 2 }},
		"crit-option": {t.alice, both, now - 60, now - 60 + ttl, func(o *certOpt, _ **Key) {
			o.Crit = []certExt{{Name: "zz-option@example", Flag: true}}
		}},
		"principal": {t.alice, both, now - 60, now - 60 + ttl, func(o *certOpt, _ **Key) {
			o.Principals = []string{"root"}
		}},
		"bad-ca-sig": {t.alice, both, now - 60, now - 60 + ttl, func(o *certOpt, _ **Key) { o.BadCASig = true }},
		"short-ticket": {t.alice, ticketUntil(now, []string{"edge", "inner"}, "ok", t.carol, t.dave), now - 60,
			now - 60 + ttl, nil},
		"break-glass": {t.alice, nil, LabBreakGlassAt(now) - 600, LabBreakGlassAt(now) + 3000, func(o *certOpt, _ **Key) {
			nonce := sum("jumpcheck-lab-break-glass:" + B64(Enc(Obj{"now": now})))[:16]
			o.Ext = []certExt{{Name: "break-glass-v1@" + extDom, Data: Enc(Obj{"node": n3.id, "nonce": B64(nonce),
				"rule": "ssh-plc-inner", "typ": "jumpcheck-break-glass-v1", "v": 1})}}
		}},
	}
	names := make([]string, 0, len(specs))
	for n := range specs {
		names = append(names, n)
	}
	sort.Strings(names)
	for i, n := range names {
		sp := specs[n]
		o := certOpt{Serial: uint64(2001 + i), KeyID: "jc1:" + a.id + ":issuer-a:" + t.tid,
			Principals: []string{"alice"}, After: uint64(sp.after), Before: uint64(sp.before),
			Ext: []certExt{{Name: "ticket-v1@" + extDom, Data: sp.c}}}
		ca := a.issuer
		if sp.edit != nil {
			sp.edit(&o, &ca)
		}
		if n == "ok" { // sync (Z2): serial 2 of node-3's bundle denies this certificate
			bg := Obj{"max_after_s": 3600, "rules": []string{"ssh-plc-inner"}}
			deny := pols[n3.id].with("deny", []any{Obj{"t": "cert", "ca": a.issuer.FP(), "serial": o.Serial,
				"until": now + ttl}})
			files["nodes/node-3/bundle-deny.env"] = t.bundleEnv(n3, deny, now-1800, 2)
			files["nodes/node-3/bundle-no-rdp.env"] = t.bundleEnv(n3, t.policy(n3, innerNoRDP).with("break_glass", bg),
				now-1800, 2)
			files["nodes/node-3/bundle-same.env"] = t.bundleEnv(n3, pols[n3.id], now-1800, 2)
			files["nodes/node-3/bundle-short.env"] = t.bundleEnvUntil(n3, pols[n3.id], now-1800, now+5-skew, 2)
		}
		cert := certBlob(sp.key, ca, o)
		files["client/"+n+"-cert.pub"] = []byte("ssh-ed25519-cert-v01@openssh.com " + B64(cert) + " " + n + "\n")
	}
	kit, err := json.MarshalIndent(map[string]any{"fleet": a.id, "genesis": Digest(t.g1), "issued_at": now, "ttl_s": ttl,
		"nodes": nodes, "targets": LabTargets, "certs": LabCerts,
		"note": "test keys only (SPEC-formats 17.1); node-1 admits from any client, node-3 only from node-1's egress",
	}, "", "  ")
	if err != nil {
		panic(err)
	}
	files["kit.json"] = append(kit, '\n')
	return files
}

// privPEM is an Ed25519 key as an unencrypted OpenSSH private key file.
func privPEM(k *Key, comment string) []byte {
	b, err := ssh.MarshalPrivateKey(k.Priv, comment)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(b)
}

// LabTicketProbe returns a function that puts ticket bytes of the caller's choice in a certificate of alice's lab
// key, signed by fleet a's issuer and valid around now, together with her signature over the session id. Both
// signatures hold, so the node's authentication reaches the ticket checks with those bytes: this is for fuzzing the
// ticket parser (case X3) against a state loaded from LabKit(now, ...). Test keys only (SPEC-formats 17.1).
func LabTicketProbe(now int64) func(sid, ticket []byte) (cert, userSig []byte) {
	g := newGen()
	g.fleetA, g.fleetB = g.newFleet("a", 3, 2), g.newFleet("b", 3, 2)
	t := g.newTicketKitAt(now - tNow)
	return func(sid, ticket []byte) ([]byte, []byte) {
		cert := certBlob(t.alice, t.a.issuer, certOpt{Serial: 2999, KeyID: "jc1:" + t.a.id + ":issuer-a:" + t.tid,
			Principals: []string{"alice"}, After: uint64(now - 60), Before: uint64(now + 600),
			Ext: []certExt{{Name: "ticket-v1@" + extDom, Data: ticket}}})
		return cert, userSig(t.alice, sid, "alice", "ssh-ed25519-cert-v01@openssh.com", cert, nil)
	}
}

// sigName is the auditor layout's name for the i-th signature file of an object: .sig, .sig.2, .sig.3 ...
func sigName(i int) string {
	if i == 0 {
		return ".sig"
	}
	return ".sig." + itoa(i+1)
}
