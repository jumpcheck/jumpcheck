package vecgen

import (
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Times used by the manifest vectors (all inside the section 1.5 range).
const (
	tG1Issued = 1767225600 // 2026-01-01
	tG1After  = tG1Issued + 300*86400
	tM2Issued = 1772323200 // 2026-03-01
	tM2After  = tM2Issued + 365*86400
	tNow      = 1780000000 // 2026-05-28
	skew      = 60
)

// Namespaces of the signed JCS-S objects (section 1.2 onward).
var namespaces = []string{"jumpcheck-acceptance-v1", "jumpcheck-bundle-v1", "jumpcheck-delegation-v1",
	"jumpcheck-heartbeat-v1", "jumpcheck-holder-v1", "jumpcheck-manifest-v1", "jumpcheck-read-receipt-v1",
	"jumpcheck-ticket-v1", "jumpcheck-timereset-v1", "jumpcheck-topology-v1"}

// fleet is one test fleet: its keys and the member values its manifests are built from.
type fleet struct {
	name   string
	rootK  int
	roots  []*Key
	role   map[string]*Key
	approv []*Key
	topo   []*Key // topology role: k = 2 of 3
	issuer *Key
	ctlLog *Key
	opener *Key // the opener's signing key (section 4.1 openers)
	opnLog *Key // the key of its log, id opn
	witn   []*Key
	id     string
	origin string
}

func (g *Gen) newFleet(name string, nRoots, k int) *fleet {
	f := &fleet{name: name, rootK: k, role: map[string]*Key{}}
	for i := 1; i <= nRoots; i++ {
		f.roots = append(f.roots, g.kr.Ed("root-"+name+itoa(i), "root"))
	}
	for _, r := range []string{"bundle", "federation", "release", "enrolment", "timereset", "maintainer"} {
		f.role[r] = g.kr.Ed(r+"-"+name, r)
	}
	for i := 1; i <= 3; i++ {
		f.topo = append(f.topo, g.kr.Ed("topology-"+name+itoa(i), "topology"))
	}
	f.issuer = g.kr.Ed("issuer-ca-"+name, "issuer_ca")
	f.approv = []*Key{g.kr.SK("approver-"+name+"1", "approver", "ssh:")}
	f.ctlLog = g.kr.Ed("ctl-log-"+name, "ctl_log")
	f.opener = g.kr.Ed("opener-"+name, "opener")
	f.opnLog = g.kr.Ed("opn-log-"+name, "opener_log")
	f.witn = []*Key{g.kr.Ed("witness-"+name+"1", "witness")}
	f.id = FleetID(k, f.roots)
	f.origin = "logs." + name + ".example/jumpcheck/" + f.id
	return f
}

func roleObj(k int, keys ...*Key) Obj {
	lines := make([]string, len(keys))
	for i, key := range keys {
		lines[i] = key.Line()
	}
	return Obj{"k": k, "keys": set(lines...)}
}

// manifest returns the members of a minimal valid manifest of fleet f with the given serial.
func (f *fleet) manifest(serial int, prev string, issued, notAfter int64) Obj {
	witn := make([]string, len(f.witn))
	for i, w := range f.witn {
		witn[i] = VKey(w.Name+".example", 0x04, w.Pub)
	}
	m := Obj{
		"v": 1, "typ": nsManifest, "fleet": f.id, "serial": serial,
		"issued": issued, "not_after": notAfter, "min_ns": 1,
		"root":       roleObj(f.rootK, f.roots...),
		"bundle":     roleObj(1, f.role["bundle"]),
		"federation": roleObj(1, f.role["federation"]),
		"release":    roleObj(1, f.role["release"]),
		"topology":   roleObj(2, f.topo...),
		"enrolment":  roleObj(1, f.role["enrolment"]),
		"timereset":  roleObj(1, f.role["timereset"]),
		"maintainer": roleObj(1, f.role["maintainer"]), // required from draft 7
		"issuers":    []any{Obj{"id": "issuer-" + f.name, "ca": f.issuer.Line()}},
		"approvers": []any{Obj{"id": "approver-" + f.name + "1", "type": "fido", "subject": "alice",
			"key": f.approv[0].Line(), "uv": true}},
		"audit_key":             B64(X25519Pub("audit-" + f.name)),
		"custody":               "opener",
		"openers":               f.openers(f.origin),
		"log_origin":            f.origin,
		"ctl_log_vkey":          VKey(f.origin+"/ctl", 0x01, f.ctlLog.Pub),
		"checkpoint_interval_s": 3600,
		"standing_after_s":      86400,
		"witnesses":             Obj{"k": 1, "keys": set(witn...)},
	}
	if prev != "" {
		m["prev"] = prev
	}
	return m
}

// openers is fleet f's one opener, id opn, with its log key named under origin.
func (f *fleet) openers(origin string) []any {
	return []any{Obj{"id": "opn", "key": f.opener.Line(), "log_vkey": VKey(origin+"/opn", 0x01, f.opnLog.Pub)}}
}

// atOrigin returns m moved to another log_origin: the ctl and opener log keys are renamed with it.
func (f *fleet) atOrigin(m Obj, origin string) Obj {
	return m.with("log_origin", origin, "ctl_log_vkey", VKey(origin+"/ctl", 0x01, f.ctlLog.Pub), "openers", f.openers(origin))
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}

// manifestVectors: the generic matrix of section 17.4 on a rotation manifest (serial 2) against a context that holds
// the genesis manifest, the genesis path itself, and the manifest-specific row (manifest2.go).
func (g *Gen) manifestVectors() {
	a, b := g.fleetA, g.fleetB
	g1 := Enc(a.manifest(1, "", tG1Issued, tG1After))
	gb := Enc(b.manifest(1, "", tG1Issued, tG1After))
	g.context("fleet-a-genesis", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1)})
	g.context("fleet-a-m1", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1), "manifests": []string{B64(g1)}})
	g.question("Context members (`now`, `skew_s`, `fleet`, `genesis`, `manifests` and `topologies` as stored chains " +
		"of payloads, oldest first) are the generator's names; section 17.1 lists what a context holds but not its " +
		"member names.")

	r1, r2 := a.roots[0], a.roots[1]
	sign := func(p []byte, keys ...*Key) []byte {
		sigs := make([][]byte, len(keys))
		for i, k := range keys {
			sigs[i] = SSHSig(k, nsManifest, p, SigOpt{})
		}
		return Envelope(p, sigs...)
	}
	add := func(class, slug, desc, ctx string, in []byte, code string, cases ...string) *Vector {
		v := &Vector{Object: "manifest", Class: class, Slug: slug, Desc: desc, Context: ctx, Op: "load", Input: in, Reason: code, Cases: cases}
		g.add(v)
		return v
	}
	add("valid", "genesis", "genesis manifest whose digest is pinned, signed by its own root.k", "fleet-a-genesis", sign(g1, r1, r2), "", "W1")
	add("invalid", "genesis-not-pinned", "a genesis manifest of another fleet under this pin", "fleet-a-genesis", sign(gb, b.roots[0], b.roots[1]), reason.GenesisMismatch, "W1")

	m2 := a.manifest(2, Digest(g1), tM2Issued, tM2After)
	p2 := Enc(m2)
	full := m2.with(
		"maintainer", roleObj(1, g.kr.Ed("maintainer-a", "maintainer")),
		"host_ca", roleObj(1, g.kr.Ed("host-ca-a", "host_ca")),
		"keyclerk", Obj{"broker_keys": set(g.kr.Ed("kc-broker-a", "keyclerk_broker").Line()),
			"records_keys": set(g.kr.Ed("kc-records-a", "keyclerk_records").Line()),
			"profile":      Digest([]byte("keyclerk-proof-profile-placeholder"))},
		"webauthn", Obj{"rp": "issuer.a.example"},
		"issuers", []any{Obj{"id": "issuer-a", "ca": a.issuer.Line(), "webauthn_origin": "https://issuer.a.example"}},
	)
	apps := make([]any, 65)
	for i := range apps {
		k := g.kr.SK("approver-a-cap"+itoa(i), "approver", "ssh:")
		apps[i] = Obj{"id": "approver-cap" + itoa(i), "type": "fido", "subject": "user" + itoa(i), "key": k.Line(), "uv": false}
	}
	rootKeys := m2["root"].(Obj)["keys"].([]string)
	wfOrigin := "logs.a.example/jumpcheck/" + b.id
	g.matrix(&objSpec{
		object: "manifest", ns: nsManifest, ctx: "fleet-a-m1", base: m2, full: full,
		signers: []*Key{r1, r2}, thresholdCode: reason.SigThreshold,
		otherRole: a.role["bundle"], otherFleet: []*Key{b.roots[0], b.roots[1]},
		payloadCap: 262144,
		arrayOver:  m2.with("approvers", apps), arrayDesc: "65 approvers where the cap is 64",
		stringOver: m2.with("log_origin", a.origin+strings.Repeat("x", 172-len(a.origin))), stringDesc: "log_origin of 172 characters",
		b64Over: m2.with("audit_key", B64(make([]byte, 1217))), b64Desc: "audit_key of 1217 decoded bytes",
		b64Member:   "audit_key",
		setUnsorted: m2.with("root", Obj{"k": 2, "keys": []string{rootKeys[2], rootKeys[1], rootKeys[0]}}), setDesc: "root keys out of order",
		wrongFleet:     a.atOrigin(m2, wfOrigin).with("fleet", b.id),
		wrongFleetDesc: "fleet of another fleet, signed by the roots of the context",
		required:       "audit_key", wrongType: m2.with("serial", "2"),
		issued: tM2Issued, after: tM2After, cases: []string{"W1", "W2", "W3"},
	})
	g.question("Since J11 the manifest `audit_key` is capped at 1216 decoded bytes (the hybrid key), so 1217 bytes is " +
		"size_exceeded (the cap check comes first in section 1.1.3); a size other than its audit_kem's is field_invalid.")
	hyb := g.kr.Hybrid("audit-a-pq", "audit")
	for _, x := range []struct {
		class, slug, desc, code string
		m                       Obj
	}{
		{"valid", "audit-kem-hybrid", "audit_kem mlkem768x25519 with its 1216-byte audit_key (J11)", "",
			m2.with("audit_key", B64(hyb.Pub), "audit_kem", KindXW)},
		{"valid", "audit-kem-x25519-named", "audit_kem x25519 named, with a 32-byte audit_key", "",
			m2.with("audit_kem", "x25519")},
		{"invalid", "audit-kem-hybrid-short-key", "audit_kem mlkem768x25519 with a 32-byte audit_key",
			reason.FieldInvalid, m2.with("audit_kem", KindXW)},
		{"invalid", "audit-kem-absent-hybrid-key", "a 1216-byte audit_key without audit_kem (x25519 by default)",
			reason.FieldInvalid, m2.with("audit_key", B64(hyb.Pub))},
		{"invalid", "audit-kem-unknown", "audit_kem kyber768, not a KEM the format names", reason.FieldInvalid,
			m2.with("audit_kem", "kyber768")},
		{"invalid", "audit-key-33", "audit_key of 33 decoded bytes: under the cap, not a size any audit_kem has",
			reason.FieldInvalid, m2.with("audit_key", B64(append(X25519Pub("audit-a"), 0)))},
	} {
		add(x.class, x.slug, x.desc, "fleet-a-m1", sign(Enc(x.m), r1, r2), x.code, "W2")
	}
	g.question("Decided 2026-12-06 (VQ10): a vkey is at most 512 characters, the limit of a key line; the 128 default " +
		"for strings does not apply to it.")
	g.question("With a threshold of 2 a flip in one of two signatures leaves one valid entry and gives the threshold " +
		"code at step 11, so the generic `flip-sig` vector flips every signature to reach sig_invalid.")
	g.question("For the manifest the step-3 key set is the stored root set, so `wrong-fleet` names fleet b in a payload " +
		"signed by fleet a's roots (the keys in the context); section 17.4 says 'signed by that fleet's keys placed in " +
		"context', which a manifest context cannot hold beside its own roots.")
	g.question("A `produce` vector's output is the envelope (payload plus one sshsig entry), not a standalone .sig.")

	// Edge-case signatures by real root keys: both entries broken the same way.
	for _, e := range g.edgeCasesFor(r1, r2, p2) {
		add("invalid", "eddsa-"+e[0].slug, "both root signatures: "+e[0].desc, "fleet-a-m1", Envelope(p2, e[0].blob, e[1].blob), reason.SigInvalid, "X3")
	}
	g.manifestSpecific(a, b, g1, m2)
}

func s1x(k *Key, p []byte) []byte { return SSHSig(k, nsManifest, p, SigOpt{}) }

// edgeCasesFor rebuilds the edge cases that keep the real key (R and S changes) over payload p, for two keys.
func (g *Gen) edgeCasesFor(k1, k2 *Key, p []byte) [][2]edgeCase {
	e1 := edgeCasesOver(k1, p)
	e2 := edgeCasesOver(k2, p)
	var out [][2]edgeCase
	for i := range e1 {
		if e1[i].byRealKey {
			out = append(out, [2]edgeCase{e1[i], e2[i]})
		}
	}
	return out
}
