package vecgen

import (
	"net/netip"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

const nsTopology = "jumpcheck-topology-v1"

// node is one topology member of a test fleet.
type node struct {
	id, group      string
	host, log      *Key
	listen, egress []string
}

func (g *Gen) nodes(f *fleet) []node {
	mk := func(id, group, v4, v6 string) node {
		return node{id: id, group: group, host: g.kr.Ed("host-"+f.name+"-"+id, "host"), log: g.kr.Ed("log-"+f.name+"-"+id, "log"),
			listen: set(v4+":22", "["+v6+"]:22"), egress: set(v4, "["+v6+"]")}
	}
	return []node{
		mk("node-1", "edge", "10.0.1.10", "fd00::110"),
		mk("node-2", "edge", "10.0.1.20", "fd00::120"),
		mk("node-3", "inner", "10.0.2.10", "fd00::210"),
	}
}

func (n node) member(f *fleet) Obj {
	return Obj{"node": n.id, "host_key": n.host.FP(), "log_vkey": VKey(f.origin+"/"+n.id, 0x01, n.log.Pub),
		"listen": n.listen, "egress": n.egress}
}

// topology builds the payload from nodes, grouping by group id (both sorted, as section 4.2 requires).
func topology(f *fleet, ns []node, serial int, prev string, issued, after int64) Obj {
	byGroup := map[string][]any{}
	var order []string
	sorted := append([]node(nil), ns...)
	for i := 1; i < len(sorted); i++ { // members sorted by node (section 4.2), so a vector breaks only what it names
		for j := i; j > 0 && sorted[j].id < sorted[j-1].id; j-- {
			sorted[j], sorted[j-1] = sorted[j-1], sorted[j]
		}
	}
	for _, n := range sorted {
		if _, ok := byGroup[n.group]; !ok {
			order = append(order, n.group)
		}
		byGroup[n.group] = append(byGroup[n.group], n.member(f))
	}
	sortStrings(order)
	var groups []any
	for _, gid := range order {
		groups = append(groups, Obj{"id": gid, "members": byGroup[gid]})
	}
	t := Obj{"v": 1, "typ": nsTopology, "fleet": f.id, "serial": serial, "issued": issued, "not_after": after, "groups": groups}
	if prev != "" {
		t["prev"] = prev
	}
	return t
}

func (g *Gen) topologyVectors() {
	a, b := g.fleetA, g.fleetB
	g1 := Enc(a.manifest(1, "", tG1Issued, tG1After))
	iss, aft := int64(tG1Issued+86400), int64(tG1Issued+86400+365*86400)
	ns := g.nodes(a)
	t1 := topology(a, ns, 1, "", iss, aft)
	p1 := Enc(t1)
	g.context("fleet-a-t0", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1), "manifests": []string{B64(g1)}})
	ctx := "fleet-a-t0"
	k1, k2 := a.topo[0], a.topo[1]

	// Generic matrix.
	big := make([]node, 65)
	for i := range big {
		big[i] = node{id: "n" + itoa(i), group: "g" + twoDigits(i/10) + itoa(i%10), host: g.kr.Ed("host-a-cap"+itoa(i), "host"),
			log: g.kr.Ed("log-a-cap"+itoa(i), "log"), listen: []string{"10.9." + itoa(i) + ".1:22"}, egress: []string{"10.9." + itoa(i) + ".1"}}
	}
	long := ns[0]
	m0 := long.member(a).with("log_vkey", strings.Repeat("v", 513))
	withMember := func(i int, m Obj) Obj { // t1 with node i's member object replaced
		groups := t1["groups"].([]any)
		out := make([]any, len(groups))
		idx := 0
		for gi, gr := range groups {
			grp := gr.(Obj)
			mem := grp["members"].([]any)
			nm := make([]any, len(mem))
			for mi := range mem {
				if idx == i {
					nm[mi] = m
				} else {
					nm[mi] = mem[mi]
				}
				idx++
			}
			out[gi] = grp.with("members", nm)
		}
		return t1.with("groups", out)
	}
	g.matrix(&objSpec{
		object: "topology", ns: nsTopology, ctx: ctx, base: t1,
		signers: []*Key{k1, k2}, thresholdCode: reason.SigThreshold,
		otherRole: a.role["bundle"], otherFleet: []*Key{b.topo[0], b.topo[1]},
		payloadCap: 262144,
		arrayOver:  topology(a, big, 1, "", iss, aft), arrayDesc: "65 groups where the cap is 64",
		stringOver: withMember(0, m0), stringDesc: "a log_vkey of 513 characters (vkey limit 512)",
		setUnsorted: withMember(0, ns[0].member(a).with("listen", []string{ns[0].listen[1], ns[0].listen[0]})), setDesc: "a listen set out of order",
		wrongFleet: t1.with("fleet", b.id), wrongFleetDesc: "fleet of another fleet, signed by topology keys of the context",
		required: "groups", wrongType: t1.with("serial", "1"),
		issued: iss, after: aft, cases: []string{"W1", "W2", "W3"},
	})

	sign := func(p []byte, keys ...*Key) []byte {
		sigs := make([][]byte, len(keys))
		for i, k := range keys {
			sigs[i] = SSHSig(k, nsTopology, p, SigOpt{})
		}
		return Envelope(p, sigs...)
	}
	add := func(class, slug, desc, c string, in []byte, code string, cases ...string) {
		g.add(&Vector{Object: "topology", Class: class, Slug: slug, Desc: desc, Context: c, Op: "load", Input: in, Reason: code, Cases: cases})
	}
	ok := func(slug, desc string, t Obj, cases ...string) {
		add("valid", slug, desc, ctx, sign(Enc(t), k1, k2), "", cases...)
	}
	bad := func(slug, desc string, t Obj, code string, cases ...string) {
		add("invalid", slug, desc, ctx, sign(Enc(t), k1, k2), code, cases...)
	}

	// The topology row of section 17.4.
	add("invalid", "signed-k-minus-1", "signed by one topology key where k is 2", ctx, sign(p1, k1), reason.SigThreshold, "H2")
	add("invalid", "signed-by-bundle-key", "signed by the bundle key", ctx, sign(p1, a.role["bundle"]), reason.SigKeyUnknown, "H2")
	bad("log-vkey-other-origin", "a log_vkey named under another origin", withMember(0, ns[0].member(a).with("log_vkey", VKey("logs.b.example/jumpcheck/"+a.id+"/node-1", 0x01, ns[0].log.Pub))), reason.FieldInvalid, "V1")
	bad("log-vkey-other-node", "a log_vkey named for another node", withMember(0, ns[0].member(a).with("log_vkey", VKey(a.origin+"/node-2", 0x01, ns[0].log.Pub))), reason.FieldInvalid, "V1")
	dup := append([]node(nil), ns...)
	dup = append(dup, node{id: "node-1", group: "inner", host: g.kr.Ed("host-a-dup", "host"), log: g.kr.Ed("log-a-dup", "log"),
		listen: []string{"10.0.2.99:22"}, egress: []string{"10.0.2.99"}})
	bad("node-in-two-groups", "one node id in two groups", topology(a, dup, 1, "", iss, aft), reason.FieldInvalid, "H2")
	swapped := func(groups bool) Obj {
		gs := append([]any(nil), t1["groups"].([]any)...)
		if groups {
			gs[0], gs[1] = gs[1], gs[0]
		} else {
			g0 := gs[0].(Obj)
			ms := append([]any(nil), g0["members"].([]any)...)
			ms[0], ms[1] = ms[1], ms[0]
			gs[0] = g0.with("members", ms)
		}
		return t1.with("groups", gs)
	}
	bad("members-unsorted", "the members of a group out of node order", swapped(false), reason.FieldInvalid, "W1")
	bad("groups-unsorted", "the groups out of id order", swapped(true), reason.FieldInvalid, "W1")
	eg := append([]node(nil), ns...)
	eg[2].egress = set("10.0.1.10", "[fd00::210]") // node-3 (inner) reuses node-1's (edge) egress address
	bad("egress-in-two-groups", "an egress address in two groups", topology(a, eg, 1, "", iss, aft), reason.FieldInvalid, "T5")
	bad("host-key-is-manifest-key", "a host key equal to the bundle key", withMember(0, ns[0].member(a).with("host_key", a.role["bundle"].FP())), reason.FieldInvalid, "H2")
	bad("host-key-twice", "one host key for two members", withMember(1, ns[1].member(a).with("host_key", ns[0].host.FP())), reason.FieldInvalid, "H2")
	bad("log-key-twice", "one log key for two members", withMember(1, ns[1].member(a).with("log_vkey", VKey(a.origin+"/node-2", 0x01, ns[0].log.Pub))), reason.FieldInvalid, "V1")
	bad("log-key-is-ctl-log-key", "a node log key equal to the ctl log key", withMember(0, ns[0].member(a).with("log_vkey", VKey(a.origin+"/node-1", 0x01, a.ctlLog.Pub))), reason.FieldInvalid, "V1")
	bo, bk := g.bastionEntry(a)
	ok("bastion", "a topology with one bastion adapter (J13)", t1.with("bastions", []any{bo}), "V5")
	bad("bastion-log-vkey-other-name", "a bastion log_vkey named for another log", t1.with("bastions", []any{bo.with("log_vkey", VKey(a.origin+"/bst-other", 0x01, bk.Pub))}), reason.FieldInvalid, "V5")
	bad("bastion-log-key-is-member-log-key", "a bastion log key equal to node-1's", t1.with("bastions", []any{bo.with("log_vkey", VKey(a.origin+"/bst-ovh", 0x01, ns[0].log.Pub))}), reason.FieldInvalid, "V5")
	bad("bastion-id-not-bastion-form", "a bastion id without the bst- prefix", t1.with("bastions", []any{bo.with("id", "ovh")}), reason.FieldInvalid, "V5")
	bad("bastion-source-reserved", "a bastion of a reserved source (warpgate)", t1.with("bastions", []any{bo.with("source", "warpgate")}), reason.FieldInvalid, "V5")
	bad("member-id-bastion-form", "a node id in the bastion form", withMember(0, ns[0].member(a).with("node", "bst-x", "log_vkey", VKey(a.origin+"/bst-x", 0x01, ns[0].log.Pub))), reason.FieldInvalid, "V5")
	bad("window-401-days", "issued to not_after of 401 days", t1.with("not_after", iss+401*86400), reason.LifetimeExceeded, "W1")
	g.question("A topology window over 400 days is given lifetime_exceeded (step 9), as for the other objects with a cap.")

	// State: chain against a stored topology.
	t2 := topology(a, ns, 2, Digest(p1), iss+86400, aft)
	p2 := Enc(t2)
	g.context("fleet-a-t2", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1), "manifests": []string{B64(g1)}, "topologies": []string{B64(p1), B64(p2)}})
	add("invalid", "serial-rollback", "the serial 1 topology presented after serial 2", "fleet-a-t2", sign(p1, k1, k2), reason.SerialRollback, "H2")
	add("invalid", "serial-conflict", "serial 2 again with other bytes", "fleet-a-t2", sign(Enc(t2.with("not_after", aft-86400)), k1, k2), reason.SerialConflict, "H2")
	t3 := topology(a, ns, 3, Digest(p2), iss+2*86400, aft)
	g.context("fleet-a-t1", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1), "manifests": []string{B64(g1)}, "topologies": []string{B64(p1)}})
	add("valid", "next-serial", "serial 2 after serial 1 with prev", "fleet-a-t1", sign(p2, k1, k2), "", "H2")
	add("invalid", "serial-skipped", "serial 3 directly after serial 1", "fleet-a-t1", sign(Enc(t3), k1, k2), reason.ManifestChain, "H2")
	add("invalid", "prev-wrong", "serial 2 whose prev is not the stored topology", "fleet-a-t1", sign(Enc(t2.with("prev", Digest([]byte("x")))), k1, k2), reason.ManifestChain, "H2")
	// A log is pinned to one key: a member's log_vkey never changes along the chain, also after the member left
	// (red team 2026-12-12 R6; a re-enrolled node gets a new node id).
	rekeyed := append([]node(nil), ns...)
	rekeyed[0].log = g.kr.Ed("log-"+a.name+"-node-1-rekeyed", "log")
	add("invalid", "log-key-changed", "serial 2 gives node-1 another log_vkey", "fleet-a-t1", sign(Enc(topology(a, rekeyed, 2, Digest(p1), iss+86400, aft)), k1, k2), reason.FieldInvalid, "H2")
	without := topology(a, ns[1:], 2, Digest(p1), iss+86400, aft)
	pw := Enc(without)
	g.context("fleet-a-t2-without-node-1", Obj{"now": tNow, "skew_s": skew, "fleet": a.id, "genesis": Digest(g1), "manifests": []string{B64(g1)}, "topologies": []string{B64(p1), B64(pw)}})
	add("invalid", "log-key-changed-after-removal", "node-1 left at serial 2 and returns at serial 3 with another log_vkey", "fleet-a-t2-without-node-1", sign(Enc(topology(a, rekeyed, 3, Digest(pw), iss+2*86400, aft)), k1, k2), reason.FieldInvalid, "H2")
	add("valid", "member-returns-same-log-key", "node-1 left at serial 2 and returns at serial 3 with its log_vkey", "fleet-a-t2-without-node-1", sign(Enc(topology(a, ns, 3, Digest(pw), iss+2*86400, aft)), k1, k2), "", "H2")

	// Addresses (section 2), IPv4 and IPv6, as listen and as egress.
	ok("ipv6-only-member", "a member with IPv6 listen and egress only", withMember(0, ns[0].member(a).with("listen", []string{"[fd00::110]:22"}, "egress", []string{"[fd00::110]"})), "T5")
	ok("ipv4-only-member", "a member with IPv4 listen and egress only", withMember(0, ns[0].member(a).with("listen", []string{"10.0.1.10:22"}, "egress", []string{"10.0.1.10"})), "T5")
	for _, c := range []struct{ slug, addr string }{
		{"v6-single-zero-not-compressed", "fd00:0:1:1:1:1:1:1"},
		{"v6-longest-run-compressed", "fd00:0:0:1::1"},
		{"v6-tie-first-run-compressed", "fd00::1:0:0:1:1"},
		{"v6-full-width-groups", "fd00:1234:5678:9abc:def0:1234:5678:9abc"},
	} {
		if netip.MustParseAddr(c.addr).String() != c.addr {
			panic("vecgen: not RFC 5952 canonical: " + c.addr)
		}
		ok("addr-"+c.slug, "canonical IPv6 "+c.addr+" as listen and egress", withMember(0, ns[0].member(a).with("listen", []string{"[" + c.addr + "]:22"}, "egress", []string{"[" + c.addr + "]"})), "T5")
	}
	refused := refusedAddrs
	for _, r := range refused {
		bad("listen-"+r.slug, "listen "+r.addr+":22 ("+r.why+")", withMember(0, ns[0].member(a).with("listen", set(r.addr+":22", ns[0].listen[1]))), reason.TargetInvalid, "T5")
		bad("egress-"+r.slug, "egress "+r.addr+" ("+r.why+")", withMember(0, ns[0].member(a).with("egress", set(r.addr, ns[0].egress[1]))), reason.TargetInvalid, "T5")
	}
	for _, c := range []struct{ slug, t, why string }{
		{"port-0", "10.0.1.10:0", "port 0"}, {"port-65536", "10.0.1.10:65536", "port above 65535"},
		{"port-leading-zero", "10.0.1.10:022", "a leading zero in the port"}, {"port-missing", "10.0.1.10", "no port"},
		{"v6-port-0", "[fd00::110]:0", "port 0"}, {"v6-port-missing", "[fd00::110]", "no port"},
		{"v6-port-no-brackets", "fd00::110:22", "IPv6 target without brackets"},
	} {
		bad("listen-"+c.slug, "listen "+c.t+" ("+c.why+")", withMember(0, ns[0].member(a).with("listen", []string{c.t})), reason.TargetInvalid, "T5")
	}
	g.question("Documentation ranges are read as 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and " +
		"3fff::/20 (RFC 9637); section 2 names the class, not the list.")
	g.question("An IPv6 address with an embedded dotted quad is canonical only in the IPv4-mapped form (RFC 5952 " +
		"section 5); `[fd00::10.0.0.1]` is refused as non-canonical, and `[::a00:1]` is refused as IPv4-compatible.")
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// addrRef is an address that section 2 refuses, with the reason it is refused.
type addrRef struct{ slug, addr, why string }

// refusedAddrs: every refused address class of section 2, IPv4 and IPv6.
var refusedAddrs = []addrRef{
	{"v4-unspecified", "0.0.0.0", "unspecified"}, {"v4-this-network", "0.1.2.3", "0.0.0.0/8"},
	{"v4-loopback", "127.0.0.1", "loopback"}, {"v4-loopback-other", "127.1.2.3", "loopback range"},
	{"v4-multicast", "224.0.0.1", "multicast"}, {"v4-broadcast", "255.255.255.255", "broadcast"},
	{"v4-link-local", "169.254.1.1", "link-local"},
	{"v4-doc-1", "192.0.2.1", "documentation"}, {"v4-doc-2", "198.51.100.1", "documentation"}, {"v4-doc-3", "203.0.113.1", "documentation"},
	{"v4-leading-zero-first", "010.0.0.1", "leading zero"}, {"v4-leading-zero-last", "1.2.3.04", "leading zero"},
	{"v4-three-octets", "10.0.1", "three octets"}, {"v4-octet-256", "10.0.1.256", "octet above 255"},
	{"v6-unspecified", "[::]", "unspecified"}, {"v6-loopback", "[::1]", "loopback"},
	{"v6-link-local", "[fe80::1]", "link-local"}, {"v6-multicast", "[ff02::1]", "multicast"},
	{"v6-v4-mapped", "[::ffff:10.0.0.1]", "IPv4-mapped"}, {"v6-v4-compatible", "[::a00:1]", "IPv4-compatible"},
	{"v6-doc", "[2001:db8::1]", "documentation 2001:db8::/32"}, {"v6-doc-3fff", "[3fff::1]", "documentation 3fff::/20"},
	{"v6-zone-id", "[fe80::1%eth0]", "zone id"}, {"v6-zone-id-ula", "[fd00::1%1]", "zone id on a unique local address"},
	{"v6-upper-case", "[FD00::1]", "upper case"}, {"v6-uncompressed", "[fd00:0:0:0:0:0:0:1]", "zeros not compressed"},
	{"v6-zero-group-kept", "[fd00::0:1]", "a zero group beside ::"}, {"v6-single-zero-compressed", "[fd00::1:1:1:1:1:1]", ":: for one zero group"},
	{"v6-shorter-run-compressed", "[fd00:0:0:1::1:1]", ":: on the second of two equal runs"},
	{"v6-longest-run-not-compressed", "[fd00::1:0:0:0:1]", ":: on the shorter run"},
	{"v6-leading-zero", "[fd00::01]", "a leading zero in a group"}, {"v6-no-brackets", "fd00::1", "no brackets"},
	{"v6-mixed-notation-ula", "[fd00::10.0.0.1]", "dotted quad outside mapped form"},
}
