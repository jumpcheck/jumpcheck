package ceremony

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/node"
	"golang.org/x/crypto/ssh"
)

// Member is a member request: what a node host sends to the topology key holders, so nobody retypes a fingerprint
// (a role walkthrough).
type Member struct {
	Node    string   `json:"node"`
	HostKey string   `json:"host_key"` // OpenSSH public key line of the node's host key
	LogKey  string   `json:"log_key"`  // OpenSSH public key line of the node's log key
	Listen  []string `json:"listen"`
	Egress  []string `json:"egress"`
}

func keyLine(file string) (*objects.Key, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return nil, fmt.Errorf("%s: not an OpenSSH public key line", file)
	}
	k, err := objects.ParseKey(f[0] + " " + f[1])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if strings.HasPrefix(f[0], "sk-") {
		return nil, fmt.Errorf("%s: a node's host and log keys are software ssh-ed25519 keys on the node", file)
	}
	return k, nil
}

// MakeMember writes a member request from the node's own key files and addresses.
func MakeMember(nodeID, hostKeyFile, logKeyFile string, listen, egress []string, out string) (*Member, error) {
	hk, err := keyLine(hostKeyFile)
	if err != nil {
		return nil, err
	}
	lk, err := keyLine(logKeyFile)
	if err != nil {
		return nil, err
	}
	if string(hk.Raw) == string(lk.Raw) {
		return nil, errors.New("the host key and the log key must be two different keys")
	}
	if len(listen) < 1 || len(listen) > 4 || len(egress) < 1 || len(egress) > 4 {
		return nil, errors.New("give 1 to 4 listen addresses (address:port) and 1 to 4 egress addresses: the " +
			"egress address is the one the next node sees, the public one behind 1:1 NAT")
	}
	m := &Member{Node: nodeID, HostKey: hk.Line, LogKey: lk.Line, Listen: listen, Egress: egress}
	if err := memberAddrs(m); err != nil {
		return nil, err
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return m, writeAtomic(out, append(b, '\n'))
}

// memberAddrs checks a member's addresses with the node's own rules, on the node host and again at the topology
// ceremony, naming the node, the field and the value (UX run U8: a documentation address was accepted here and
// refused only later, without saying which node).
func memberAddrs(m *Member) error {
	for _, a := range m.Listen {
		if !objects.ParseTarget(a) {
			host, port := a, ""
			if i := strings.LastIndexByte(a, ':'); i > 0 && !strings.HasSuffix(a, "]") {
				host, port = a[:i], a[i+1:]
			}
			why := addrWhy(host)
			if why == "" {
				why = "the port " + safe(port) + " is not 1 to 65535, written without leading zeros"
			}
			return fmt.Errorf("node %s: listen address %q is refused: %s. A listen address is address:port",
				m.Node, safe(a), why)
		}
	}
	for _, a := range m.Egress {
		if _, ok := objects.ParseAddress(a); !ok {
			return fmt.Errorf("node %s: egress address %q is refused: %s", m.Node, safe(a), addrWhy(a))
		}
	}
	return nil
}

// addrWhy says why the node refuses an address, or "" when it accepts it: the one rule it breaks, not the list.
func addrWhy(s string) string {
	if _, ok := objects.ParseAddress(s); ok {
		return ""
	}
	text, v6 := s, strings.HasPrefix(s, "[")
	if v6 {
		text = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	}
	a, err := netip.ParseAddr(text)
	switch {
	case err != nil:
		return "it is not an IP address (IPv4 dotted quad, or IPv6 in brackets)"
	case a.Is6() != v6:
		return "an IPv6 address is written in brackets, an IPv4 address without"
	case a.String() != text || a.Zone() != "":
		return "it is not written canonically: write it as " + a.WithZone("").String()
	}
	for _, r := range []struct{ p, what string }{
		{"192.0.2.0/24", "documentation"}, {"198.51.100.0/24", "documentation"}, {"203.0.113.0/24", "documentation"},
		{"2001:db8::/32", "documentation"}, {"3fff::/20", "documentation"}, {"0.0.0.0/8", "this-network"},
		{"255.255.255.255/32", "broadcast"}, {"::/96", "IPv4-compatible IPv6"},
	} {
		if p := netip.MustParsePrefix(r.p); p.Contains(a) {
			return fmt.Sprintf("it is a %s address (%s), which the node refuses; use the address the node really has",
				r.what, r.p)
		}
	}
	return "it is a loopback, link-local, multicast, unspecified or IPv4-mapped address, which the node refuses"
}

func readMember(dir, id string) (*Member, error) {
	b, err := readCapped(filepath.Join(dir, "members", id+".json"))
	if err != nil {
		return nil, fmt.Errorf("no member request for node %s: on its host run `jumpcheck-ceremony member` and copy "+
			"the file to %s", id, filepath.Join(dir, "members", id+".json"))
	}
	var m Member
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("members/%s.json: %w", id, err)
	}
	if m.Node != id {
		return nil, fmt.Errorf("members/%s.json is the request of node %s", id, m.Node)
	}
	if err := memberAddrs(&m); err != nil {
		return nil, fmt.Errorf("members/%s.json: %w", id, err)
	}
	return &m, nil
}

// BuildTopology makes the next topology payload from the plan's nodes and their member requests, checked against
// the newest verified manifest with the node's rules, and writes topologies/NNNN.json and its summary.
func BuildTopology(dir string, p *Plan, now int64) (int, []byte, string, error) {
	st, err := Collect(dir, p)
	if err != nil {
		return 0, nil, "", err
	}
	man, err := st.State.Stored()
	if err != nil || man == nil {
		return 0, nil, "", errors.New("no verified manifest yet: finish the root ceremony first")
	}
	for _, h := range st.Heads {
		if !h.Done {
			return 0, nil, "", fmt.Errorf("%s %d is not finished (%s): collect its signatures first",
				ChainKind(h.Chain), h.Serial, h.Waiting)
		}
	}
	prevN, prev := chainHead(dir, "topologies")
	groups := map[string][]any{}
	var order []string
	nodes := append([]NodePlan(nil), p.Nodes...)
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	for _, n := range nodes {
		m, err := readMember(dir, n.ID)
		if err != nil {
			return 0, nil, "", err
		}
		hk, err := objects.ParseKey(m.HostKey)
		if err != nil {
			return 0, nil, "", fmt.Errorf("members/%s.json host key: %w", n.ID, err)
		}
		lk, err := objects.ParseKey(m.LogKey)
		if err != nil {
			return 0, nil, "", fmt.Errorf("members/%s.json log key: %w", n.ID, err)
		}
		listen, egress := append([]string(nil), m.Listen...), append([]string(nil), m.Egress...)
		sort.Strings(listen)
		sort.Strings(egress)
		if _, ok := groups[n.Group]; !ok {
			order = append(order, n.Group)
		}
		groups[n.Group] = append(groups[n.Group], jcss.Obj{"node": n.ID,
			"host_key": objects.Fingerprint(hk.Pub.Marshal()),
			"log_vkey": vkey(man.Origin+"/"+n.ID, objects.VkeyLog, lk.Raw), "listen": listen, "egress": egress})
	}
	sort.Strings(order)
	var gs []any
	for _, g := range order {
		gs = append(gs, jcss.Obj{"id": g, "members": groups[g]})
	}
	t := jcss.Obj{"v": 1, "typ": NSTopology, "fleet": man.Fleet, "serial": prevN + 1, "issued": now,
		"not_after": now + int64(p.TopologyDays)*86400, "groups": gs}
	if prevN > 0 {
		t["prev"] = objects.Digest(prev)
	}
	payload, err := jcss.Encode(t)
	if err != nil {
		return 0, nil, "", fmt.Errorf("topology: a value is not printable ASCII: %w", err)
	}
	if _, err := objects.CheckTopologyPayload(man, payload); err != nil {
		return 0, nil, "", fmt.Errorf("the node would refuse this topology (an egress address in two groups, or a "+
			"node key that is already in a manifest slot): %w", err)
	}
	summary := topologySummary(p, prev, payload)
	base := filepath.Join(dir, "topologies", pad4(prevN+1))
	if err := writeAtomic(base+".json", payload); err != nil {
		return 0, nil, "", err
	}
	if err := writeAtomic(base+".summary.txt", []byte(summary)); err != nil {
		return 0, nil, "", err
	}
	return prevN + 1, payload, summary, nil
}

func topologySummary(p *Plan, prev, payload []byte) string {
	t, err := objects.TopologyOf(payload)
	if err != nil {
		return "topology does not parse\n"
	}
	old := map[string]objects.Member{}
	if prev != nil {
		if pt, err := objects.TopologyOf(prev); err == nil {
			for _, m := range pt.Members {
				old[m.Node] = m
			}
		}
	}
	site := map[string]string{}
	for _, n := range p.Nodes {
		site[n.ID] = n.Site
	}
	var b strings.Builder
	v, _ := objects.ParseTopology(payload)
	fmt.Fprintf(&b, "Fleet %s, topology %d", p.Label, t.Serial)
	if v != nil {
		iv, _ := v.V.Get("issued")
		nv, _ := v.V.Get("not_after")
		fmt.Fprintf(&b, ", valid %s to %s", day(int64(iv.Num)), day(int64(nv.Num)))
	}
	b.WriteString(".\n")
	for _, m := range t.Members {
		change := "joins"
		if o, ok := old[m.Node]; ok {
			change = "unchanged"
			if o.HostKey != m.HostKey || strings.Join(o.Egress, ",") != strings.Join(m.Egress, ",") ||
				strings.Join(o.Listen, ",") != strings.Join(m.Listen, ",") || o.Group != m.Group ||
				!bytes.Equal(o.LogKey.Raw, m.LogKey.Raw) { // a new log key is a change too (red team CT-12)
				change = "changes"
			}
			delete(old, m.Node)
		}
		fmt.Fprintf(&b, "%s (%s, group %s) %s: listens on %s, dials from %s, host key %s, log key %s.\n", m.Node,
			site[m.Node], m.Group, change, strings.Join(m.Listen, ", "), strings.Join(m.Egress, ", "), m.HostKey,
			logFP(m.LogKey.Raw))
	}
	gone := make([]string, 0, len(old))
	for n := range old {
		gone = append(gone, n)
	}
	sort.Strings(gone)
	for _, n := range gone {
		fmt.Fprintf(&b, "%s leaves the fleet.\n", n)
	}
	fmt.Fprintf(&b, "Digest: %s\nRead aloud: %s\n", objects.Digest(payload), aloud(objects.Digest(payload)))
	b.WriteString("Each signer checks it with `jumpcheck-ceremony show <file>` on their own device before signing.\n")
	return b.String()
}

// NodeFile writes the node file for one node: the pinned fleet and genesis, both chains and the node's newest
// bundle, and checks it with the node's own loader at time now.
func NodeFile(dir string, p *Plan, nodeID string, skew, now int64, out string) error {
	st, err := Collect(dir, p)
	if err != nil {
		return err
	}
	for _, h := range st.Heads {
		if !h.Done {
			return fmt.Errorf("%s %d is not finished (%s)", ChainKind(h.Chain), h.Serial, h.Waiting)
		}
	}
	genesis, _ := Genesis(dir)
	f := node.File{Fleet: st.State.Fleet, Genesis: genesis, Skew: skew, Node: nodeID, Version: node.Version}
	for _, chain := range []string{"manifests", "topologies"} {
		n, _ := chainHead(dir, chain)
		for s := 1; s <= n; s++ {
			env, err := readEnvelope(filepath.Join(dir, chain, pad4(s)+".json"))
			if err != nil {
				return err
			}
			if chain == "manifests" {
				f.Manifests = append(f.Manifests, env)
			} else {
				f.Topologies = append(f.Topologies, env)
			}
		}
	}
	if len(f.Topologies) == 0 {
		return errors.New("no topology yet: run the topology ceremony first")
	}
	bf, err := newestBundleFile(dir, nodeID)
	if err != nil {
		return err
	}
	if f.Bundle, err = os.ReadFile(bf); err != nil { // bundles are stored as whole envelopes (the signer's output)
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if _, err := node.Load(b, now); err != nil {
		return fmt.Errorf("the node would refuse this node file: %w", err)
	}
	return writeAtomicMode(out, append(b, '\n'), 0o600)
}

func readEnvelope(file string) ([]byte, error) {
	payload, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var blobs [][]byte
	for _, a := range sigFiles(file) {
		b, err := decodeArmor(a)
		if err != nil {
			continue // not a signature at all; collect has verified the chain from the good ones (CT-16)
		}
		blobs = append(blobs, b)
	}
	if len(blobs) == 0 {
		return nil, fmt.Errorf("%s has no signatures", file)
	}
	return encodeEnvelope(payload, blobs), nil
}

func newestBundleFile(dir, nodeID string) (string, error) {
	es, _ := filepath.Glob(filepath.Join(dir, "bundles", nodeID, "*.json"))
	best, file := 0, ""
	for _, e := range es {
		n, err := strconv.Atoi(strings.TrimSuffix(filepath.Base(e), ".json"))
		if err == nil && n > best {
			best, file = n, e
		}
	}
	if file == "" {
		return "", fmt.Errorf("no bundle for node %s yet (bundles/%s/<serial>.json): the signer makes it "+
			"(ceremony toolset build step 3)", nodeID, nodeID)
	}
	return file, nil
}

// logFP is the SHA256 fingerprint of a node's Ed25519 log key, as ssh-keygen -lf prints it for the key file the
// node console shows, so the holders can compare it.
func logFP(raw []byte) string {
	k, err := ssh.NewPublicKey(ed25519.PublicKey(raw))
	if err != nil {
		return "(not an Ed25519 key)"
	}
	return ssh.FingerprintSHA256(k)
}
