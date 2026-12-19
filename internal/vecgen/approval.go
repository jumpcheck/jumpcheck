package vecgen

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"

	"golang.org/x/mod/sumdb/tlog"
)

const nsApproval = "jumpcheck-approval-v1"

// grantCut are the policy members outside the grant (SPEC-formats 5.1).
var grantCut = map[string]bool{"acceptances": true, "deny": true, "holders": true, "manifest": true, "topology": true}

// grantOf is the grant digest of JCS-S policy bytes, by cutting the members of grantCut out of the text (an
// implementation apart from the verifier's re-encoding). Bytes that are not a JCS-S object give the digest of the bytes.
func grantOf(pb []byte) string {
	out := cutMembers(pb, func(n string) bool { return !grantCut[n] })
	if out == nil {
		return Digest(pb)
	}
	return Digest(out)
}

// cutMembers is the JCS-S object pb with only the top-level members keep accepts, cut out of the text; nil when
// pb is not an object.
func cutMembers(pb []byte, keep func(string) bool) []byte {
	if len(pb) < 2 || pb[0] != '{' {
		return nil
	}
	out := []byte{'{'}
	i := 1
	for i < len(pb)-1 {
		start := i
		end := skipValue(pb, skipString(pb, i)+1) // name, colon, value
		if end < 0 || end > len(pb)-1 {
			return nil
		}
		name := string(pb[start+1 : skipString(pb, start)-1])
		if keep(name) {
			if len(out) > 1 {
				out = append(out, ',')
			}
			out = append(out, pb[start:end]...)
		}
		i = end
		if i < len(pb) && pb[i] == ',' {
			i++
		}
	}
	return append(out, '}')
}

// skipString returns the index after the JSON string starting at i (no escapes beyond \" and \\ matter here).
func skipString(b []byte, i int) int {
	for j := i + 1; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(b)
}

// skipValue returns the index after the JSON value starting at i, or -1.
func skipValue(b []byte, i int) int {
	depth := 0
	for j := i; j < len(b); j++ {
		switch b[j] {
		case '"':
			j = skipString(b, j) - 1
		case '{', '[':
			depth++
		case '}', ']':
			if depth == 0 {
				return j
			}
			depth--
			if depth == 0 {
				return j + 1
			}
		case ',':
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

// approvalTree is the root over entries and each entry's inclusion proof, with golang.org/x/mod/sumdb/tlog.
func approvalTree(entries []Obj) (string, [][]string) {
	s := &hashStore{}
	for i, e := range entries {
		hs, err := tlog.StoredHashes(int64(i), Enc(e), s)
		if err != nil {
			panic(err)
		}
		s.h = append(s.h, hs...)
	}
	n := int64(len(entries))
	root, err := tlog.TreeHash(n, s)
	if err != nil {
		panic(err)
	}
	proofs := make([][]string, len(entries))
	for i := range entries {
		p, err := tlog.ProveRecord(n, int64(i), s)
		if err != nil {
			panic(err)
		}
		proofs[i] = []string{}
		for _, h := range p {
			proofs[i] = append(proofs[i], "sha256:"+hex.EncodeToString(h[:]))
		}
	}
	return "sha256:" + hex.EncodeToString(root[:]), proofs
}

// approval is one approval: base carries seq, prev, issued, not_after and manifest; the tree over entries is added
// here. It returns the envelope signed by keys and, per entry, the four wrapper members.
func (f *fleet) approval(base Obj, entries []Obj, keys ...*Key) ([]byte, []Obj) {
	root, proofs := approvalTree(entries)
	p := Enc(Obj{"v": 1, "typ": nsApproval, "fleet": f.id}.merge(base).with("root", root, "size", len(entries)))
	sigs := make([][]byte, len(keys))
	for i, k := range keys {
		sigs[i] = SSHSig(k, nsApproval, p, SigOpt{})
	}
	env := Envelope(p, sigs...)
	members := make([]Obj, len(entries))
	for i, e := range entries {
		members[i] = Obj{"approval": B64(env), "approval_entry": e, "approval_index": i, "approval_proof": proofs[i]}
	}
	return env, members
}

// apEntry is the entry of one node: its group, the grant of policy bytes pb, and deny identities it may drop.
func apEntry(node, group string, pb []byte, removed ...any) Obj {
	if removed == nil {
		removed = []any{}
	}
	return Obj{"node": node, "group": group, "grant": grantOf(pb), "deny_removed": removed}
}

// apBase is an approval's own members: seq (prev for seq > 1 is a stand-in digest the node does not check),
// issued a day before the bundle's issued, 90 days of life, and the manifest the policy pb names.
func apBase(seq int, pb []byte, bundleIssued int64) Obj {
	o := Obj{"seq": seq, "issued": bundleIssued - 86400, "not_after": bundleIssued - 86400 + 90*86400}
	if seq > 1 {
		o["prev"] = Digest([]byte("approval " + itoa(seq-1)))
	}
	var p struct {
		Manifest struct {
			Serial int    `json:"serial"`
			Digest string `json:"digest"`
		} `json:"manifest"`
	}
	if json.Unmarshal(pb, &p) == nil && p.Manifest.Digest != "" {
		o["manifest"] = Obj{"serial": p.Manifest.Serial, "digest": p.Manifest.Digest}
	}
	return o
}

// approved returns the wrapper members of a one-entry approval at seq for node in group over policy bytes pb,
// signed by the fleet's maintainer key: what a signer attaches to every generated bundle.
func (f *fleet) approved(node, group string, pb []byte, seq int, issued int64) Obj {
	_, m := f.approval(apBase(seq, pb, issued), []Obj{apEntry(node, group, pb)}, f.role["maintainer"])
	return m[0]
}

// merge returns o with the members of m added.
func (o Obj) merge(m Obj) Obj {
	c := o.clone()
	for k, v := range m {
		c[k] = v
	}
	return c
}

// withAccs sets a policy's acceptances to the envelopes and its peers to their label bindings (SPEC-formats 5,
// draft 7 PA-6): label, peer, peer_genesis and the digest of peer_approvers and templates as present.
func withAccs(pol Obj, accs ...string) Obj {
	peers := []any{}
	for _, b := range accs {
		env, _ := base64.StdEncoding.DecodeString(b)
		var e struct {
			Payload string `json:"payload"`
		}
		if json.Unmarshal(env, &e) != nil {
			continue
		}
		pb, _ := base64.StdEncoding.DecodeString(e.Payload)
		var a struct {
			Label, Peer string
			Genesis     string `json:"peer_genesis"`
		}
		if json.Unmarshal(pb, &a) != nil {
			continue
		}
		peers = append(peers, Obj{"label": a.Label, "peer": a.Peer, "peer_genesis": a.Genesis,
			"terms": Digest(cutMembers(pb, func(n string) bool { return n == "peer_approvers" || n == "templates" }))})
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].(Obj)["label"].(string) < peers[j].(Obj)["label"].(string) })
	if accs == nil {
		accs = []string{}
	}
	return pol.with("acceptances", accs, "peers", peers)
}
