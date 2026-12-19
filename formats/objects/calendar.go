package objects

import (
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
	"golang.org/x/crypto/ssh"
)

// Due is one date in a fleet's calendar: when something signed stops working, what stops with it and who renews
// it (role walkthroughs, finding D: cliffs nobody watches).
type Due struct {
	At     int64    `json:"at"`
	What   string   `json:"what"` // manifest, topology, bundle_warn, bundle, acceptance, peer_ca, holder
	Name   string   `json:"name"` // the object in words: "bundle of node-1 (serial 4)", "holder alice (native)"
	Nodes  []string `json:"nodes,omitempty"`
	Effect string   `json:"effect"`
	Who    string   `json:"who"` // the manifest role whose keys renew it
	Level  string   `json:"level,omitempty"`
}

// VerifyFleetDir verifies a fleet directory (the auditor bundle layout) from the pinned genesis digest: every manifest
// and topology of the chain, each judged at its own issued time. It returns the state and the newest manifest and
// topology. It does not judge whether they are still in force: the caller compares not_after with its own time.
func VerifyFleetDir(fsys fs.FS, pinned string) (*FleetState, *Manifest, *Topology, error) {
	g1, err := fs.ReadFile(fsys, "manifests/0001.json")
	if err != nil {
		return nil, nil, nil, calErr("manifests/0001.json", bundleBad())
	}
	if Digest(g1) != pinned {
		return nil, nil, nil, calErr("manifests/0001.json", reason.New(reason.GenesisMismatch))
	}
	pv, err := jcss.Parse(g1, jcss.Options{MaxBytes: BundleCap})
	if err != nil {
		return nil, nil, nil, calErr("manifests/0001.json", err)
	}
	st := &FleetState{Fleet: str(pv, "fleet"), Genesis: pinned, Skew: auditorSkew}
	var man *Manifest
	var topo *Topology
	if err := eachEnvelope(fsys, "manifests", func(env []byte, issued int64) error {
		st.Now = issued
		m, err := VerifyManifest(st, env)
		if err == nil {
			st.Manifests, man = append(st.Manifests, m.Payload), m
		}
		return err
	}); err != nil {
		return nil, nil, nil, err
	}
	if err := eachEnvelope(fsys, "topologies", func(env []byte, issued int64) error {
		st.Now = issued
		t, err := VerifyTopology(st, env)
		if err == nil {
			st.Topologies, topo = append(st.Topologies, t.Payload), t
		}
		return err
	}); err != nil {
		return nil, nil, nil, err
	}
	return st, man, topo, nil
}

// Calendar verifies a fleet directory in the auditor bundle layout (SPEC-formats 10.7: manifests, topologies and
// bundles/<node>/<serial>.json) from the pinned genesis and lists every expiry in it, earliest first. Each object
// is verified at its own issued time, so an expired one is listed, not refused. Only each chain's newest manifest
// and topology and each node's newest bundle count: older ones are superseded. warn lists thresholds in days; an
// entry within one gets Level "<n>d" (the smallest), one at or before now "expired".
func Calendar(fsys fs.FS, pinned string, now int64, warn []int) ([]Due, error) {
	st, man, topo, err := VerifyFleetDir(fsys, pinned)
	if err != nil {
		return nil, err
	}
	var out []Due
	add := func(d Due) { out = append(out, d) }
	add(Due{At: num(man.V, "not_after"), What: "manifest", Name: "manifest (serial " + u(man.Serial) + ")",
		Effect: "no node applies a new bundle after this date; access stops as the bundles in force expire",
		Who:    "root (a root ceremony signs the next manifest)"})
	add(Due{At: num(topo.V, "not_after"), What: "topology", Name: "topology (serial " + u(topo.Serial) + ")",
		Effect: "no node applies a new bundle after this date; access stops as the bundles in force expire",
		Who:    "topology"})
	shared := map[string]*Due{} // acceptances, peer CAs and holders recur in every node's bundle: earliest wins
	share := func(key string, d Due, node string) {
		if p := shared[key]; p != nil {
			if d.At < p.At {
				p.At = d.At
			}
			p.Nodes = append(p.Nodes, node)
			return
		}
		d.Nodes = []string{node}
		shared[key] = &d
	}
	nodes, _ := fs.ReadDir(fsys, "bundles")
	for _, nd := range nodes {
		node := nd.Name()
		env, serial, err := newestBundle(fsys, node)
		if err != nil {
			return nil, err
		}
		if env == nil {
			continue
		}
		where := path.Join("bundles", node, strconv.FormatUint(serial, 10)+".json")
		e, err := envelope.Parse(env, BundleCap)
		if err != nil {
			return nil, calErr(where, err)
		}
		w, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: BundleCap})
		if err != nil {
			return nil, calErr(where, err)
		}
		nst := *st
		nst.Now = num(w, "issued")
		nst.Bundle = BundleContext{Node: node, Version: "65535.65535.65535"}
		nst.Node = NodeState{SIDs: map[string]bool{}, Spent: map[string]bool{}}
		b, err := VerifyBundle(&nst, nst.Bundle, env)
		if err != nil {
			return nil, calErr(where, err)
		}
		name := "bundle of " + node + " (serial " + u(b.Serial) + ")"
		stale := "the node reports feed_stale and keeps serving (on_stale serve)"
		if str(b.Policy, "on_stale") == "refuse" {
			stale = "the node reports feed_stale and refuses new sessions (on_stale refuse)"
		}
		add(Due{At: num(b.Wrapper, "warn_after"), What: "bundle_warn", Name: name, Nodes: []string{node},
			Effect: stale, Who: "bundle (the signer renews bundles; a stuck renewal shows here first)"})
		add(Due{At: num(b.Wrapper, "not_after"), What: "bundle", Name: name, Nodes: []string{node},
			Effect: "ticketed access through " + node + " stops and its live sessions close", Who: "bundle"})
		labels := map[string]string{} // peer fleet id -> its label, the prefix of its people's local names
		for _, a := range b.Acceptances {
			labels[a.Peer] = str(a.V, "label")
			if a.Withdrawn {
				continue
			}
			label := str(a.V, "label")
			share("acceptance/"+a.Peer, Due{At: num(a.V, "not_after"), What: "acceptance",
				Name:   "acceptance of " + label,
				Effect: label + "'s people can no longer enter", Who: "federation"}, node)
			cas, _ := a.V.Get("peer_cas")
			for i := range cas.Arr {
				c := &cas.Arr[i]
				fp := str(c, "ca")
				if k, _ := ParseKey(fp); k != nil {
					fp = ssh.FingerprintSHA256(k.Pub)
				}
				share("peer_ca/"+a.Peer+"/"+fp, Due{At: num(c, "refresh_after"), What: "peer_ca",
					Name:   "certificate authority " + fp + " of " + label,
					Effect: label + "'s certificates from this authority are refused (peer_ca_stale)",
					Who:    "federation (after " + label + " confirms the authority is still theirs)"}, node)
			}
		}
		for _, h := range b.Holders {
			who, owner := "enrolment", h.Principal
			if h.Fleet != st.Fleet {
				who, owner = labels[h.Fleet]+"'s enrolment officers (their fleet re-enrols)", labels[h.Fleet]+"/"+h.Principal
			}
			share("holder/"+h.Fleet+"/"+h.Principal+"/"+h.KeyFP, Due{At: h.NotAfter, What: "holder",
				Name:   "holder " + owner + " (" + h.Kind + ")",
				Effect: owner + "'s enrolled key stops working; re-enrol it", Who: who}, node)
		}
	}
	for _, d := range shared {
		sort.Strings(d.Nodes)
		add(*d)
	}
	ws := append([]int(nil), warn...)
	sort.Ints(ws)
	for i := range out {
		switch {
		case out[i].At <= now:
			out[i].Level = "expired"
		default:
			for _, w := range ws {
				if out[i].At-now <= int64(w)*86400 {
					out[i].Level = strconv.Itoa(w) + "d"
					break
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].At != out[j].At {
			return out[i].At < out[j].At
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// CalendarError says which file of the directory stopped the calendar.
type CalendarError struct {
	File string
	Err  error
}

func (e *CalendarError) Error() string { return e.File + ": " + e.Err.Error() }
func (e *CalendarError) Unwrap() error { return e.Err }

func calErr(file string, err error) error { return &CalendarError{File: file, Err: err} }

func u(n uint64) string { return strconv.FormatUint(n, 10) }

// eachEnvelope reads a chain directory (<serial as 4 digits>.json plus .sig, .sig.2 ...) from serial 1 until the
// first missing serial, and hands each envelope with its issued time to f.
func eachEnvelope(fsys fs.FS, dir string, f func(env []byte, issued int64) error) error {
	n := 0
	for serial := 1; ; serial++ {
		name := dir + "/" + pad4(serial) + ".json"
		payload, err := fs.ReadFile(fsys, name)
		if err != nil {
			break
		}
		var sigs [][]byte
		for i := 1; ; i++ {
			sn := name + ".sig"
			if i > 1 {
				sn += "." + strconv.Itoa(i)
			}
			a, err := fs.ReadFile(fsys, sn)
			if err != nil {
				break
			}
			blob, err := sshsig.DecodeArmor(a)
			if err != nil {
				return calErr(sn, err)
			}
			sigs = append(sigs, blob)
		}
		if len(sigs) == 0 {
			return calErr(name, bundleBad())
		}
		pv, err := jcss.Parse(payload, jcss.Options{MaxBytes: BundleCap})
		if err != nil {
			return calErr(name, err)
		}
		if err := f(envelope.Encode(payload, sigs...), num(pv, "issued")); err != nil {
			return calErr(name, err)
		}
		n++
	}
	if n == 0 {
		return calErr(dir+"/"+pad4(1)+".json", bundleBad())
	}
	return nil
}

// newestBundle returns the highest-serial bundle envelope under bundles/<node>/, or nil when there is none.
func newestBundle(fsys fs.FS, node string) ([]byte, uint64, error) {
	dir := path.Join("bundles", node)
	es, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, 0, calErr(dir, err)
	}
	var best uint64
	for _, e := range es {
		s, err := strconv.ParseUint(strings.TrimSuffix(e.Name(), ".json"), 10, 63)
		if err != nil || !strings.HasSuffix(e.Name(), ".json") || e.IsDir() {
			continue
		}
		if s > best {
			best = s
		}
	}
	if best == 0 {
		return nil, 0, nil
	}
	b, err := fs.ReadFile(fsys, path.Join(dir, u(best)+".json"))
	if err != nil {
		return nil, 0, calErr(dir, err)
	}
	return b, best, nil
}
