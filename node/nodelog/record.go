package nodelog

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

// ForNode opens the audit log of the node whose state is st, in dir, and returns it with the record writer for
// node.Config.Record. The log key must be the one the topology names for this node: a log signed with another key
// would verify for nobody. The origin, the audit key and the state of the epoch leaf come from the accepted
// manifest, topology and bundle.
func ForNode(st *objects.FleetState, dir string, logKey ed25519.PrivateKey, limit, reserve int64) (*Log,
	func(jcss.Obj) error, error) {
	man, err := st.Stored()
	if err != nil || man == nil {
		return nil, nil, errors.New("nodelog: no accepted manifest")
	}
	topo, err := st.StoredTopology()
	if err != nil || topo == nil {
		return nil, nil, errors.New("nodelog: no accepted topology")
	}
	b := st.Node.Bundle
	if b == nil {
		return nil, nil, errors.New("nodelog: no bundle in force")
	}
	origin := man.Origin + "/" + b.Node
	named := false
	for _, m := range topo.Members {
		named = named || m.Node == b.Node && m.LogKey != nil && m.LogKey.Name == origin &&
			string(m.LogKey.Raw) == string(logKey.Public().(ed25519.PublicKey))
	}
	if !named {
		return nil, nil, errors.New("nodelog: the log key is not the log_vkey the topology names for this node")
	}
	audit, err := objects.AuditPublicKey(man.V)
	if err != nil {
		return nil, nil, fmt.Errorf("nodelog: audit_key: %w", err)
	}
	serial := func(name string) uint64 {
		o, _ := b.Policy.Get(name)
		v, _ := o.Get("serial")
		return uint64(v.Num)
	}
	var mu sync.Mutex // guards cur: the state in force, as the last bundle_apply record gave it
	cur := State{BundleSerial: b.Serial, BundleDigest: objects.Digest(b.Payload),
		ManifestSerial: serial("manifest"), TopologySerial: serial("topology")}
	l, err := Open(Config{Dir: dir, Fleet: st.Fleet, Node: b.Node, Origin: origin, LogKey: logKey,
		Audit: audit, Cap: limit, Reserve: reserve, State: func() State {
			mu.Lock()
			defer mu.Unlock()
			return cur
		}})
	if err != nil {
		return nil, nil, err
	}
	record := func(r jcss.Obj) error {
		kind, _ := r["kind"].(string)
		if kind == "bundle_apply" { // the leaf's clear state is the state this record brings in
			mu.Lock()
			cur = State{BundleSerial: uint64(r["serial"].(int64)), BundleDigest: r["digest"].(string),
				ManifestSerial: uint64(r["manifest_serial"].(int64)), TopologySerial: uint64(r["topology_serial"].(int64))}
			mu.Unlock()
		}
		rec, err := jcss.Encode(r)
		if err != nil {
			return err
		}
		_, err = l.Append(rec, For(kind))
		return err
	}
	return l, record, nil
}
