// Package apiserver is the controller's public API (ADR-0017, ADR-0018; api/openapi.json): the T0 resources and the
// read handshake of SPEC-formats 10.6. It serves stored bytes as they are; it never re-encodes a signed object.
package apiserver

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Log is one log as the controller stores it: the stored leaves in order, their leaf hashes, and the cosigned
// checkpoints in size order.
type Log struct {
	Leaves      [][]byte
	hashes      []merkle.Hash
	front       merkle.Frontier // the same tree, for the root of an upload in O(log n)
	Checkpoints []Checkpoint
}

// Checkpoint is a cosigned note, exact bytes, with the tree size read from its second line.
type Checkpoint struct {
	Size uint64
	Note []byte
}

// Heartbeat is a node's latest signed heartbeat envelope and the controller time it arrived.
type Heartbeat struct {
	Envelope []byte
	Received int64
}

// Witness is a hint for display; the manifest is the authority.
type Witness struct {
	VKey         string
	LastCosigned map[string]WitnessHead
}

// WitnessHead is the last tree size and time a witness cosigned for one log.
type WitnessHead struct {
	Size uint64 `json:"size"`
	Time int64  `json:"time"`
}

// Fleet is what the API serves for one fleet. Writers (AddLeaf, AddCheckpoint) take the write lock; the T0
// handlers read under the read lock, so a ledger can append while the API serves.
type Fleet struct {
	sync.RWMutex
	ID         string
	Logs       map[string]*Log
	Manifests  [][]byte // envelopes, serial order from 1
	Topologies [][]byte
	Witnesses  []Witness
	Heartbeats map[string]Heartbeat
	// Seen is the last accepted heartbeat's state per node (replay, rollback and consistency, SPEC-formats 8). In
	// memory only: after a controller restart the next heartbeat of each node is taken as its first.
	Seen        map[string]*objects.HeartbeatSeen
	hbIncidents map[string]uint64   // the size held at the last heartbeat incident per node (R9)
	rbIncidents map[string]uint64   // the boot count held at the last rollback incident per node (S5)
	hbRefused   map[string]string   // the last heartbeat refusal code logged per node
	seenAt      map[string][2]int64 // when and at which boot count a node's heartbeat state was last persisted (S5)
	KeyFiles    map[string][]byte   // "<log>/<epoch>" -> epoch key file, sealed to the audit key (SPEC-formats 10.1)
	// Pending is the newest checkpoint per opener or node log, signed by its log key, awaiting witnesses; a node's is
	// also stored under pending/ so it survives a restart.
	Pending map[string][]byte
	// Files are the static files as loaded (manifests/, topologies/, bundles/, readers/): the controller's part of
	// an export (SPEC-formats 10.7.2).
	Files map[string][]byte
	// Sink keeps what is appended to the fleet (leaves, checkpoints, key files) before the fleet's memory changes;
	// nil keeps them in memory only (tests).
	Sink Sink
	// uploading holds the nodes with an upload in progress (one at a time per node).
	uploading sync.Map
}

// Sink is durable storage for a fleet's appends. Put stores b at a slash-separated path relative to the fleet
// (the auditor bundle layout of SPEC-formats 10.7, and epochs/<log>/<epoch>.json for epoch key files) and returns
// only once it is durable;
// it never replaces a file with other bytes.
type Sink interface {
	Put(path string, b []byte) error
}

func (f *Fleet) put(path string, b []byte) error {
	if f.Sink == nil {
		return nil
	}
	return f.Sink.Put(path, b)
}

// AddKeyFile stores an epoch key file as a node or the ctl ledger hands it over.
func (f *Fleet) AddKeyFile(log string, epoch int64, file []byte) error {
	f.Lock()
	defer f.Unlock()
	return f.addKeyFile(log, epoch, file)
}

func (f *Fleet) addKeyFile(log string, epoch int64, file []byte) error {
	if err := f.put(keyFilePath(log, epoch), file); err != nil {
		return err
	}
	f.commitKeyFile(log, epoch, file)
	return nil
}

func keyFilePath(log string, epoch int64) string {
	return "epochs/" + log + "/" + strconv.FormatInt(epoch, 10) + ".json"
}

func leafPath(log string, idx uint64) string {
	return "logs/" + log + "/leaves/" + strconv.FormatUint(idx, 10) + ".json"
}

func pendingPath(log string, size uint64) string {
	return "pending/" + log + "/" + strconv.FormatUint(size, 10) + ".txt"
}

// commitKeyFile records a stored key file in memory (call under the write lock).
func (f *Fleet) commitKeyFile(log string, epoch int64, file []byte) {
	if f.KeyFiles == nil {
		f.KeyFiles = map[string][]byte{}
	}
	f.KeyFiles[log+"/"+strconv.FormatInt(epoch, 10)] = file
}

// setPending keeps note as the log's pending checkpoint unless a larger one is pending (call under the write lock).
func (f *Fleet) setPending(log string, note []byte, size uint64) {
	if f.Pending == nil {
		f.Pending = map[string][]byte{}
	}
	if n, err := noteSize(f.Pending[log]); err == nil && n > size {
		return
	}
	f.Pending[log] = note
}

// AddLeaf appends a stored leaf to a log, creating the log when needed. An error means nothing was appended.
func (f *Fleet) AddLeaf(log string, stored []byte) (uint64, error) {
	f.Lock()
	defer f.Unlock()
	return f.addLeaf(log, stored)
}

func (f *Fleet) addLeaf(log string, stored []byte) (uint64, error) {
	l := f.Logs[log]
	n := uint64(0)
	if l != nil {
		n = uint64(len(l.Leaves))
	}
	if err := f.put(leafPath(log, n), stored); err != nil {
		return 0, err
	}
	return f.commitLeaf(log, stored), nil
}

// commitLeaf appends a stored leaf in memory and returns its index (call under the write lock).
func (f *Fleet) commitLeaf(log string, stored []byte) uint64 {
	l := f.Logs[log]
	if l == nil {
		l = &Log{}
		f.Logs[log] = l
	}
	h := merkle.LeafHash(stored)
	l.Leaves = append(l.Leaves, stored)
	l.hashes = append(l.hashes, h)
	l.front.Append(h)
	return uint64(len(l.Leaves) - 1)
}

// AddCheckpoint records a cosigned note for a log. Notes must arrive in increasing size and cover only stored leaves.
func (f *Fleet) AddCheckpoint(log string, note []byte) error {
	f.Lock()
	defer f.Unlock()
	return f.addCheckpoint(log, note)
}

func (f *Fleet) addCheckpoint(log string, note []byte) error {
	l := f.Logs[log]
	if l == nil {
		return fmt.Errorf("checkpoint for unknown log %q", log)
	}
	size, err := noteSize(note)
	if err != nil {
		return err
	}
	if size > uint64(len(l.Leaves)) {
		return fmt.Errorf("log %s: checkpoint size %d beyond %d stored leaves", log, size, len(l.Leaves))
	}
	if n := len(l.Checkpoints); n > 0 && l.Checkpoints[n-1].Size >= size {
		return fmt.Errorf("log %s: checkpoint size %d not above %d", log, size, l.Checkpoints[n-1].Size)
	}
	if err := f.put("logs/"+log+"/checkpoints/"+strconv.FormatUint(size, 10)+".txt", note); err != nil {
		return err
	}
	l.Checkpoints = append(l.Checkpoints, Checkpoint{Size: size, Note: note})
	return nil
}

// Head returns a log's stored size and the Merkle root of its first size leaves, plus a copy of those leaf
// hashes, under the read lock.
func (f *Fleet) Head(log string, size uint64) (merkle.Hash, []merkle.Hash, bool) {
	f.RLock()
	defer f.RUnlock()
	l := f.Logs[log]
	if l == nil || size > uint64(len(l.hashes)) {
		return merkle.Hash{}, nil, false
	}
	hs := append([]merkle.Hash(nil), l.hashes[:size]...)
	return merkle.Root(hs), hs, true
}

// Leaf returns one stored leaf and the log's stored size, under the read lock.
func (f *Fleet) Leaf(log string, idx uint64) ([]byte, uint64, bool) {
	f.RLock()
	defer f.RUnlock()
	l := f.Logs[log]
	if l == nil || idx >= uint64(len(l.Leaves)) {
		return nil, 0, false
	}
	return l.Leaves[idx], uint64(len(l.Leaves)), true
}

// Size is a log's stored size.
func (f *Fleet) Size(log string) uint64 {
	f.RLock()
	defer f.RUnlock()
	if l := f.Logs[log]; l != nil {
		return uint64(len(l.Leaves))
	}
	return 0
}

// Checkpoints returns a copy of a log's published checkpoints.
func (f *Fleet) CheckpointList(log string) []Checkpoint {
	f.RLock()
	defer f.RUnlock()
	if l := f.Logs[log]; l != nil {
		return append([]Checkpoint(nil), l.Checkpoints...)
	}
	return nil
}

func noteSize(note []byte) (uint64, error) {
	lines := bytes.SplitN(note, []byte("\n"), 3)
	if len(lines) < 3 {
		return 0, fmt.Errorf("checkpoint note too short")
	}
	s := string(lines[1])
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("checkpoint size %q not canonical", s)
	}
	return strconv.ParseUint(s, 10, 63)
}

// LoadAuditorBundle builds a Fleet from the files of an auditor bundle (SPEC-formats 10.7), release included. It is
// for tests and the development server; it trusts nothing it is not asked to serve back byte for byte.
func LoadAuditorBundle(files map[string][]byte) (*Fleet, error) {
	var st struct {
		Fleet string `json:"fleet"`
	}
	if err := json.Unmarshal(files["statement.json"], &st); err != nil || st.Fleet == "" {
		return nil, fmt.Errorf("statement.json: no fleet")
	}
	f := &Fleet{ID: st.Fleet, Logs: map[string]*Log{}, Heartbeats: map[string]Heartbeat{}, Files: map[string][]byte{}}
	for p, b := range files {
		if isStatic(p) {
			f.Files[p] = b
		}
	}
	var err error
	if f.Manifests, err = chain(files, "manifests"); err != nil {
		return nil, err
	}
	if f.Topologies, err = chain(files, "topologies"); err != nil {
		return nil, err
	}
	leaves := map[string]map[uint64][]byte{}
	cps := map[string]map[uint64][]byte{}
	put := func(m map[string]map[uint64][]byte, log string, n uint64, b []byte) {
		if m[log] == nil {
			m[log] = map[uint64][]byte{}
		}
		m[log][n] = b
	}
	for p, b := range files {
		parts := strings.Split(p, "/")
		switch {
		case len(parts) == 4 && parts[0] == "logs" && parts[2] == "leaves":
			n, err := strconv.ParseUint(strings.TrimSuffix(parts[3], ".json"), 10, 63)
			if err != nil {
				return nil, fmt.Errorf("%s: bad index", p)
			}
			put(leaves, parts[1], n, b)
		case len(parts) == 4 && parts[0] == "logs" && parts[2] == "checkpoints":
			n, err := strconv.ParseUint(strings.TrimSuffix(parts[3], ".txt"), 10, 63)
			if err != nil {
				return nil, fmt.Errorf("%s: bad size", p)
			}
			put(cps, parts[1], n, b)
		case len(parts) == 4 && parts[0] == "release" && parts[1] == "ctl" && parts[2] == "leaves":
			n, err := strconv.ParseUint(strings.TrimSuffix(parts[3], ".json"), 10, 63)
			if err != nil {
				return nil, fmt.Errorf("%s: bad index", p)
			}
			put(leaves, "ctl", n, b)
		}
	}
	if rc, ok := files["release/ctl/checkpoint.txt"]; ok {
		n, err := noteSize(rc)
		if err != nil {
			return nil, fmt.Errorf("release checkpoint: %w", err)
		}
		put(cps, "ctl", n, rc)
	}
	for log, m := range leaves {
		for i := uint64(0); i < uint64(len(m)); i++ {
			b, ok := m[i]
			if !ok {
				return nil, fmt.Errorf("log %s: leaf %d missing", log, i)
			}
			if _, err := f.addLeaf(log, b); err != nil {
				return nil, err
			}
		}
		var sizes []uint64
		for s := range cps[log] {
			sizes = append(sizes, s)
		}
		sort.Slice(sizes, func(i, j int) bool { return sizes[i] < sizes[j] })
		for _, s := range sizes {
			if err := f.addCheckpoint(log, cps[log][s]); err != nil {
				return nil, err
			}
		}
	}
	return f, nil
}

// chain reads <dir>/<serial>.json with its .sig files into envelopes, serials from 1 without a gap.
func chain(files map[string][]byte, dir string) ([][]byte, error) {
	var out [][]byte
	for serial := 1; ; serial++ {
		name := fmt.Sprintf("%s/%04d.json", dir, serial)
		payload, ok := files[name]
		if !ok {
			break
		}
		var sigs [][]byte
		for i := 1; ; i++ {
			sn := name + ".sig"
			if i > 1 {
				sn += "." + strconv.Itoa(i)
			}
			a, ok := files[sn]
			if !ok {
				break
			}
			blob, err := sshsig.DecodeArmor(a)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path.Base(sn), err)
			}
			sigs = append(sigs, blob)
		}
		if len(sigs) == 0 {
			return nil, fmt.Errorf("%s: no signature", name)
		}
		out = append(out, envelope.Encode(payload, sigs...))
	}
	return out, nil
}
