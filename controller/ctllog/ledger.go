// Package ctllog writes the controller's own log, `ctl` (SPEC-formats 10): sealed records under per-epoch keys,
// epoch key files sealed to the fleet's audit key, checkpoints signed with the ctl log key, and witness-cosigned
// checkpoints published to the API once they verify. It implements apiserver.Ledger for the read handshake.
package ctllog

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

const log = "ctl"

// Config is what a Ledger needs.
type Config struct {
	Fleet   *apiserver.Fleet    // the served fleet; the ledger appends to its ctl log
	State   *objects.FleetState // the accepted manifest chain (origin, ctl log key, witnesses, audit key)
	LogKey  ed25519.PrivateKey  // the ctl log key; its public half must be the manifest's ctl_log_vkey
	Readers []*objects.Holder   // reader holders in force (from the holder registry)
	Now     func() int64        // controller clock, seconds
	Rand    io.Reader           // nil means crypto/rand
	// Reads is the read index a previous run stored through the fleet's Sink: "reads/<request id>.json" -> its
	// bytes. A restarted controller still finds a reader's evidence_read leaf by request id (not its leaf key: the
	// epoch key is gone, and the reader has the key from the release).
	Reads map[string][]byte
}

// Ledger is the ctl log writer for one fleet. A new Ledger starts a new epoch (SPEC-formats 10.1: an epoch starts
// at every start); its epoch key lives only in memory and in the key file sealed to the audit key.
type Ledger struct {
	cfg      Config
	origin   string
	audit    hpke.PublicKey
	vkeyName string
	keyID    []byte

	mu       sync.Mutex
	epoch    int64
	epochKey []byte
	keyFiles map[string][]byte // "ctl/<epoch>" -> epoch key file; the controller's key store
	reads    map[string]read   // request id -> the logged read
	heads    objects.Heads
}

type read struct {
	Idx       uint64 `json:"idx"`
	Principal string `json:"principal"` // digest of the principal: the index need not name the reader
}

func principalDigest(p string) string { return objects.Digest([]byte(p)) }

// New checks the configuration against the manifest, verifies the ctl checkpoints already published, and starts
// a new epoch with its epoch leaf.
func New(cfg Config) (*Ledger, error) {
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	man, err := cfg.State.Stored()
	if err != nil || man == nil {
		return nil, errors.New("ctllog: no accepted manifest")
	}
	vk, ok := man.V.Get("ctl_log_vkey")
	if !ok {
		return nil, errors.New("ctllog: manifest has no ctl_log_vkey")
	}
	v, err := objects.ParseVkey(vk.Str, objects.VkeyLog)
	if err != nil {
		return nil, fmt.Errorf("ctllog: ctl_log_vkey: %w", err)
	}
	if string(v.Raw) != string(cfg.LogKey.Public().(ed25519.PublicKey)) {
		return nil, errors.New("ctllog: the log key is not the manifest's ctl_log_vkey")
	}
	l := &Ledger{cfg: cfg, origin: man.Origin + "/" + log, vkeyName: v.Name, keyFiles: map[string][]byte{},
		reads: map[string]read{}, heads: objects.Heads{}}
	if l.vkeyName != l.origin {
		return nil, errors.New("ctllog: ctl_log_vkey name is not the ctl origin")
	}
	h := sha256.Sum256(append([]byte(v.Name+"\n\x01"), v.Raw...))
	l.keyID = h[:4]
	if l.audit, err = objects.AuditPublicKey(man.V); err != nil {
		return nil, fmt.Errorf("ctllog: audit_key: %w", err)
	}
	for p, b := range cfg.Reads {
		id, ok := strings.CutSuffix(strings.TrimPrefix(p, "reads/"), ".json")
		var rd read
		if !ok || len(id) != 32 || json.Unmarshal(b, &rd) != nil || rd.Idx >= cfg.Fleet.Size(log) {
			return nil, fmt.Errorf("ctllog: read index %s does not parse or points past the ctl log", p)
		}
		l.reads[id] = rd
	}
	for _, cp := range cfg.Fleet.CheckpointList(log) {
		if err := l.accept(log, cp.Note); err != nil {
			return nil, fmt.Errorf("ctllog: published ctl checkpoint of size %d: %w", cp.Size, err)
		}
	}
	others := []string{}
	for _, o := range man.Openers() {
		others = append(others, o.ID)
	}
	if topo, _ := cfg.State.StoredTopology(); topo != nil {
		for _, m := range topo.Members {
			others = append(others, m.Node)
		}
		for _, b := range topo.Bastions { // bastion adapters' logs (J13)
			others = append(others, b.ID)
		}
	}
	for _, id := range others {
		for _, cp := range cfg.Fleet.CheckpointList(id) {
			if err := l.accept(id, cp.Note); err != nil {
				return nil, fmt.Errorf("ctllog: published %s checkpoint of size %d: %w", id, cp.Size, err)
			}
		}
	}
	if err := l.startEpoch(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Ledger) random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(l.cfg.Rand, b)
	return b, err
}

// startEpoch writes the epoch leaf of a new epoch and its key file. The caller holds no lock (New only).
func (l *Ledger) startEpoch() error {
	size := l.cfg.Fleet.Size(log)
	prev := int64(0)
	if size > 0 {
		last, _, _ := l.cfg.Fleet.Leaf(log, size-1)
		var m struct {
			Epoch int64 `json:"epoch"`
		}
		if err := json.Unmarshal(last, &m); err != nil || m.Epoch < 1 {
			return errors.New("ctllog: the last ctl leaf has no epoch")
		}
		prev = m.Epoch
	}
	// A crash between the key file and the epoch leaf leaves a key file without its leaf: epochs only have to
	// increase, so the new one starts past every stored key file and never overwrites one.
	l.cfg.Fleet.RLock()
	for k := range l.cfg.Fleet.KeyFiles {
		if e, ok := strings.CutPrefix(k, log+"/"); ok {
			if n, err := strconv.ParseInt(e, 10, 64); err == nil && n > prev {
				prev = n
			}
		}
	}
	l.cfg.Fleet.RUnlock()
	key, err := l.random(32)
	if err != nil {
		return err
	}
	epoch, fleet := prev+1, l.cfg.State.Fleet
	info := "jumpcheck-epoch-v1:" + fleet + ":" + log + ":" + strconv.FormatInt(epoch, 10)
	sealed, err := hpke.Seal(l.audit, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), key)
	if err != nil || len(sealed) != 32+48 {
		return fmt.Errorf("ctllog: sealing the epoch key: %v", err)
	}
	file, err := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.TypEpochKey, "fleet": fleet, "log": log, "epoch": epoch,
		"enc": b64(sealed[:32]), "ct": b64(sealed[32:])})
	if err != nil {
		return err
	}
	stored, err := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.TypLeaf, "fleet": fleet, "log": log, "idx": size,
		"epoch": epoch, "ekc": b64(objects.EpochCommitment(key, fleet, log, epoch)), "ekf": b64(fileDigest(file))})
	if err != nil {
		return err
	}
	// Key file first: a leaf without its file is unreadable.
	if err := l.cfg.Fleet.AddKeyFile(log, epoch, file); err != nil {
		return fmt.Errorf("ctllog: storing the epoch key file: %w", err)
	}
	l.keyFiles[log+"/"+strconv.FormatInt(epoch, 10)] = file
	if _, err := l.cfg.Fleet.AddLeaf(log, stored); err != nil {
		return fmt.Errorf("ctllog: storing the epoch leaf: %w", err)
	}
	l.epoch, l.epochKey = epoch, key
	return nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Append seals one record (JCS-S bytes, SPEC-formats 10.3) as the next ctl leaf and returns its index.
func (l *Ledger) Append(record []byte) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.append(record)
}

func (l *Ledger) append(record []byte) (uint64, error) {
	salt, err := l.random(16)
	if err != nil {
		return 0, err
	}
	fleet := l.cfg.State.Fleet
	idx := l.cfg.Fleet.Size(log)
	stored := objects.ProduceLeaf(fleet, log, l.epoch, int64(idx), l.epochKey, salt, record)
	if got, err := l.cfg.Fleet.AddLeaf(log, stored); err != nil {
		return 0, err
	} else if got != idx {
		return 0, errors.New("ctllog: the ctl log grew under the ledger")
	}
	return idx, nil
}

// leafKey derives the leaf key of a stored ctl leaf when its epoch is the one this ledger holds the key of. Keys
// are never stored: they come from the epoch key and the leaf's clear salt, so erasing the epoch key file (and
// restarting, which drops the in-memory epoch key) erases every leaf key of that epoch (SPEC-formats 10.2, D1).
// The caller holds l.mu.
func (l *Ledger) leafKey(idx uint64, stored []byte) []byte {
	var m struct {
		Epoch int64  `json:"epoch"`
		Salt  string `json:"salt"`
	}
	if json.Unmarshal(stored, &m) != nil || m.Epoch != l.epoch || l.epochKey == nil {
		return nil
	}
	salt, err := base64.StdEncoding.DecodeString(m.Salt)
	if err != nil || len(salt) != 16 {
		return nil
	}
	return objects.LeafKey(l.epochKey, salt, l.cfg.State.Fleet, log, l.epoch, int64(idx))
}

// AppendCtl implements apiserver.Ledger: a ctl record such as an export leaf.
func (l *Ledger) AppendCtl(_ string, record []byte) (uint64, error) { return l.Append(record) }

// LeafKey implements apiserver.Ledger: the key of a ctl leaf of the epoch this ledger holds, else nil.
func (l *Ledger) LeafKey(_ string, idx uint64) []byte {
	stored, _, ok := l.cfg.Fleet.Leaf(log, idx)
	if !ok {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.leafKey(idx, stored)
}

// KeyFiles returns the epoch key files this ledger wrote, by "ctl/<epoch>" (for the key store and for tests).
func (l *Ledger) KeyFiles() map[string][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string][]byte{}
	for k, v := range l.keyFiles {
		out[k] = v
	}
	return out
}

// Checkpoint signs the ctl log's current head with the log key: a signed note with one signature line, for the
// witnesses to cosign. It is not published until Publish accepts it with enough cosignatures.
func (l *Ledger) Checkpoint() ([]byte, error) {
	size := l.cfg.Fleet.Size(log)
	root, _, ok := l.cfg.Fleet.Head(log, size)
	if !ok {
		return nil, errors.New("ctllog: no ctl log")
	}
	text := l.origin + "\n" + strconv.FormatUint(size, 10) + "\n" + b64(root[:]) + "\n"
	sig := ed25519.Sign(l.cfg.LogKey, []byte(text))
	// The C2SP signature line: U+2014, a space, the key name, a space, base64(key id || signature).
	line := "\xe2\x80\x94 " + l.vkeyName + " " + b64(append(append([]byte(nil), l.keyID...), sig...)) + "\n"
	return []byte(text + "\n" + line), nil
}

// AddCosignature appends a witness's signature line (as the witness returns it, ending in a newline) to a note.
func AddCosignature(note []byte, line string) []byte {
	return append(append([]byte(nil), note...), line...)
}

// Publish verifies a cosigned ctl checkpoint (log signature, witness quorum, consistency with the last published
// head) and adds it to the API's checkpoints.
func (l *Ledger) Publish(note []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.accept(log, note); err != nil {
		return err
	}
	return l.cfg.Fleet.AddCheckpoint(log, note)
}

// PublishLog verifies a node's or an opener's cosigned checkpoint the same way (its log key from the topology or
// the manifest's openers, the witness quorum, consistency with its last published head) and adds it to the API's
// checkpoints.
func (l *Ledger) PublishLog(opener string, note []byte) error {
	if opener == log {
		return errors.New("ctllog: the ctl log is published with Publish")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.accept(opener, note); err != nil {
		return err
	}
	return l.cfg.Fleet.AddCheckpoint(opener, note)
}

// accept verifies a note of one log against the heads and records it. The caller holds l.mu, or is New.
func (l *Ledger) accept(logID string, note []byte) error {
	st := *l.cfg.State
	st.Now = l.cfg.Now()
	size, ok := noteSize(note)
	if !ok {
		return errors.New("checkpoint note malformed")
	}
	_, hs, ok := l.cfg.Fleet.Head(logID, size)
	if !ok {
		return fmt.Errorf("checkpoint beyond the stored %s log", logID)
	}
	var proof []merkle.Hash
	if prev := l.heads[logID]; prev != nil {
		var err error
		if proof, err = merkle.ConsistencyProof(hs, prev.Size); err != nil {
			return err
		}
	}
	cp, _, err := objects.VerifyCheckpoint(&st, l.heads, note, proof)
	if err != nil {
		return err
	}
	if cp.Log != logID || merkle.Root(hs) != cp.Root {
		return fmt.Errorf("checkpoint root is not the stored %s log's", logID)
	}
	if prev := l.heads[logID]; prev != nil && cp.Size <= prev.Size {
		return errors.New("checkpoint not above the last published head")
	}
	l.heads.Accept(cp)
	return nil
}

func noteSize(note []byte) (uint64, bool) {
	var lines [3]string
	rest := string(note)
	for i := range lines {
		var ok bool
		if lines[i], rest, ok = cut(rest); !ok {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(lines[1], 10, 63)
	return n, err == nil && strconv.FormatUint(n, 10) == lines[1]
}

func cut(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			return s[:i], s[i+1:], true
		}
	}
	return "", "", false
}

// Readers implements apiserver.Ledger.
func (l *Ledger) Readers(string) []*objects.Holder { return l.cfg.Readers }

// Receipted implements apiserver.Ledger. A request id is fresh per offer (128 random bits), so the ids this ledger
// logged are the ones that can recur.
func (l *Ledger) Receipted(_, id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.reads[id]
	return ok
}

// AppendRead implements apiserver.Ledger: the evidence_read record of SPEC-formats 10.3, carrying the receipt
// envelope bytes, sealed as the next ctl leaf.
func (l *Ledger) AppendRead(_ string, tok apiserver.Token, r *objects.Receipt, env []byte, second *apiserver.ReadSecond) (uint64, []byte, error) {
	o := r.Offer
	if tok.Issuer == "" || tok.Subject == "" || len(tok.Issuer) > 255 || len(tok.Subject) > 255 {
		return 0, nil, errors.New("ctllog: token has no issuer or subject")
	}
	logs := make([]any, len(o.Logs))
	for i, x := range o.Logs {
		logs[i] = x
	}
	rec := jcss.Obj{"v": 1, "kind": "evidence_read", "t": l.cfg.Now(), "request_id": o.RequestID,
		"principal": o.Reader, "receipt": b64(env),
		"reader": jcss.Obj{"iss": b64([]byte(tok.Issuer)), "sub": b64([]byte(tok.Subject))},
		"tier":   o.Tier, "surface": o.Surface, "query_hash": o.Query, "logs": logs, "from_idx": o.FromIdx}
	if o.ExportID != "" {
		rec["export_id"] = o.ExportID
	}
	if o.ToIdx >= 0 {
		rec["to_idx"] = o.ToIdx
	}
	if len(o.Reason) > 0 {
		rec["reason"] = b64(o.Reason)
	}
	if second != nil {
		rec["second"], rec["second_approval"] = second.ID, b64(second.Approval)
	}
	b, err := jcss.Encode(rec)
	if err != nil {
		return 0, nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, dup := l.reads[o.RequestID]; dup {
		return 0, nil, errors.New("ctllog: request id already logged")
	}
	idx, err := l.append(b)
	if err != nil {
		return 0, nil, err
	}
	rd := read{Idx: idx, Principal: principalDigest(o.Reader)}
	l.reads[o.RequestID] = rd
	if ib, err := json.Marshal(rd); err != nil {
		return 0, nil, err
	} else if l.cfg.Fleet.Sink != nil {
		// The leaf is logged either way; without its index entry the read is evidence of an attempt, unanswered.
		if err := l.cfg.Fleet.Sink.Put("reads/"+o.RequestID+".json", ib); err != nil {
			return 0, nil, fmt.Errorf("ctllog: storing the read index: %w", err)
		}
	}
	stored, _, _ := l.cfg.Fleet.Leaf(log, idx)
	return idx, l.leafKey(idx, stored), nil
}

// Evidence implements apiserver.Ledger: the reader's own leaf and key, and the inclusion proof under the newest
// published checkpoint that covers it.
func (l *Ledger) Evidence(_, id, principal string) (*apiserver.Evidence, bool) {
	l.mu.Lock()
	rd, ok := l.reads[id]
	l.mu.Unlock()
	if !ok || rd.Principal != principalDigest(principal) {
		return nil, false
	}
	leaf, _, ok := l.cfg.Fleet.Leaf(log, rd.Idx)
	if !ok {
		return nil, false
	}
	l.mu.Lock()
	key := l.leafKey(rd.Idx, leaf) // nil once the epoch key is no longer held
	l.mu.Unlock()
	ev := &apiserver.Evidence{Leaf: apiserver.StoredLeaf{Log: log, Index: rd.Idx, Bytes: leaf}, LeafKey: key}
	cps := l.cfg.Fleet.CheckpointList(log)
	for i := len(cps) - 1; i >= 0; i-- {
		if cps[i].Size > rd.Idx {
			_, hs, _ := l.cfg.Fleet.Head(log, cps[i].Size)
			p, err := merkle.InclusionProof(hs, rd.Idx)
			if err != nil {
				break
			}
			path := make([][]byte, len(p))
			for j := range p {
				path[j] = append([]byte(nil), p[j][:]...)
			}
			ev.Inclusion = &apiserver.Inclusion{Index: rd.Idx, Size: cps[i].Size, Path: path}
			ev.Checkpoint = &apiserver.CheckpointJSON{Note: cps[i].Note}
			break
		}
	}
	return ev, true
}

var _ apiserver.Ledger = (*Ledger)(nil)

func fileDigest(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
