// Package nodelog writes a node's own audit log to disk (SPEC-formats 10 and 11): one sealed leaf per line under
// per-epoch keys, the epoch key files sealed to the fleet's audit key, and checkpoints signed with the node's log
// key. A record is committed when its line is written and synced; a record that cannot be written is an error, and
// the node then refuses access (O1, L9). Verify checks a log directory without any key and names the first bad
// line (O4).
//
// Files in the log directory:
//
//	leaves.jsonl          one stored leaf per line, in index order
//	leaves.hash           32 bytes per leaf: its RFC 6962 leaf hash (rebuilt from the leaves when it is short)
//	epoch-<n>.key.json    the epoch key, sealed to the audit key (never hashed, never exported)
//	checkpoints/<size>.txt  the signed note for the head of that size
package nodelog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

const (
	leavesFile = "leaves.jsonl"
	hashFile   = "leaves.hash"
	cpDir      = "checkpoints"
)

// ErrFull is returned by Append when the record does not fit under the volume cap (O1), or would use the space
// reserved for the records that end an access already begun (O6).
var ErrFull = errors.New("nodelog: audit volume full")

// State is the clear state member of an epoch leaf and of a bundle_apply leaf (SPEC-formats 10.1, SF-17).
type State struct {
	BundleSerial   uint64
	BundleDigest   string
	ManifestSerial uint64
	TopologySerial uint64
}

func (s State) obj() jcss.Obj {
	return jcss.Obj{"bundle_serial": int64(s.BundleSerial), "bundle_digest": s.BundleDigest,
		"manifest_serial": int64(s.ManifestSerial), "topology_serial": int64(s.TopologySerial)}
}

// Config is what a Log needs.
type Config struct {
	Dir    string             // the log directory; created when missing
	Fleet  string             // the fleet id
	Node   string             // this node's id: the log id
	Origin string             // the checkpoint origin and key name: "<manifest origin>/<node id>"
	LogKey ed25519.PrivateKey // the node's log key; its public half is the topology member's log_vkey
	Audit  hpke.PublicKey     // the manifest's audit_key
	State  func() State       // the bundle, manifest and topology in force now; nil for a bastion log (no state, J13)
	Rand   io.Reader          // nil means crypto/rand
	// Cap is the most bytes leaves.jsonl may hold; 0 means no cap (the volume itself is the limit). Reserve is the
	// part of it kept for records appended with Reserved set: open_ok and close (O6), so that an access that was
	// admitted can always be recorded to its end.
	Cap, Reserve int64
}

// Opts says how one record is appended.
type Opts struct {
	State    bool // add the clear state member (a bundle_apply record)
	Reserved bool // may use the reserve (open_ok, close)
	// Hold keeps that many bytes back after this record, for a record that must follow it (an open_ok holds the
	// room of its close); Release gives such a hold back (the close itself). A record is refused when it would
	// eat into what is held.
	Hold, Release int64
}

// Log is an open node log. A new Log starts a new epoch: an epoch key never outlives the process.
type Log struct {
	cfg   Config
	keyID []byte

	mu       sync.Mutex
	f, hf    *os.File
	hashes   []merkle.Hash
	offs     []int64 // the byte offset of each leaf's line in leaves.jsonl
	bytes    int64
	held     int64 // bytes promised to records that must still come (Opts.Hold)
	epoch    int64
	epochKey []byte
	broken   error // a write failed half way: nothing more is appended until the log is opened again
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Open reads the log in cfg.Dir, checks it against its last checkpoint, drops a line torn by a crash, and starts a
// new epoch. It fails when the stored leaves no longer match the last checkpoint: a node does not append to a log
// that was changed under it.
func Open(cfg Config) (*Log, error) {
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if (cfg.State == nil) != objects.BastionID(cfg.Node) || len(cfg.LogKey) != ed25519.PrivateKeySize || cfg.Audit == nil {
		return nil, errors.New("nodelog: LogKey and Audit are required, and State for a node log only")
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, cpDir), 0o700); err != nil {
		return nil, err
	}
	l := &Log{cfg: cfg, keyID: KeyID(cfg.Origin, cfg.LogKey.Public().(ed25519.PublicKey))}
	lines, torn, err := readLeaves(cfg.Dir)
	if err != nil {
		return nil, err
	}
	prev := int64(0)
	for i, line := range lines {
		idx, epoch, err := leafHead(line)
		if err != nil || idx != int64(i) {
			return nil, fmt.Errorf("nodelog: line %d of %s is not leaf %d", i+1, leavesFile, i)
		}
		if epoch > prev {
			prev = epoch
		}
		l.hashes = append(l.hashes, merkle.LeafHash(line))
		l.offs = append(l.offs, l.bytes)
		l.bytes += int64(len(line)) + 1
	}
	if cps, err := checkpoints(cfg.Dir); err != nil {
		return nil, err
	} else if n := len(cps); n > 0 {
		size, root, err := checkNote(cps[n-1].note, cfg.Origin, cfg.LogKey.Public().(ed25519.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("nodelog: checkpoint %d: %w", cps[n-1].size, err)
		}
		if size > uint64(len(l.hashes)) || merkle.Root(l.hashes[:size]) != root {
			return nil, fmt.Errorf("nodelog: the stored leaves do not match the checkpoint of size %d", size)
		}
	}
	path := filepath.Join(cfg.Dir, leavesFile)
	if torn { // a crash before commit: the partial line was never a leaf
		if err := os.Truncate(path, l.bytes); err != nil {
			return nil, err
		}
	}
	if l.f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err != nil {
		return nil, err
	}
	var all []byte
	for _, h := range l.hashes {
		all = append(all, h[:]...)
	}
	if err := writeAtomic(filepath.Join(cfg.Dir, hashFile), all); err != nil { // the leaves are the source
		return nil, err
	}
	if l.hf, err = os.OpenFile(filepath.Join(cfg.Dir, hashFile), os.O_WRONLY|os.O_APPEND, 0o600); err != nil {
		return nil, err
	}
	// Epochs only increase: past the last leaf's and past every key file (one may exist without its leaf after a
	// crash between the two writes).
	names, _ := filepath.Glob(filepath.Join(cfg.Dir, "epoch-*.key.json"))
	for _, n := range names {
		e := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(n), "epoch-"), ".key.json")
		if v, err := strconv.ParseInt(e, 10, 64); err == nil && v > prev {
			prev = v
		}
	}
	if err := l.startEpoch(prev + 1); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Close closes the log's files.
func (l *Log) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		l.f.Close()
	}
	if l.hf != nil {
		l.hf.Close()
	}
}

func (l *Log) random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(l.cfg.Rand, b)
	return b, err
}

func (l *Log) startEpoch(epoch int64) error {
	key, err := l.random(32)
	if err != nil {
		return err
	}
	fleet, log := l.cfg.Fleet, l.cfg.Node
	info := "jumpcheck-epoch-v1:" + fleet + ":" + log + ":" + strconv.FormatInt(epoch, 10)
	sealed, err := hpke.Seal(l.cfg.Audit, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), key)
	if err != nil || len(sealed) != 32+48 {
		return fmt.Errorf("nodelog: sealing the epoch key: %v", err)
	}
	file, err := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.TypEpochKey, "fleet": fleet, "log": log, "epoch": epoch,
		"enc": b64(sealed[:32]), "ct": b64(sealed[32:])})
	if err != nil {
		return err
	}
	leaf := jcss.Obj{"v": 1, "typ": objects.TypLeaf, "fleet": fleet, "log": log,
		"idx": int64(len(l.hashes)), "epoch": epoch, "ekc": b64(objects.EpochCommitment(key, fleet, log, epoch)),
		"ekf": b64(sha256Of(file))}
	if l.cfg.State != nil { // a bastion log's epoch leaf carries no state (J13)
		leaf["state"] = l.cfg.State().obj()
	}
	stored, err := jcss.Encode(leaf)
	if err != nil {
		return err
	}
	// Key file first: a leaf without its file is unreadable.
	name := filepath.Join(l.cfg.Dir, "epoch-"+strconv.FormatInt(epoch, 10)+".key.json")
	if err := writeAtomic(name, file); err != nil {
		return fmt.Errorf("nodelog: storing the epoch key file: %w", err)
	}
	if err := l.write(stored, Opts{Reserved: true}); err != nil {
		return fmt.Errorf("nodelog: storing the epoch leaf: %w", err)
	}
	l.epoch, l.epochKey = epoch, key
	return nil
}

// write commits one stored leaf: its line, synced, then its hash. The caller holds l.mu (or is Open).
func (l *Log) write(stored []byte, o Opts) error {
	if l.broken != nil {
		return l.broken
	}
	n := int64(len(stored)) + 1
	if l.cfg.Cap > 0 {
		limit := l.cfg.Cap
		if !o.Reserved {
			limit -= l.cfg.Reserve
		}
		if l.bytes+n+max(l.held-o.Release, 0)+o.Hold > limit {
			return ErrFull
		}
	}
	if _, err := l.f.Write(append(stored, '\n')); err != nil {
		// part of the line may be on disk: cut it off, and stop if that fails too
		if terr := l.f.Truncate(l.bytes); terr != nil {
			l.broken = fmt.Errorf("nodelog: a write failed and the log could not be cut back: %v", terr)
		}
		return err
	}
	if err := l.f.Sync(); err != nil {
		l.broken = fmt.Errorf("nodelog: sync failed, the last line's state is unknown: %v", err)
		return err
	}
	h := merkle.LeafHash(stored)
	l.hashes = append(l.hashes, h)
	l.offs = append(l.offs, l.bytes)
	l.bytes += n
	l.held = max(l.held-o.Release, 0) + o.Hold
	_, _ = l.hf.Write(h[:]) // rebuilt from the leaves at the next Open if this is lost
	return nil
}

// Append seals one record (JCS-S bytes, SPEC-formats 10.3) as the next leaf and returns its index once the leaf is
// on disk.
func (l *Log) Append(record []byte, opt Opts) (uint64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	salt, err := l.random(16)
	if err != nil {
		return 0, err
	}
	fleet, log, idx := l.cfg.Fleet, l.cfg.Node, int64(len(l.hashes))
	lk := objects.LeafKey(l.epochKey, salt, fleet, log, l.epoch, idx)
	o := jcss.Obj{"v": 1, "typ": objects.TypLeaf, "fleet": fleet, "log": log, "idx": idx, "epoch": l.epoch,
		"salt": b64(salt), "kc": b64(objects.KeyCommitment(lk)), "ct": ""}
	if opt.State {
		if l.cfg.State == nil {
			return 0, errors.New("nodelog: a bastion log carries no state")
		}
		o["state"] = l.cfg.State().obj()
	}
	aad, err := jcss.Encode(o) // the stored bytes with the text of ct removed
	if err != nil {
		return 0, err
	}
	o["ct"] = b64(objects.SealRecord(lk, idx, record, aad))
	stored, err := jcss.Encode(o)
	if err != nil {
		return 0, err
	}
	if len(stored) > objects.LeafCap {
		return 0, errors.New("nodelog: the record is too large for a leaf")
	}
	if err := l.write(stored, opt); err != nil {
		return 0, err
	}
	return uint64(idx), nil
}

// Size is the number of leaves.
func (l *Log) Size() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return uint64(len(l.hashes))
}

// Free is how many bytes are left under the cap for ordinary records, or -1 without a cap.
func (l *Log) Free() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cfg.Cap == 0 {
		return -1
	}
	return max(l.cfg.Cap-l.cfg.Reserve-l.bytes-l.held, 0)
}

// KeyID is the C2SP signed-note key id of an Ed25519 log key under name.
func KeyID(name string, pub ed25519.PublicKey) []byte {
	h := sha256.Sum256(append([]byte(name+"\n\x01"), pub...))
	return h[:4]
}

// Checkpoint signs the log's head with the log key, stores the note and returns it: a signed note with one
// signature line, for the witnesses to cosign (SPEC-formats 11).
func (l *Log) Checkpoint() ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.checkpointAt(len(l.hashes))
}

// checkpointAt signs and stores the checkpoint of the first size leaves. The caller holds l.mu.
func (l *Log) checkpointAt(size int) ([]byte, error) { return l.checkpointOf(l.hashes[:size]) }

// checkpointOf signs and stores the checkpoint of a log whose leaf hashes are hashes. It needs no lock: the
// configuration and key id do not change after Open, and the file is written under a name of its own.
func (l *Log) checkpointOf(hashes []merkle.Hash) ([]byte, error) {
	size := len(hashes)
	root := merkle.Root(hashes)
	text := l.cfg.Origin + "\n" + strconv.Itoa(size) + "\n" + b64(root[:]) + "\n"
	sig := ed25519.Sign(l.cfg.LogKey, []byte(text))
	note := []byte(text + "\n\xe2\x80\x94 " + l.cfg.Origin + " " + b64(append(append([]byte(nil), l.keyID...), sig...)) + "\n")
	if err := writeAtomic(filepath.Join(l.cfg.Dir, cpDir, strconv.Itoa(size)+".txt"), note); err != nil {
		return nil, err
	}
	return note, nil
}

// writeAtomic writes a file whole: temporary file, sync, rename.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp") // a name of its own: Batch runs unlocked
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// readLeaves returns the complete lines of leaves.jsonl and whether a partial last line follows them.
func readLeaves(dir string) (lines [][]byte, torn bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, leavesFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			return lines, true, nil
		}
		lines, b = append(lines, b[:i]), b[i+1:]
	}
	return lines, false, nil
}

// leafHead reads the index and epoch of a stored leaf.
func leafHead(line []byte) (idx, epoch int64, err error) {
	var m struct {
		Idx   *int64 `json:"idx"`
		Epoch int64  `json:"epoch"`
	}
	if err := json.Unmarshal(line, &m); err != nil || m.Idx == nil {
		return 0, 0, errors.New("not a leaf")
	}
	return *m.Idx, m.Epoch, nil
}

type stored struct {
	size uint64
	note []byte
}

// checkpoints returns the stored checkpoint notes, smallest first.
func checkpoints(dir string) ([]stored, error) {
	names, err := filepath.Glob(filepath.Join(dir, cpDir, "*.txt"))
	if err != nil {
		return nil, err
	}
	var out []stored
	for _, n := range names {
		size, err := strconv.ParseUint(strings.TrimSuffix(filepath.Base(n), ".txt"), 10, 64)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		out = append(out, stored{size, b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].size < out[j].size })
	return out, nil
}

// checkNote verifies the log's own signature on a checkpoint note and returns its size and root. Cosignature lines
// are not read here: objects.VerifyCheckpoint does that against the fleet's witnesses.
func checkNote(note []byte, origin string, pub ed25519.PublicKey) (uint64, merkle.Hash, error) {
	var root merkle.Hash
	text, sigs, ok := bytes.Cut(note, []byte("\n\n"))
	if !ok {
		return 0, root, errors.New("not a signed note")
	}
	text = append(text, '\n')
	parts := strings.Split(string(text), "\n")
	if len(parts) != 4 || parts[0] != origin {
		return 0, root, errors.New("another log's checkpoint")
	}
	size, err := strconv.ParseUint(parts[1], 10, 64)
	r, err2 := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || err2 != nil || len(r) != 32 || strconv.FormatUint(size, 10) != parts[1] {
		return 0, root, errors.New("malformed checkpoint")
	}
	copy(root[:], r)
	id := KeyID(origin, pub)
	for _, line := range strings.Split(string(sigs), "\n") {
		rest, ok := strings.CutPrefix(line, "\xe2\x80\x94 "+origin+" ")
		if !ok {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(rest)
		if err != nil || len(raw) != 4+ed25519.SignatureSize || !bytes.Equal(raw[:4], id) {
			continue
		}
		if ed25519.Verify(pub, text, raw[4:]) {
			return size, root, nil
		}
	}
	return 0, root, errors.New("no valid signature of the log key")
}

// Vkey is the log's verifier key as a topology member carries it in log_vkey (SPEC-formats 11):
// `<origin>+<8 hex key id>+<base64(0x01 || key)>`.
func Vkey(origin string, pub ed25519.PublicKey) string {
	return origin + "+" + hex.EncodeToString(KeyID(origin, pub)) + "+" + b64(append([]byte{objects.VkeyLog}, pub...))
}

// CloseRoom is the room an open_ok holds for its close record: a sealed close leaf is under 600 bytes.
const CloseRoom = 768

// For is how a node record of that kind is appended: a bundle_apply leaf carries the clear state; open_ok and
// close use the reserve, and an open_ok holds the room of its close, so an access that was admitted can always be
// recorded to its end (O6).
func For(kind string) Opts {
	switch kind {
	case "bundle_apply":
		return Opts{State: true}
	case "open_ok":
		return Opts{Reserved: true, Hold: CloseRoom}
	case "close":
		return Opts{Reserved: true, Release: CloseRoom}
	}
	return Opts{}
}

// Head returns the log's size and Merkle root (the heartbeat's checkpoint, SPEC-formats 8).
func (l *Log) Head() (uint64, merkle.Hash) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return uint64(len(l.hashes)), merkle.Root(l.hashes)
}

// Consistency returns the consistency proof from size from to size to (at most the log's current size).
func (l *Log) Consistency(from, to uint64) ([]merkle.Hash, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if to > uint64(len(l.hashes)) {
		return nil, fmt.Errorf("consistency to %d beyond the log size %d", to, len(l.hashes))
	}
	if from == 0 || from >= to {
		return nil, nil
	}
	return merkle.ConsistencyProof(l.hashes[:to], from)
}

// Batch returns the stored leaves from index from for an upload (SPEC-formats 8, J9): at most maxLeaves, and at most
// maxBytes of leaves in all unless the first leaf alone is larger; the key files of the epoch leaves among them, in
// order; and the checkpoint at the batch's end, signed and stored. An empty batch means nothing is above from.
//
// Red team R14: only the snapshot of the log's size, offsets and hashes is taken under the lock; reading, hashing and
// signing run without it, so access records are not held up by an upload. The snapshot stays valid: leaves are only
// ever appended past it, and a failed append is cut back to the committed size, never below.
func (l *Log) Batch(from uint64, maxLeaves int, maxBytes int64) (leaves, keyFiles [][]byte, note []byte, err error) {
	l.mu.Lock()
	size := uint64(len(l.hashes))
	hashes, offs, endAll := l.hashes[:size:size], l.offs[:size:size], l.bytes
	l.mu.Unlock()
	if batchHook != nil {
		batchHook()
	}
	if from > size {
		return nil, nil, nil, fmt.Errorf("nodelog: batch from %d beyond the log size %d", from, size)
	}
	f, err := os.Open(filepath.Join(l.cfg.Dir, leavesFile))
	if err != nil {
		return nil, nil, nil, err
	}
	defer f.Close()
	var total int64
	for i := from; i < size && len(leaves) < maxLeaves; i++ {
		end := endAll
		if i+1 < size {
			end = offs[i+1]
		}
		n := end - offs[i] - 1
		if len(leaves) > 0 && total+n > maxBytes {
			break
		}
		line := make([]byte, n)
		if _, err := f.ReadAt(line, offs[i]); err != nil {
			return nil, nil, nil, err
		}
		if merkle.LeafHash(line) != hashes[i] {
			return nil, nil, nil, fmt.Errorf("nodelog: leaf %d changed on disk", i)
		}
		var m struct {
			Ekc   *string `json:"ekc"`
			Epoch int64   `json:"epoch"`
		}
		if json.Unmarshal(line, &m) == nil && m.Ekc != nil {
			kf, err := os.ReadFile(filepath.Join(l.cfg.Dir, "epoch-"+strconv.FormatInt(m.Epoch, 10)+".key.json"))
			if err != nil {
				return nil, nil, nil, fmt.Errorf("nodelog: key file of epoch %d: %w", m.Epoch, err)
			}
			keyFiles = append(keyFiles, kf)
		}
		leaves = append(leaves, line)
		total += n
	}
	if len(leaves) == 0 {
		return nil, nil, nil, nil
	}
	note, err = l.checkpointOf(hashes[:int(from)+len(leaves)])
	return leaves, keyFiles, note, err
}

// batchHook, when set by a test, runs in Batch after the lock is let go.
var batchHook func()

// SpoolBytes is how many bytes of leaves lie at index from and above: the evidence not yet acknowledged upstream.
func (l *Log) SpoolBytes(from uint64) uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if from >= uint64(len(l.offs)) {
		return 0
	}
	return uint64(l.bytes - l.offs[from])
}

func sha256Of(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
