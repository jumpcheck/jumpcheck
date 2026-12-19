package objects

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Checkpoint constants (section 11, 1.6).
const (
	CheckpointCap = 65536 // J8: the log line and 15 ML-DSA-44 cosignature lines of about 3.3 KB each
	maxSigLines   = 16
	sigPrefix     = "— " // the C2SP signature line prefix: U+2014 and a space
)

// Checkpoint is a verified tree head.
type Checkpoint struct {
	Log        string
	Size       uint64
	Root       merkle.Hash
	Cosigned   int // distinct manifest witnesses with a valid cosignature
	Witnesses  int // n
	Quorum     int // k
	Text       []byte
	CosignTime int64 // newest counted cosignature time
}

// Heads is what a verifier remembers per log between checkpoints: the largest cosigned head (O3, V3, L1).
type Heads map[string]*Checkpoint

type sigLine struct {
	name string
	id   []byte
	sig  []byte
}

type parsedNote struct {
	man    *Manifest
	text   []byte // the signed text, with its final newline
	origin string
	log    string
	size   uint64
	root   []byte
	lines  []sigLine
}

// logNote is the first half of section 11: the note's form, its origin, and exactly one valid line by the log key,
// in that order.
func logNote(st *FleetState, note []byte) (*parsedNote, error) {
	format := reason.New(reason.CheckpointFormat)
	if len(note) > CheckpointCap || bytes.IndexByte(note, '\r') >= 0 || len(note) == 0 || note[len(note)-1] != '\n' {
		return nil, format
	}
	text, sigs, ok := bytes.Cut(note, []byte("\n\n"))
	if !ok {
		return nil, format
	}
	text = append(text, '\n')
	lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
	if len(lines) != 3 {
		return nil, format // an extension line, or a short note
	}
	size, err := strconv.ParseUint(lines[1], 10, 63)
	if err != nil || strconv.FormatUint(size, 10) != lines[1] {
		return nil, format
	}
	rootB, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(rootB) != 32 || base64.StdEncoding.EncodeToString(rootB) != lines[2] {
		return nil, format
	}
	sigLines := strings.Split(strings.TrimSuffix(string(sigs), "\n"), "\n")
	if len(sigLines) == 0 || len(sigLines) > maxSigLines {
		return nil, format
	}
	var parsed []sigLine
	for _, l := range sigLines {
		rest, ok := strings.CutPrefix(l, sigPrefix)
		if !ok {
			return nil, format
		}
		name, b64s, ok := strings.Cut(rest, " ")
		raw, err := base64.StdEncoding.Strict().DecodeString(b64s)
		if !ok || name == "" || err != nil || len(raw) < 5 {
			return nil, format
		}
		parsed = append(parsed, sigLine{name, raw[:4], raw[4:]})
	}

	// Origin: the pinned manifest's log_origin, a slash, and a log this fleet has (W2 for notes).
	man, err := st.Stored()
	if err != nil || man == nil {
		return nil, reason.New(reason.ManifestChain)
	}
	logID, ok := strings.CutPrefix(lines[0], man.Origin+"/")
	if !ok {
		return nil, reason.New(reason.CheckpointOrigin)
	}
	var logKey *Vkey
	if logID == "ctl" {
		logKey, _ = ParseVkey(str(man.V, "ctl_log_vkey"), VkeyLog)
	} else if o := man.Opener(logID); o != nil {
		logKey = o.Log
	} else if topo, _ := st.StoredTopology(); topo != nil {
		logKey = topo.LogKey(logID) // a node's or a bastion adapter's log (J13)
	}
	if logKey == nil || logKey.Name != lines[0] {
		return nil, reason.New(reason.CheckpointOrigin)
	}

	// The log key's line: exactly one, matched by name and key id; its signature must verify.
	logID4 := keyID(logKey.Name, VkeyLog, logKey.Raw)
	logLines := 0
	for _, s := range parsed {
		if s.name == logKey.Name && bytes.Equal(s.id, logID4) {
			logLines++
			if len(s.sig) != ed25519.SignatureSize || !ed25519.Verify(logKey.Raw, text, s.sig) {
				return nil, reason.New(reason.SigInvalid)
			}
		}
	}
	switch {
	case logLines == 0:
		return nil, reason.New(reason.SigInvalid)
	case logLines > 1:
		return nil, format
	}
	return &parsedNote{man: man, text: text, origin: lines[0], log: logID, size: size, root: rootB, lines: parsed}, nil
}

// CheckLogNote checks a checkpoint as its log signed it, before any cosignature (SPEC-formats 8, J9): the form and
// origin of section 11, and exactly one signature line, which is the log key's and verifies. It returns the log, the
// size and the root.
func CheckLogNote(st *FleetState, note []byte) (string, uint64, merkle.Hash, error) {
	n, err := logNote(st, note)
	if err != nil {
		return "", 0, merkle.Hash{}, err
	}
	if len(n.lines) != 1 {
		return "", 0, merkle.Hash{}, reason.New(reason.CheckpointFormat)
	}
	var root merkle.Hash
	copy(root[:], n.root)
	return n.log, n.size, root, nil
}

// VerifyCheckpoint checks a signed note against the pinned manifest and topology (section 11), then against the
// last cosigned head of its log: a larger size needs the consistency proof (args.proof of a sequence step).
// It returns the warnings of the verdict (quorum_below_majority when k <= n/2).
func VerifyCheckpoint(st *FleetState, heads Heads, note []byte, consistency []merkle.Hash) (*Checkpoint, []string, error) {
	n0, err := logNote(st, note)
	if err != nil {
		return nil, nil, err
	}
	man, text, logID, size, rootB, parsed := n0.man, n0.text, n0.log, n0.size, n0.root, n0.lines
	lines := []string{n0.origin}

	// Cosignatures: distinct manifest witnesses, each counted once; unknown and failing lines are ignored.
	w, _ := man.V.Get("witnesses")
	wk, _ := w.Get("keys")
	k, n := int(num(w, "k")), len(wk.Arr)
	counted := map[string]int64{}
	for i := range wk.Arr {
		wv, err := ParseWitnessVkey(wk.Arr[i].Str)
		if err != nil {
			continue
		}
		id := keyID(wv.Name, wv.Kind, wv.Raw)
		for _, s := range parsed {
			if s.name != wv.Name || !bytes.Equal(s.id, id) || len(s.sig) < 8 {
				continue
			}
			t := int64(binary.BigEndian.Uint64(s.sig[:8]))
			if CosignatureValid(wv, lines[0], size, rootB, text, t, s.sig[8:]) {
				if old, seen := counted[wv.Name]; !seen || t > old {
					counted[wv.Name] = t
				}
			}
		}
	}
	if len(counted) < k {
		return nil, nil, reason.New(reason.SigThreshold)
	}
	cp := &Checkpoint{Log: logID, Size: size, Cosigned: len(counted), Witnesses: n, Quorum: k, Text: text}
	copy(cp.Root[:], rootB)
	for _, t := range counted {
		if t > st.Now+st.Skew {
			return nil, nil, reason.New(reason.NotYetValid)
		}
		if t > cp.CosignTime {
			cp.CosignTime = t
		}
	}
	var warnings []string
	if 2*k <= n {
		warnings = []string{reason.QuorumBelowMajority}
	}

	// Against the last cosigned head of this log.
	if prev := heads[logID]; prev != nil {
		if merkle.VerifyConsistency(prev.Size, cp.Size, prev.Root, cp.Root, consistency) != nil {
			return nil, warnings, reason.New(reason.CheckpointInconsistent)
		}
	}
	return cp, warnings, nil
}

// CosignatureValid checks one witness's cosignature value (after its 8-byte timestamp) over a checkpoint: Ed25519
// cosignature/v1 over the note text, or ML-DSA-44 over the CosignedSubtree from 0 to size (C2SP tlog-cosignature;
// J8). origin, size and root are the checkpoint's first three lines; text is the note text they make.
func CosignatureValid(wv *Vkey, origin string, size uint64, root, text []byte, t int64, sig []byte) bool {
	switch wv.Kind {
	case VkeyWitness:
		msg := append([]byte("cosignature/v1\ntime "+strconv.FormatInt(t, 10)+"\n"), text...)
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(wv.Raw, msg, sig)
	case VkeyWitnessMLDSA:
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), wv.Raw)
		msg, ok := CosignedSubtree(wv.Name, uint64(t), origin, 0, size, root)
		return err == nil && ok && mldsa.Verify(pk, msg, sig, nil) == nil
	}
	return false
}

// CosignedSubtree is the message an ML-DSA-44 cosigner signs (C2SP tlog-cosignature): a 12-byte label, the
// cosigner name and log origin each with a one-byte length, the timestamp, start and end as big-endian uint64, and
// the 32-byte hash. ok is false when a name or origin is empty or longer than 255 bytes, or the hash is not 32 bytes.
func CosignedSubtree(name string, t uint64, origin string, start, end uint64, hash []byte) ([]byte, bool) {
	if len(name) == 0 || len(name) > 255 || len(origin) == 0 || len(origin) > 255 || len(hash) != 32 {
		return nil, false
	}
	b := append([]byte("subtree/v1\n\x00"), byte(len(name)))
	b = append(b, name...)
	b = binary.BigEndian.AppendUint64(b, t)
	b = append(b, byte(len(origin)))
	b = append(b, origin...)
	b = binary.BigEndian.AppendUint64(b, start)
	b = binary.BigEndian.AppendUint64(b, end)
	return append(b, hash...), true
}

// keyID is the signed-note key id: the first 4 bytes of SHA-256(name || 0x0A || type || key).
func keyID(name string, kind byte, raw []byte) []byte {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0x0A, kind})
	h.Write(raw)
	return h.Sum(nil)[:4]
}

// Accept records cp as its log's head (call after an accepted verdict).
func (h Heads) Accept(cp *Checkpoint) {
	if prev := h[cp.Log]; prev == nil || cp.Size >= prev.Size {
		h[cp.Log] = cp
	}
}
