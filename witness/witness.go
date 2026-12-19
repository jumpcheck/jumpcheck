// Package witness is a transparency-log witness (SPEC-formats 11, ADR-0006): it cosigns a log's checkpoint only
// when it is consistent with the last checkpoint it cosigned for that log, so a log that drops or rewrites records
// after a checkpoint cannot get a new cosignature (O3). It speaks C2SP tlog-witness (POST /add-checkpoint) and signs
// C2SP checkpoint cosignatures with an ML-DSA-44 key (type 0x06, the default, as C2SP recommends) or an Ed25519 key
// (cosignature/v1, type 0x04), the two types SPEC-formats 11 accepts (J8).
//
// A witness is meant to be run by a party other than the fleet's operator. It holds no fleet state: it is configured
// with the logs it witnesses (their origin and log key) and keeps, per log, the last checkpoint it cosigned.
package witness

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

const (
	// BodyCap bounds a request: the old size line, at most 63 proof lines and a checkpoint (SPEC-formats 1.6).
	BodyCap       = 64*49 + 64 + objects.CheckpointCap
	maxProofLines = 63        // C2SP tlog-witness
	maxNoteSigs   = 16        // SPEC-formats 11: the log line and at most 15 more
	sigPrefix     = "\u2014 " // U+2014 and a space, the signed-note signature line prefix
	stateDir      = "state"
	incidentsFile = "incidents.jsonl"
)

// Log is one log this witness cosigns: its origin is the name of its log key (SPEC-formats 11).
type Log struct {
	Key *objects.Vkey
	id  []byte
}

// Config is a witness.
type Config struct {
	Name string          // the witness key's name, as in its vkey
	Key  crypto.Signer   // the cosigning key: *mldsa.PrivateKey (ML-DSA-44) or ed25519.PrivateKey
	Logs []*objects.Vkey // the log keys it witnesses (kind 0x01); each one's name is its origin
	Dir  string          // where the latest cosigned checkpoint of each log and the incident journal live
	Now  func() time.Time
}

// Witness cosigns checkpoints. All checks and the update of a log's state run under one lock, so two requests
// cannot both cosign from the same old size (C2SP tlog-witness: check and persist atomically).
type Witness struct {
	cfg  Config
	kind byte   // objects.VkeyWitnessMLDSA or objects.VkeyWitness
	pub  []byte // the public key as the vkey carries it
	id   []byte
	logs map[string]*Log
	mu   sync.Mutex
}

// Incident is a request from a known log, validly signed, that the witness refused because it is inconsistent with
// what it cosigned before: evidence of a log that lost, dropped or rewrote records (O3).
type Incident struct {
	Time      int64  `json:"t"`
	Origin    string `json:"origin"`
	Kind      string `json:"kind"` // rollback, fork or inconsistent
	Cosigned  uint64 `json:"cosigned_size"`
	CosRoot   string `json:"cosigned_root"`
	Offered   uint64 `json:"offered_size"`
	OfferRoot string `json:"offered_root"`
	Note      string `json:"note"` // the offered checkpoint, exact text
}

// New checks the configuration and creates the state directory.
func New(cfg Config) (*Witness, error) {
	if cfg.Name == "" || len(cfg.Name) > 64 || strings.ContainsFunc(cfg.Name, func(r rune) bool { return r <= ' ' || r == '+' }) {
		return nil, errors.New("witness: the name must be 1 to 64 characters without space, + or control characters")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	w := &Witness{cfg: cfg, logs: map[string]*Log{}}
	var err error
	if w.kind, w.pub, err = keyInfo(cfg.Key); err != nil {
		return nil, err
	}
	w.id = keyID(cfg.Name, w.kind, w.pub)
	for _, k := range cfg.Logs {
		if _, dup := w.logs[k.Name]; dup {
			return nil, fmt.Errorf("witness: log %s listed twice", k.Name)
		}
		w.logs[k.Name] = &Log{Key: k, id: keyID(k.Name, objects.VkeyLog, k.Raw)}
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, stateDir), 0o700); err != nil {
		return nil, err
	}
	return w, nil
}

func keyInfo(key crypto.Signer) (byte, []byte, error) {
	switch k := key.(type) {
	case *mldsa.PrivateKey:
		pub := k.PublicKey().Bytes()
		if len(pub) != 1312 {
			return 0, nil, errors.New("witness: an ML-DSA key must be ML-DSA-44")
		}
		return objects.VkeyWitnessMLDSA, pub, nil
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return 0, nil, errors.New("witness: bad Ed25519 key")
		}
		return objects.VkeyWitness, k.Public().(ed25519.PublicKey), nil
	}
	return 0, nil, errors.New("witness: the key must be ML-DSA-44 or Ed25519")
}

func vkey(name string, kind byte, pub []byte) string {
	return name + "+" + hex.EncodeToString(keyID(name, kind, pub)) + "+" + base64.StdEncoding.EncodeToString(append([]byte{kind}, pub...))
}

// Vkey is the witness's verifier key, as a fleet manifest lists it under witnesses.keys.
func (w *Witness) Vkey() string { return vkey(w.cfg.Name, w.kind, w.pub) }

// VkeyFor is the vkey of a witness key under a name, without opening a witness.
func VkeyFor(name string, key crypto.Signer) (string, error) {
	kind, pub, err := keyInfo(key)
	if err != nil {
		return "", err
	}
	return vkey(name, kind, pub), nil
}

// keyID is the signed-note key id: the first 4 bytes of SHA-256(name || 0x0A || type || key).
func keyID(name string, kind byte, raw []byte) []byte {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0x0A, kind})
	h.Write(raw)
	return h.Sum(nil)[:4]
}

// Error is a refusal with its HTTP status (C2SP tlog-witness).
type Error struct {
	Status int
	Size   uint64 // for 409: the size of the latest cosigned checkpoint
	Msg    string
}

func (e *Error) Error() string { return strconv.Itoa(e.Status) + ": " + e.Msg }

func fail(status int, msg string) *Error { return &Error{Status: status, Msg: msg} }

// request is a parsed add-checkpoint body.
type request struct {
	old    uint64
	proof  []merkle.Hash
	note   []byte
	text   []byte // the checkpoint body, ending in a newline: what the log signed
	origin string
	size   uint64
	root   merkle.Hash
}

func parseUint(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, 63)
	return n, err == nil && strconv.FormatUint(n, 10) == s
}

func parse(body []byte) (*request, *Error) {
	bad := func(m string) (*request, *Error) { return nil, fail(http.StatusBadRequest, m) }
	if len(body) > BodyCap || bytes.IndexByte(body, '\r') >= 0 {
		return bad("request too large or with a carriage return")
	}
	head, note, ok := bytes.Cut(body, []byte("\n\n"))
	if !ok {
		return bad("no empty line after the proof")
	}
	lines := strings.Split(string(head), "\n")
	r := &request{note: note}
	old, ok := strings.CutPrefix(lines[0], "old ")
	if !ok {
		return bad("the first line must be old <size>")
	}
	if r.old, ok = parseUint(old); !ok {
		return bad("the old size is not a decimal")
	}
	if len(lines)-1 > maxProofLines {
		return bad("more than 63 proof lines")
	}
	for _, l := range lines[1:] {
		b, err := base64.StdEncoding.Strict().DecodeString(l)
		if err != nil || len(b) != 32 {
			return bad("a proof line is not one base64 hash")
		}
		var h merkle.Hash
		copy(h[:], b)
		r.proof = append(r.proof, h)
	}
	// The checkpoint: origin, size, root, optional extension lines, an empty line, signature lines.
	if len(note) == 0 || note[len(note)-1] != '\n' || len(note) > objects.CheckpointCap {
		return bad("the checkpoint must end in a newline and fit its cap")
	}
	text, _, ok := bytes.Cut(note, []byte("\n\n"))
	if !ok {
		return bad("the checkpoint has no signature lines")
	}
	r.text = append(append([]byte(nil), text...), '\n')
	cl := strings.Split(string(text), "\n")
	if len(cl) < 3 || cl[0] == "" || len(cl[0]) > 255 {
		return bad("the checkpoint needs an origin, a size and a root")
	}
	r.origin = cl[0]
	if r.size, ok = parseUint(cl[1]); !ok {
		return bad("the checkpoint size is not a decimal")
	}
	rb, err := base64.StdEncoding.Strict().DecodeString(cl[2])
	if err != nil || len(rb) != 32 {
		return bad("the checkpoint root is not one base64 hash")
	}
	copy(r.root[:], rb)
	return r, nil
}

// signedByLog: at least one line by the log key and every such line valid (C2SP: 403 otherwise); other lines,
// cosignatures included, are ignored.
func signedByLog(l *Log, r *request) bool {
	_, sigs, _ := bytes.Cut(r.note, []byte("\n\n"))
	lines := strings.Split(strings.TrimSuffix(string(sigs), "\n"), "\n")
	if len(lines) > maxNoteSigs {
		return false
	}
	found := false
	for _, s := range lines {
		rest, ok := strings.CutPrefix(s, sigPrefix)
		if !ok {
			return false
		}
		name, b64s, _ := strings.Cut(rest, " ")
		raw, err := base64.StdEncoding.Strict().DecodeString(b64s)
		if err != nil || len(raw) < 5 || name != l.Key.Name || !bytes.Equal(raw[:4], l.id) {
			continue
		}
		if len(raw[4:]) != ed25519.SignatureSize || !ed25519.Verify(l.Key.Raw, r.text, raw[4:]) {
			return false
		}
		found = true
	}
	return found
}

// head is the latest cosigned checkpoint of a log, as persisted.
type head struct {
	Size uint64      `json:"size"`
	Root merkle.Hash `json:"-"`
	R64  string      `json:"root"`
	Note string      `json:"note"`
}

func (w *Witness) statePath(origin string) string {
	h := sha256.Sum256([]byte(origin))
	return filepath.Join(w.cfg.Dir, stateDir, hex.EncodeToString(h[:16])+".json")
}

func (w *Witness) load(origin string) (*head, error) {
	b, err := os.ReadFile(w.statePath(origin))
	if errors.Is(err, os.ErrNotExist) {
		return &head{Size: 0, Root: merkle.EmptyRoot()}, nil
	}
	if err != nil {
		return nil, err
	}
	var h head
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("witness: state of %s: %v", origin, err)
	}
	rb, err := base64.StdEncoding.DecodeString(h.R64)
	if err != nil || len(rb) != 32 {
		return nil, fmt.Errorf("witness: state of %s: bad root", origin)
	}
	copy(h.Root[:], rb)
	return &h, nil
}

// writeAtomic: temporary file, sync, rename, so a crash leaves the old state or the new one, never half of one.
func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (w *Witness) incident(kind string, r *request, h *head) {
	in := Incident{Time: w.cfg.Now().Unix(), Origin: r.origin, Kind: kind, Cosigned: h.Size,
		CosRoot: base64.StdEncoding.EncodeToString(h.Root[:]), Offered: r.size,
		OfferRoot: base64.StdEncoding.EncodeToString(r.root[:]), Note: string(r.note)}
	b, _ := json.Marshal(in)
	f, err := os.OpenFile(filepath.Join(w.cfg.Dir, incidentsFile), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	f.Write(append(b, '\n'))
	f.Sync()
	f.Close()
}

// AddCheckpoint is C2SP tlog-witness add-checkpoint: it returns the cosignature line, or an *Error.
func (w *Witness) AddCheckpoint(body []byte) ([]byte, error) {
	r, e := parse(body)
	if e != nil {
		return nil, e
	}
	l := w.logs[r.origin]
	if l == nil {
		return nil, fail(http.StatusNotFound, "unknown origin")
	}
	if !signedByLog(l, r) {
		return nil, fail(http.StatusForbidden, "no valid signature by the log key")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	h, err := w.load(r.origin)
	if err != nil {
		return nil, fail(http.StatusInternalServerError, err.Error())
	}
	// A validly signed checkpoint below what was cosigned is a rollback, whatever old size the client sent.
	if r.size < h.Size {
		w.incident("rollback", r, h)
	}
	if r.old > r.size {
		return nil, fail(http.StatusBadRequest, "old size above the checkpoint size")
	}
	if r.old != h.Size {
		return nil, &Error{Status: http.StatusConflict, Size: h.Size, Msg: "old size is not the latest cosigned size"}
	}
	if r.size == 0 && r.root != merkle.EmptyRoot() {
		return nil, fail(http.StatusUnprocessableEntity, "a size 0 checkpoint must have the empty root")
	}
	switch {
	case r.old == 0:
		if len(r.proof) != 0 {
			return nil, fail(http.StatusUnprocessableEntity, "no proof is sent from size 0")
		}
	case r.old == r.size:
		if r.root != h.Root || len(r.proof) != 0 {
			w.incident("fork", r, h)
			return nil, fail(http.StatusUnprocessableEntity, "same size, other root")
		}
	default:
		if merkle.VerifyConsistency(r.old, r.size, h.Root, r.root, r.proof) != nil {
			w.incident("inconsistent", r, h)
			return nil, fail(http.StatusUnprocessableEntity, "the consistency proof does not verify")
		}
	}
	line, err := w.cosign(r, w.cfg.Now().Unix())
	if err != nil {
		return nil, fail(http.StatusInternalServerError, "signing failed")
	}
	nh := head{Size: r.size, R64: base64.StdEncoding.EncodeToString(r.root[:]), Note: string(r.note) + line}
	b, _ := json.Marshal(nh)
	if err := writeAtomic(w.statePath(r.origin), b); err != nil {
		return nil, fail(http.StatusInternalServerError, "state not persisted: "+err.Error())
	}
	return []byte(line), nil
}

// cosign is a C2SP checkpoint cosignature line at time t: ML-DSA-44 over the CosignedSubtree from 0 to the size, or
// Ed25519 cosignature/v1 over the checkpoint text.
func (w *Witness) cosign(r *request, t int64) (string, error) {
	var sig []byte
	var err error
	if w.kind == objects.VkeyWitnessMLDSA {
		msg, ok := objects.CosignedSubtree(w.cfg.Name, uint64(t), r.origin, 0, r.size, r.root[:])
		if !ok {
			return "", errors.New("origin too long")
		}
		sig, err = w.cfg.Key.Sign(rand.Reader, msg, &mldsa.Options{})
	} else {
		msg := append([]byte("cosignature/v1\ntime "+strconv.FormatInt(t, 10)+"\n"), r.text...)
		sig, err = w.cfg.Key.Sign(nil, msg, crypto.Hash(0))
	}
	if err != nil {
		return "", err
	}
	raw := make([]byte, 0, 4+8+len(sig))
	raw = append(raw, w.id...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(t))
	raw = append(raw, sig...)
	return sigPrefix + w.cfg.Name + " " + base64.StdEncoding.EncodeToString(raw) + "\n", nil
}

// Incidents reads the incident journal, oldest first.
func (w *Witness) Incidents() ([]Incident, error) { return ReadIncidents(w.cfg.Dir) }

// ReadIncidents reads the incident journal in a witness state directory, oldest first.
func ReadIncidents(dir string) ([]Incident, error) {
	f, err := os.Open(filepath.Join(dir, incidentsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Incident
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<20)
	for sc.Scan() {
		var in Incident
		if json.Unmarshal(sc.Bytes(), &in) == nil {
			out = append(out, in)
		}
	}
	return out, sc.Err()
}

// Handler serves POST /add-checkpoint and nothing else.
func (w *Witness) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /add-checkpoint", func(rw http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(rw, req.Body, BodyCap))
		if err != nil {
			http.Error(rw, "request too large", http.StatusBadRequest)
			return
		}
		out, err := w.AddCheckpoint(body)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				http.Error(rw, "internal error", http.StatusInternalServerError)
				return
			}
			if e.Status == http.StatusConflict {
				rw.Header().Set("Content-Type", "text/x.tlog.size")
				rw.WriteHeader(http.StatusConflict)
				fmt.Fprintf(rw, "%d\n", e.Size)
				return
			}
			http.Error(rw, e.Msg, e.Status)
			return
		}
		rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
		rw.Write(out)
	})
	return m
}
