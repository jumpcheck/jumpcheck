// Package opener is the fleet's opener (ADR-0019, SPEC-opener.md): it holds the audit key, dials the controller,
// claims reads whose receipts the controller logged, checks each read itself, logs its opening before it decrypts
// anything, and answers only from leaves covered by a witness-cosigned checkpoint.
package opener

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"crypto/hpke"

	"github.com/jumpcheck/jumpcheck/formats/envelope"
	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Config is what an opener is configured with. Everything else it learns from the controller and checks.
type Config struct {
	Controller string             // the controller's origin, e.g. https://controller.example
	Fleet      string             // the fleet id
	Genesis    string             // the pinned genesis manifest digest
	ID         string             // the opener's id in the manifest (opn or opn-*)
	Key        ed25519.PrivateKey // the opener key: signs requests and answer statements
	LogKey     ed25519.PrivateKey // the key of the opener's own log
	Audit      hpke.PrivateKey    // the audit key
	StateDir   string             // the opener's own log and pseudonym secret live here
	Client     *http.Client       // nil means http.DefaultClient
	Now        func() int64       // nil means time.Now
	Claim      int                // jobs per claim, 1..16; 0 means 4
	WaitS      int                // long-poll seconds, 0..30
}

// Opener is one running opener.
type Opener struct {
	cfg    Config
	st     *objects.FleetState
	man    *objects.Manifest
	secret []byte // pseudonym secret

	own      [][]byte              // the opener's own log, stored leaves
	ownSt    *objects.LeafState    // its verifier state
	openings map[string]ownOpening // request id -> its opening in the own log
	answered map[int64]bool        // own-log openings that have their answer leaf
	nodes    *objects.LeafState    // the mirrored node logs, verified but not opened
	mirrors  map[string]*mirror    // log -> its verified copy
	ekeys    map[string][]byte     // "<log>/<epoch>" -> an epoch key a read's range needed
	watch    map[int64]string      // ctl index -> digest of the evidence_read leaf opened before a head covered it
	hw       int64                 // highest manifest serial a cosigned node log shows applied
	checked  int                   // own leaves compared with the controller's cosigned copy
	posted   int                   // own leaves the controller acknowledged
}

// ownOpening is an opening in the own log and the scope it was written for.
type ownOpening struct {
	idx   int64
	scope string
}

type mirror struct {
	leaves [][]byte
	hashes []merkle.Hash
	head   *objects.Checkpoint
	note   []byte
	heads  objects.Heads
	// notes are the verified checkpoints by size, the newest notesMax kept: an export is cut at one of them
	// (SPEC-opener 4.1 step 6), and the reader chose its size before the receipt moved the head on.
	notes map[uint64][]byte
}

// notesMax bounds the checkpoints a mirror keeps per log.
const notesMax = 256

// opened is one node record a read's range needed, and the leaf key it opened with.
type opened struct {
	rec *objects.Record
	key []byte
}

const (
	ownLog    = "log.b64"
	secretF   = "pseudonym.key"
	watchF    = "ctl-watch.json"
	hwF       = "manifest-hw"
	sealedD   = "sealed"
	maxClaims = 16
)

var reqID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// New opens the opener's state directory: its own log (read back, checked later against the manifest) and its
// pseudonym secret, made once.
func New(cfg Config) (*Opener, error) {
	if !objects.OpenerID(cfg.ID) || cfg.Key == nil || cfg.LogKey == nil || cfg.Audit == nil || cfg.StateDir == "" {
		return nil, errors.New("opener: id, key, log key, audit key and state directory are required")
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	o := &Opener{cfg: cfg, openings: map[string]ownOpening{}, answered: map[int64]bool{}, mirrors: map[string]*mirror{},
		ekeys: map[string][]byte{}, watch: map[int64]string{}}
	if b, err := os.ReadFile(filepath.Join(cfg.StateDir, watchF)); err == nil {
		if err := json.Unmarshal(b, &o.watch); err != nil {
			return nil, errors.New("opener: " + watchF + " does not parse")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	sp := filepath.Join(cfg.StateDir, secretF)
	if b, err := os.ReadFile(sp); err == nil {
		if o.secret, err = hex.DecodeString(strings.TrimSpace(string(b))); err != nil || len(o.secret) != 32 {
			return nil, errors.New("opener: " + secretF + " is not 32 bytes of hex")
		}
	} else {
		o.secret = make([]byte, 32)
		if _, err := rand.Read(o.secret); err != nil {
			return nil, err
		}
		if err := writeAtomic(sp, []byte(hex.EncodeToString(o.secret)+"\n")); err != nil {
			return nil, err
		}
	}
	if b, err := os.ReadFile(filepath.Join(cfg.StateDir, hwF)); err == nil {
		if o.hw, err = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err != nil || o.hw < 0 {
			return nil, errors.New("opener: " + hwF + " is not a serial")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	lp := filepath.Join(cfg.StateDir, ownLog)
	raw, err := os.ReadFile(lp)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	// A last line without its newline is a write a crash cut short: it was never sent (flush follows the fsync),
	// so it is dropped. Any other bad line stops the opener.
	if cut := bytes.LastIndexByte(raw, '\n') + 1; cut < len(raw) {
		if err := os.Truncate(lp, int64(cut)); err != nil {
			return nil, err
		}
		raw = raw[:cut]
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 1<<16), objects.LeafCap*2)
	for sc.Scan() {
		b, err := base64.StdEncoding.Strict().DecodeString(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("opener: own log line %d: %w", len(o.own), err)
		}
		o.own = append(o.own, b)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *Opener) now() int64 {
	if o.cfg.Now != nil {
		return o.cfg.Now()
	}
	return time.Now().Unix()
}

// Fault is a refusal from the controller: the HTTP status and its problem.
type Fault struct {
	Status int
	Code   string
	Detail string
}

func (e *Fault) Error() string {
	return "controller " + strconv.Itoa(e.Status) + " " + e.Code + ": " + e.Detail
}

// call makes one signed call (SPEC-opener.md section 2).
func (o *Opener) call(ctx context.Context, op string, in, out any) error {
	return o.callTo(ctx, o.cfg.Controller, op, in, out)
}

// callTo sends a call addressed to the configured controller to base (tests: a request that reaches another one).
func (o *Opener) callTo(ctx context.Context, base, op string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	payload, err := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.NSOpenerRequest, "fleet": o.cfg.Fleet, "opener": o.cfg.ID,
		"op": op, "aud": o.cfg.Controller, "time": o.now(), "nonce": b64(nonce), "body": objects.Digest(body)})
	if err != nil {
		return err
	}
	sig, err := sshsig.Sign(o.cfg.Key, objects.NSOpenerRequest, payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		base+"/opener/v1/fleets/"+o.cfg.Fleet+"/"+op, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Jumpcheck-Opener-Request", b64(envelope.Encode(payload, sig)))
	cl := o.cfg.Client
	if cl == nil {
		cl = http.DefaultClient
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var p struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(rb, &p)
		return &Fault{Status: resp.StatusCode, Code: p.Code, Detail: p.Detail}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(rb, out)
}

// Sync verifies the manifest and topology chains from the pinned genesis, checks this opener is in the manifest,
// replays its own log and sends the controller whatever part of it the controller does not hold yet.
func (o *Opener) Sync(ctx context.Context) error {
	st := o.st
	if st == nil {
		st = &objects.FleetState{Fleet: o.cfg.Fleet, Genesis: o.cfg.Genesis, Skew: 60}
	}
	chain := func(op string, verify func([]byte) ([]byte, error), have int) error {
		var out struct {
			Envelopes [][]byte `json:"envelopes"`
		}
		if err := o.call(ctx, op, map[string]int{"from": have + 1}, &out); err != nil {
			return err
		}
		for _, env := range out.Envelopes {
			e, err := envelope.Parse(env, objects.BundleCap)
			if err != nil {
				return fmt.Errorf("opener: %s: %w", op, err)
			}
			pv, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: objects.BundleCap})
			if err != nil {
				return fmt.Errorf("opener: %s: %w", op, err)
			}
			if iv, ok := pv.Get("issued"); ok {
				st.Now = int64(iv.Num)
			}
			if _, err := verify(env); err != nil {
				return fmt.Errorf("opener: %s serial %d: %w", op, have+1, err)
			}
			have++
		}
		return nil
	}
	if err := chain("manifests", func(env []byte) ([]byte, error) {
		m, err := objects.VerifyManifest(st, env)
		if err == nil {
			st.Manifests = append(st.Manifests, m.Payload)
		}
		return nil, err
	}, len(st.Manifests)); err != nil {
		return err
	}
	if err := chain("topologies", func(env []byte) ([]byte, error) {
		t, err := objects.VerifyTopology(st, env)
		if err == nil {
			st.Topologies = append(st.Topologies, t.Payload)
		}
		return nil, err
	}, len(st.Topologies)); err != nil {
		return err
	}
	man, err := st.Stored()
	if err != nil || man == nil {
		return errors.New("opener: no manifest from the pinned genesis")
	}
	me := man.Opener(o.cfg.ID)
	if me == nil || me.Key == nil || !bytes.Equal(me.Key.Raw, o.cfg.Key.Public().(ed25519.PublicKey)) {
		return errors.New("opener: the manifest does not list this opener with this key")
	}
	if me.Log == nil || !bytes.Equal(me.Log.Raw, o.cfg.LogKey.Public().(ed25519.PublicKey)) {
		return errors.New("opener: the manifest does not list this opener's log key")
	}
	if err := o.current(man, st.Skew); err != nil {
		return err
	}
	o.st, o.man = st, man
	if o.ownSt == nil {
		o.ownSt = &objects.LeafState{Fleet: o.cfg.Fleet, Manifest: man}
		for i, b := range o.own {
			r, err := o.ownSt.Append(b)
			if err != nil {
				return fmt.Errorf("opener: own log leaf %d: %w", i, err)
			}
			o.note(int64(i), r)
		}
		o.nodes = &objects.LeafState{Fleet: o.cfg.Fleet, Manifest: man}
	}
	if err := o.checkOwn(ctx); err != nil {
		return err
	}
	if err := o.flush(ctx); err != nil {
		return err
	}
	if len(o.watch) > 0 {
		if err := o.syncLog(ctx, "ctl"); err != nil {
			return err
		}
	}
	return o.checkWatch()
}

// current refuses a newest manifest past its end: a controller that withholds newer manifests must not keep the
// opener on an old one (the chain's own windows are checked at each manifest's issue time).
//
// Nodes log the manifest serial they run on in clear (epoch and bundle_apply leaves), and the witnesses cosign
// those logs: the opener keeps the highest such serial and refuses a chain that ends below it, so a controller
// cannot hold back from the opener alone a manifest the fleet already runs on.
func (o *Opener) current(man *objects.Manifest, skew int64) error {
	if na := num(man.V, "not_after"); o.now() >= na+skew {
		return fmt.Errorf("opener: the newest manifest the controller has (serial %d) ended at %d; the controller is "+
			"behind or withholds a newer one, so this opener answers nothing until the fleet's root issues one", man.Serial, na)
	}
	if int64(man.Serial) < o.hw {
		return fmt.Errorf("opener: the controller's manifest chain ends at serial %d, but a cosigned node log shows "+
			"serial %d applied; the controller withholds a manifest, so this opener answers nothing until it serves it",
			man.Serial, o.hw)
	}
	return nil
}

// sawManifest raises the high-water manifest serial from one verified node leaf's clear state.
func (o *Opener) sawManifest(leaf []byte) error {
	var hdr struct {
		State *struct {
			Manifest int64 `json:"manifest_serial"`
		} `json:"state"`
	}
	if json.Unmarshal(leaf, &hdr) != nil || hdr.State == nil || hdr.State.Manifest <= o.hw {
		return nil
	}
	o.hw = hdr.State.Manifest
	return writeAtomic(filepath.Join(o.cfg.StateDir, hwF), []byte(strconv.FormatInt(o.hw, 10)+"\n"))
}

// checkOwn reads the own log back from the controller up to its newest cosigned checkpoint and compares it with
// the log on disk: what readers, auditors and the witnesses see must be what this opener wrote. It runs before
// flush, so a copy the controller holds beyond the disk (a lost tail, a forged leaf) is found, not overwritten.
func (o *Opener) checkOwn(ctx context.Context) error {
	if err := o.syncLog(ctx, o.cfg.ID); err != nil {
		return fmt.Errorf("opener: its own log at the controller: %w", err)
	}
	m := o.mirrors[o.cfg.ID]
	for ; o.checked < len(m.leaves); o.checked++ {
		if i := o.checked; i >= len(o.own) || !bytes.Equal(m.leaves[i], o.own[i]) {
			return fmt.Errorf("opener: ALARM: the cosigned copy of this opener's log at the controller differs from "+
				"the log on its disk at leaf %d (%d leaves there, %d here). Either the disk lost leaves or the "+
				"controller holds leaves this opener did not write. The opener answers nothing more: give its state "+
				"directory to the fleet's auditor", i, len(m.leaves), len(o.own))
		}
	}
	return nil
}

// note indexes one own-log record: openings by request id, and which openings have their answer.
func (o *Opener) note(idx int64, r *objects.Record) {
	switch {
	case r == nil:
	case r.Kind == "opening" && str(r.V, "request_id") != "":
		o.openings[str(r.V, "request_id")] = ownOpening{idx: idx, scope: scopeOf(r.V)}
	case r.Kind == "answer":
		o.answered[num(r.V, "opening")] = true
	}
}

// scopeOf is what an opening was written for: receipt, ctl index, logs and range.
func scopeOf(v *jcss.Value) string {
	return str(v, "receipt") + "|" + strconv.FormatInt(num(v, "ctl_idx"), 10) + "|" + strings.Join(setOf(v, "logs"), ",") +
		"|" + strconv.FormatInt(num(v, "from_idx"), 10) + "|" + strconv.FormatInt(num(v, "to_idx"), 10)
}

// checkWatch compares every watched ctl index a cosigned head now covers with the leaf the opener opened a read
// for. A different leaf means the controller showed the opener a read its log does not hold: the opener stops.
func (o *Opener) checkWatch() error {
	m := o.mirrors["ctl"]
	if m == nil || m.head == nil {
		return nil
	}
	changed := false
	for idx, d := range o.watch {
		if uint64(idx) >= m.head.Size {
			continue
		}
		if objects.Digest(m.leaves[idx]) != d {
			return fmt.Errorf("opener: ALARM: the cosigned ctl log holds another leaf at %d than the evidence_read this "+
				"opener opened a read for; the controller showed it a read its log does not hold. The opener answers "+
				"nothing more: give its own log and %s to the fleet's auditor", idx, watchF)
		}
		delete(o.watch, idx)
		changed = true
	}
	if changed {
		return o.saveWatch()
	}
	return nil
}

func (o *Opener) saveWatch() error {
	b, err := json.Marshal(o.watch)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(o.cfg.StateDir, watchF), b)
}

// flush sends the own leaves the controller has not acknowledged, then a checkpoint of the own log.
func (o *Opener) flush(ctx context.Context) error {
	for o.posted < len(o.own) {
		var out struct {
			Size int `json:"size"`
		}
		if err := o.call(ctx, "append", map[string][]byte{"leaf": o.own[o.posted]}, &out); err != nil {
			var f *Fault
			if errors.As(err, &f) && f.Status == http.StatusConflict {
				return fmt.Errorf("opener: the controller's copy of the own log differs: %w", err)
			}
			return err
		}
		o.posted++
	}
	if len(o.own) == 0 {
		return nil
	}
	return o.call(ctx, "checkpoint", map[string][]byte{"note": o.ownCheckpoint()}, nil)
}

// ownCheckpoint signs the own log's head with the log key (C2SP signed note).
func (o *Opener) ownCheckpoint() []byte {
	hs := make([]merkle.Hash, len(o.own))
	for i, b := range o.own {
		hs[i] = merkle.LeafHash(b)
	}
	root := merkle.Root(hs)
	me := o.man.Opener(o.cfg.ID)
	text := me.Log.Name + "\n" + strconv.Itoa(len(o.own)) + "\n" + b64(root[:]) + "\n"
	id := sha256.Sum256(append([]byte(me.Log.Name+"\n\x01"), me.Log.Raw...))
	sig := ed25519.Sign(o.cfg.LogKey, []byte(text))
	return []byte(text + "\n\xe2\x80\x94 " + me.Log.Name + " " + b64(append(id[:4:4], sig...)) + "\n")
}

// writeOwn checks a record as the next own leaf and writes it to disk with fsync; flush sends it.
func (o *Opener) writeOwn(rec jcss.Obj) (int64, error) {
	if o.ownSt == nil {
		return 0, errors.New("opener: the own log state is being rebuilt; sync first")
	}
	idx := int64(len(o.own))
	leaf, err := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.TypLeaf, "fleet": o.cfg.Fleet, "log": o.cfg.ID, "idx": idx,
		"rec": rec})
	if err != nil {
		return 0, err
	}
	r, err := o.ownSt.Append(leaf)
	if err != nil {
		return 0, fmt.Errorf("opener: own leaf %d: %w", idx, err)
	}
	f, err := os.OpenFile(filepath.Join(o.cfg.StateDir, ownLog), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return 0, err
	}
	_, err = f.WriteString(b64(leaf) + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		o.ownSt = nil // it took a leaf the disk did not: Sync rebuilds it from the own log
		return 0, err
	}
	o.own = append(o.own, leaf)
	o.note(idx, r)
	return idx, nil
}

// Job is one read, as claimed.
type Job struct {
	RequestID  string `json:"request_id"`
	Receipt    []byte `json:"receipt"`
	Query      []byte `json:"query"`
	CtlIdx     int64  `json:"ctl_idx"`
	CtlLeaf    []byte `json:"ctl_leaf"`
	CtlLeafKey []byte `json:"ctl_leaf_key"`
	Holder     []byte `json:"holder"`
}

// Refusal is why a job was not answered.
type Refusal struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func refuse(code, detail string) *Refusal { return &Refusal{Code: code, Detail: detail} }

// Step syncs, claims up to Claim jobs and answers each. It returns how many jobs it handled.
func (o *Opener) Step(ctx context.Context) (int, error) {
	if err := o.Sync(ctx); err != nil {
		return 0, err
	}
	n := o.cfg.Claim
	if n < 1 || n > maxClaims {
		n = 4
	}
	var out struct {
		Jobs []Job `json:"jobs"`
	}
	if err := o.call(ctx, "claim", map[string]int{"max": n, "wait_s": o.cfg.WaitS}, &out); err != nil {
		return 0, err
	}
	for _, j := range out.Jobs {
		sealed, rf, err := o.Handle(ctx, j)
		if err != nil {
			return 0, err // the job's lease runs out and it is offered again
		}
		res := map[string]any{"request_id": j.RequestID}
		if rf != nil {
			res["refused"] = rf
		} else {
			res["sealed"] = sealed
		}
		if err := o.call(ctx, "result", res, nil); err != nil {
			var f *Fault
			if !errors.As(err, &f) || f.Status != http.StatusConflict {
				return 0, err
			}
		}
		if sealed != nil {
			_ = os.Remove(o.sealedPath(j.RequestID))
		}
	}
	return len(out.Jobs), nil
}

// Run steps until ctx ends, backing off after errors.
func (o *Opener) Run(ctx context.Context, logf func(string, ...any)) error {
	back := time.Second
	for ctx.Err() == nil {
		if _, err := o.Step(ctx); err != nil {
			logf("opener: %v (retry in %s)", err, back)
			select {
			case <-ctx.Done():
			case <-time.After(back):
			}
			if back < time.Minute {
				back *= 2
			}
			continue
		}
		back = time.Second
	}
	return ctx.Err()
}

// readQuery is the part of a ReadQuery the opener checks against the logged record and answers.
type readQuery struct {
	Resource string          `json:"resource"`
	Tier     string          `json:"tier"`
	Logs     []string        `json:"logs"`
	FromIdx  *int64          `json:"from_idx"`
	ToIdx    *int64          `json:"to_idx"`
	Reason   []byte          `json:"reason"`
	Filter   json.RawMessage `json:"filter"`
}

// Handle runs SPEC-opener.md section 4 on one job: a refusal before the opening opens nothing. An error is a fault
// of this opener or the transport, not of the read; the job is offered again and resumes from its opening.
func (o *Opener) Handle(ctx context.Context, j Job) ([]byte, *Refusal, error) {
	if !reqID.MatchString(j.RequestID) {
		return nil, refuse(reason.FieldInvalid, "the job's request id is not 32 lowercase hex digits"), nil
	}
	// 1. Replay. An opening this opener wrote and did not answer (a crash, a lost transport) resumes; an answered
	// one is sent again while its sealed copy is on disk.
	own, resumed := o.openings[j.RequestID]
	if resumed && o.answered[own.idx] {
		if b, err := os.ReadFile(o.sealedPath(j.RequestID)); err == nil {
			return b, nil, nil
		}
		return nil, refuse(reason.ReceiptReplay, "the opener answered this request before and the controller has the "+
			"result; a lost answer needs a new read"), nil
	}
	// 2. The holder, as a kept object, and a reader.
	h, err := objects.VerifyHolderKept(o.st, j.Holder)
	if err != nil || h.Kind != "reader" {
		return nil, refuse(orCode(err, reason.HolderUnregistered), "the job's holder is not a reader holder of this fleet"), nil
	}
	// 3. The evidence_read leaf, opened with its leaf key, and its receipt at the record's time.
	log, idx, rec, err := objects.OpenRead(o.cfg.Fleet, []*objects.Holder{h}, o.st.History(), j.CtlLeaf, j.CtlLeafKey)
	if err != nil {
		return nil, refuse(orCode(err, reason.LeafInvalid), "the evidence_read leaf does not open and verify"), nil
	}
	if log != "ctl" || idx != j.CtlIdx || rec.Kind != "evidence_read" || str(rec.V, "request_id") != j.RequestID ||
		!bytes.Equal(b64v(rec.V, "receipt"), j.Receipt) || str(rec.V, "principal") != h.Principal {
		return nil, refuse(reason.ReceiptMismatch, "the ctl leaf is not the evidence_read of this request and receipt"), nil
	}
	t := num(rec.V, "t")
	if t > o.now()+o.st.Skew {
		return nil, refuse(reason.NotYetValid, "the evidence_read record is dated after the opener's clock"), nil
	}
	if t < h.Enrolled || t >= h.NotAfter {
		return nil, refuse(reason.HolderUnregistered, "the reader's holder was not in force when the read was logged"), nil
	}
	// The ctl leaf, when a cosigned ctl head already covers it, must be the one in the log; otherwise the opener
	// watches its index until a head does (checkWatch).
	if err := o.syncLog(ctx, "ctl"); err != nil {
		return nil, nil, err
	}
	m := o.mirrors["ctl"]
	covered := m.head != nil && uint64(j.CtlIdx) < m.head.Size
	if covered && !bytes.Equal(m.leaves[j.CtlIdx], j.CtlLeaf) {
		return nil, refuse(reason.OpeningUnlogged, "the cosigned ctl log holds another leaf at ctl_idx"), nil
	}
	// An export (auditor bundle) has its own steps 4 to 8 (SPEC-opener 4.1).
	if str(rec.V, "surface") == "export" {
		return o.export(ctx, j, rec, own, resumed, covered)
	}
	// 4. The query is the one the reader signed for.
	var q readQuery
	dec := json.NewDecoder(bytes.NewReader(j.Query))
	if objects.Digest(j.Query) != str(rec.V, "query_hash") || dec.Decode(&q) != nil || q.FromIdx == nil || q.ToIdx == nil {
		return nil, refuse(reason.ReceiptMismatch, "the query bytes are not the ones the receipt covers"), nil
	}
	logs := setOf(rec.V, "logs")
	if q.Tier != str(rec.V, "tier") || strings.Join(sorted(q.Logs), ",") != strings.Join(logs, ",") ||
		*q.FromIdx != num(rec.V, "from_idx") || *q.ToIdx != num(rec.V, "to_idx") || !bytes.Equal(q.Reason, b64v(rec.V, "reason")) {
		return nil, refuse(reason.ReceiptMismatch, "the query's tier, logs, range or reason differ from the receipt's"), nil
	}
	if *q.ToIdx-*q.FromIdx >= objects.ReadRangeMax {
		return nil, refuse(reason.SizeExceeded, "the range spans more than 65536 indices; split the read"), nil
	}
	if len(q.Filter) > 0 && string(q.Filter) != "null" {
		return nil, refuse(reason.FieldInvalid, "this opener does not apply filters yet; ask without one"), nil
	}
	if q.Tier == "t2" {
		return nil, refuse(reason.FieldInvalid, "this opener answers T2 only as an auditor bundle (surface export); "+
			"rows with leaf keys are not built yet (SPEC-opener 5); ask at T1"), nil
	}
	if q.Resource != "sessions" && q.Resource != "accesses" {
		return nil, refuse(reason.FieldInvalid, "this opener answers sessions and accesses, not "+q.Resource), nil
	}
	answerKey, err := receiptAnswerKey(j.Receipt)
	if err != nil {
		return nil, refuse(reason.ReceiptMismatch, "the receipt names no answer key"), nil
	}
	// 5. The opening, on disk and sent, before anything is decrypted.
	own, ref, err := o.opening(ctx, j, logs, *q.FromIdx, *q.ToIdx, own, resumed, covered)
	if ref != nil || err != nil {
		return nil, ref, err
	}
	// 6. The node logs, verified, and the records of the range opened.
	recs := map[string]map[int64]opened{}
	for _, l := range logs {
		if l == "ctl" {
			continue
		}
		if err := o.syncLog(ctx, l); err != nil {
			if reason.Of(err) == "" {
				return nil, nil, err // a transport fault: the job is offered again and resumes here
			}
			return nil, refuse(reason.Of(err), "log "+l+" did not verify: "+err.Error()), nil
		}
		r, err := o.openRange(ctx, l, *q.FromIdx, *q.ToIdx)
		if err != nil {
			if reason.Of(err) == "" {
				return nil, nil, err
			}
			return nil, refuse(reason.Of(err), "log "+l+": "+err.Error()), nil
		}
		recs[l] = r
	}
	// 7. The answer, its sealed copy on disk, its leaf, sent.
	ans, leaves, err := o.build(q, logs, h.Principal, recs)
	if err != nil {
		return nil, refuse(reason.FieldInvalid, err.Error()), nil
	}
	if len(ans) > objects.AnswerMax {
		return nil, refuse(reason.SizeExceeded, "the answer is over the answer cap; ask for a smaller range"), nil
	}
	ai := int64(len(o.own))
	sp, err := jcss.Encode(jcss.Obj{"v": 1, "typ": objects.NSAnswer, "fleet": o.cfg.Fleet, "request_id": j.RequestID,
		"receipt": objects.Digest(j.Receipt), "log": o.cfg.ID, "opening": own.idx, "answer_idx": ai,
		"answer": objects.Digest(ans), "size": len(ans), "time": o.now()})
	if err != nil {
		return nil, nil, err
	}
	sig, err := sshsig.Sign(o.cfg.Key, objects.NSAnswer, sp)
	if err != nil {
		return nil, nil, err
	}
	sealed, err := objects.SealAnswer(answerKey, o.cfg.Fleet, j.RequestID, envelope.Encode(sp, sig), ans)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Join(o.cfg.StateDir, sealedD), 0o700); err != nil {
		return nil, nil, err
	}
	if err := writeAtomic(o.sealedPath(j.RequestID), sealed); err != nil {
		return nil, nil, err
	}
	if got, err := o.writeOwn(jcss.Obj{"v": 1, "kind": "answer", "t": o.now(), "opening": own.idx,
		"answer": objects.Digest(ans), "size": len(ans), "leaves": leaves}); err != nil {
		return nil, nil, err
	} else if got != ai {
		return nil, nil, fmt.Errorf("opener: answer leaf at %d, statement says %d", got, ai)
	}
	if err := o.flush(ctx); err != nil {
		return nil, nil, err
	}
	return sealed, nil, nil
}

func (o *Opener) sealedPath(requestID string) string {
	return filepath.Join(o.cfg.StateDir, sealedD, requestID+".bin")
}

// syncLog brings the mirror of one log up to the controller's newest cosigned checkpoint: the checkpoint is for
// this log and verifies (log key, witness quorum, consistency with the previous head), the leaves are this log's
// and hash to its root, and node leaves pass the stored-leaf checks in order. Nothing is decrypted here.
func (o *Opener) syncLog(ctx context.Context, log string) error {
	m := o.mirrors[log]
	if m == nil {
		m = &mirror{heads: objects.Heads{}}
		o.mirrors[log] = m
	}
	type page struct {
		Leaves     [][]byte `json:"leaves"`
		Checkpoint []byte   `json:"checkpoint"`
		More       bool     `json:"more"`
	}
	var out page
	// Pages up to the newest checkpoint; the last page's checkpoint is the one verified below. Each page decodes
	// into a fresh value: the decoder reuses the byte slices of a value it decodes into again.
	var leaves [][]byte
	for n := 0; ; n++ {
		out = page{}
		if err := o.call(ctx, "log", map[string]any{"log": log, "from": len(m.leaves) + len(leaves)}, &out); err != nil {
			return err
		}
		leaves = append(leaves, out.Leaves...)
		if !out.More {
			break
		}
		if len(out.Leaves) == 0 || n >= maxPages {
			return reason.New(reason.SizeExceeded) // a controller that pages without end
		}
	}
	out.Leaves = leaves
	if out.Checkpoint == nil {
		return nil // no cosigned head yet: nothing of this log is answered
	}
	hs := append([]merkle.Hash(nil), m.hashes...)
	for _, b := range out.Leaves {
		hs = append(hs, merkle.LeafHash(b))
	}
	var proof []merkle.Hash
	if m.head != nil && uint64(len(hs)) > m.head.Size {
		var err error
		if proof, err = merkle.ConsistencyProof(hs, m.head.Size); err != nil {
			return err
		}
	}
	st := *o.st
	st.Now = o.now()
	cp, _, err := objects.VerifyCheckpoint(&st, m.heads, out.Checkpoint, proof)
	if err != nil {
		return err
	}
	if cp.Log != log || cp.Size != uint64(len(hs)) || merkle.Root(hs) != cp.Root {
		return reason.New(reason.InclusionInvalid)
	}
	if log != "ctl" && log != o.cfg.ID {
		for i, b := range out.Leaves {
			if _, err := o.nodes.Append(b); err != nil {
				// The verifier state took part of this batch: start the log over at the next sync.
				delete(o.mirrors, log)
				delete(o.nodes.Logs, log)
				return fmt.Errorf("leaf %d: %w", len(m.leaves)+i, err)
			}
		}
		if lg := o.nodes.Logs[log]; lg == nil || len(lg.Leaves) != len(hs) {
			delete(o.mirrors, log)
			delete(o.nodes.Logs, log)
			return reason.New(reason.LeafInvalid) // a leaf of another log among this one's
		}
		for _, b := range out.Leaves {
			if err := o.sawManifest(b); err != nil {
				return err
			}
		}
		// Not a refusal: the job is offered again, and the next Sync either gets the manifest or stops the opener.
		if err := o.current(o.man, o.st.Skew); err != nil {
			return err
		}
	}
	m.heads.Accept(cp)
	m.leaves, m.hashes, m.head, m.note = append(m.leaves, out.Leaves...), hs, cp, out.Checkpoint
	if m.notes == nil {
		m.notes = map[uint64][]byte{}
	}
	m.notes[cp.Size] = out.Checkpoint
	for len(m.notes) > notesMax {
		oldest := cp.Size
		for n := range m.notes {
			oldest = min(oldest, n)
		}
		delete(m.notes, oldest)
	}
	return nil
}

// maxPages bounds the pages of one sync: 4096 pages of up to 4096 leaves.
const maxPages = 4096

// openRange opens the records of one node log from from to to that its cosigned head covers, fetching and opening
// only the key files of the epochs that range touches (SPEC-opener.md section 4, step 6).
func (o *Opener) openRange(ctx context.Context, log string, from, to int64) (map[int64]opened, error) {
	out := map[int64]opened{}
	m := o.mirrors[log]
	if m == nil || m.head == nil {
		return out, nil
	}
	end := min(to, int64(m.head.Size)-1)
	for i := from; i <= end; i++ {
		var hdr struct {
			Epoch int64  `json:"epoch"`
			Salt  []byte `json:"salt"`
			EKC   string `json:"ekc"`
		}
		if err := json.Unmarshal(m.leaves[i], &hdr); err != nil {
			return nil, err
		}
		if hdr.EKC != "" {
			continue // an epoch leaf hides nothing
		}
		ek, err := o.epochKey(ctx, log, hdr.Epoch)
		if err != nil {
			return nil, err
		}
		lk := objects.LeafKey(ek, hdr.Salt, o.cfg.Fleet, log, hdr.Epoch, i)
		r, err := objects.OpenLeaf(o.cfg.Fleet, m.leaves[i], lk)
		if err != nil {
			return nil, fmt.Errorf("leaf %d: %w", i, err)
		}
		out[i] = opened{rec: r, key: lk}
	}
	return out, nil
}

// epochKey fetches and opens the key file of one epoch, once.
func (o *Opener) epochKey(ctx context.Context, log string, epoch int64) ([]byte, error) {
	k := log + "/" + strconv.FormatInt(epoch, 10)
	if ek := o.ekeys[k]; ek != nil {
		return ek, nil
	}
	var kf struct {
		File []byte `json:"file"`
	}
	if err := o.call(ctx, "key_file", map[string]any{"log": log, "epoch": epoch}, &kf); err != nil {
		var f *Fault
		if errors.As(err, &f) && f.Status == http.StatusNotFound {
			return nil, fmt.Errorf("epoch %d: the controller holds no key file, so the range cannot be opened: %w",
				epoch, reason.New(reason.LeafMissing))
		}
		return nil, err
	}
	st := o.nodes
	if log == "ctl" {
		// The ctl log is mirrored but not in the node state: an export opens it too (SPEC-opener 4.1 step 7).
		st = &objects.LeafState{Fleet: o.cfg.Fleet, Manifest: o.man}
		if m := o.mirrors[log]; m != nil {
			for i, b := range m.leaves {
				if _, err := st.Append(b); err != nil {
					return nil, fmt.Errorf("ctl leaf %d: %w", i, err)
				}
			}
		}
	}
	ek, err := st.OpenKeyFile(o.cfg.Audit, log, epoch, kf.File)
	if err != nil {
		return nil, fmt.Errorf("epoch %d key file: %w", epoch, err)
	}
	o.ekeys[k] = ek
	return ek, nil
}

// Row, Ref and the rest are ReadAnswer (api/openapi.json) as the opener builds it.
type Row struct {
	Refs   []Ref          `json:"refs"`
	Fields map[string]any `json:"fields"`
	Leaves []RowLeaf      `json:"leaves,omitempty"`
}

type Ref struct {
	Log   string `json:"log"`
	Index int64  `json:"index"`
}

type RowLeaf struct {
	Leaf    StoredLeaf `json:"leaf"`
	LeafKey []byte     `json:"leaf_key"`
}

type StoredLeaf struct {
	Log   string `json:"log"`
	Index int64  `json:"index"`
	Bytes []byte `json:"bytes"`
}

type Answer struct {
	V           int    `json:"v"`
	Resource    string `json:"resource"`
	Tier        string `json:"tier"`
	Content     string `json:"content"`
	Rows        []Row  `json:"rows"`
	Proofs      Proofs `json:"proofs"`
	NextFromIdx *int64 `json:"next_from_idx"`
}

type Proofs struct {
	Checkpoints []LogHead   `json:"checkpoints"`
	Inclusions  []Inclusion `json:"inclusions"`
}

type LogHead struct {
	Log        string `json:"log"`
	Checkpoint struct {
		Note []byte `json:"note"`
	} `json:"checkpoint"`
}

type Inclusion struct {
	Log   string `json:"log"`
	Proof struct {
		Index uint64        `json:"index"`
		Size  uint64        `json:"size"`
		Path  []merkle.Hash `json:"path"`
	} `json:"proof"`
}

// build projects the opened records of the read's range (SPEC-opener.md section 5). It returns the answer bytes and
// how many records it read.
func (o *Opener) build(q readQuery, logs []string, reader string,
	recs map[string]map[int64]opened) ([]byte, int, error) {
	a := Answer{V: 1, Resource: q.Resource, Tier: q.Tier, Content: "opener-statement", Rows: []Row{}}
	if q.Tier == "t2" {
		a.Content = "verified"
	}
	salt := o.salt(reader)
	who := func(p string) any {
		if p == "" {
			return nil // the session's auth_ok is outside the range
		}
		if q.Tier == "t2" {
			return p
		}
		mac := hmac.New(sha256.New, salt)
		mac.Write([]byte(p))
		return "pn1:" + hex.EncodeToString(mac.Sum(nil)[:16])
	}
	session := func(node, sid string) string {
		if q.Tier == "t2" {
			return sid
		}
		mac := hmac.New(sha256.New, salt)
		mac.Write([]byte("sid:" + node + ":" + sid))
		return "sn1:" + hex.EncodeToString(mac.Sum(nil)[:16])
	}
	read := 0
	for _, l := range logs {
		if l == "ctl" {
			continue
		}
		m := o.mirrors[l]
		if m == nil || m.head == nil {
			z := *q.FromIdx
			if a.NextFromIdx == nil || z < *a.NextFromIdx {
				a.NextFromIdx = &z
			}
			continue
		}
		end := *q.ToIdx
		if end >= int64(m.head.Size) {
			end = int64(m.head.Size) - 1
		}
		if *q.ToIdx > end {
			next := end + 1
			if a.NextFromIdx == nil || next < *a.NextFromIdx {
				a.NextFromIdx = &next
			}
		}
		type sess struct {
			row     *Row
			targets []string
		}
		bySID := map[string]*sess{}
		principals := map[string]string{}
		var rows []*Row
		for i := *q.FromIdx; i <= end; i++ {
			ol, ok := recs[l][i]
			if !ok {
				continue
			}
			r := ol.rec
			read++
			sid := str(r.V, "sid")
			ref := Ref{Log: l, Index: i}
			switch r.Kind {
			case "auth_ok":
				principals[sid] = str(r.V, "principal")
				if q.Resource == "sessions" {
					row := &Row{Refs: []Ref{ref}, Fields: map[string]any{"node": l, "sid": session(l, sid), "start": num(r.V, "t"),
						"principal": who(str(r.V, "principal")), "closed": false}}
					bySID[sid] = &sess{row: row}
					rows = append(rows, row)
				}
			case "open_ok":
				if q.Resource == "accesses" {
					row := &Row{Refs: []Ref{ref}, Fields: map[string]any{"node": l, "time": num(r.V, "t"),
						"principal": who(principals[sid]), "rule": str(r.V, "rule"), "target": str(r.V, "target"),
						"ticket": str(r.V, "ticket_id"), "scope": str(r.V, "scope")}}
					rows = append(rows, row)
				} else if s := bySID[sid]; s != nil {
					s.row.Refs = append(s.row.Refs, ref)
					s.targets = append(s.targets, str(r.V, "target"))
					s.row.Fields["targets"] = s.targets
				}
			case "close":
				if s := bySID[sid]; s != nil && q.Resource == "sessions" {
					s.row.Refs = append(s.row.Refs, ref)
					s.row.Fields["closed"], s.row.Fields["close_reason"] = true, str(r.V, "reason")
					s.row.Fields["bytes_in"], s.row.Fields["bytes_out"] = num(r.V, "bytes_in"), num(r.V, "bytes_out")
				}
			}
		}
		incl := map[int64]bool{}
		for _, row := range rows {
			for _, ref := range row.Refs {
				if q.Tier == "t2" {
					row.Leaves = append(row.Leaves, RowLeaf{Leaf: StoredLeaf{Log: l, Index: ref.Index,
						Bytes: m.leaves[ref.Index]}, LeafKey: recs[l][ref.Index].key})
				}
				if !incl[ref.Index] {
					incl[ref.Index] = true
					p, err := merkle.InclusionProof(m.hashes, uint64(ref.Index))
					if err != nil {
						return nil, 0, err
					}
					var in Inclusion
					in.Log, in.Proof.Index, in.Proof.Size, in.Proof.Path = l, uint64(ref.Index), m.head.Size, p
					if in.Proof.Path == nil {
						in.Proof.Path = []merkle.Hash{}
					}
					a.Proofs.Inclusions = append(a.Proofs.Inclusions, in)
				}
			}
			a.Rows = append(a.Rows, *row)
		}
		var lh LogHead
		lh.Log, lh.Checkpoint.Note = l, m.note
		a.Proofs.Checkpoints = append(a.Proofs.Checkpoints, lh)
	}
	if a.Proofs.Checkpoints == nil {
		a.Proofs.Checkpoints = []LogHead{}
	}
	if a.Proofs.Inclusions == nil {
		a.Proofs.Inclusions = []Inclusion{}
	}
	b, err := json.Marshal(a)
	return b, read, err
}

// salt is the reader's pseudonym salt (SPEC-opener.md section 5).
func (o *Opener) salt(reader string) []byte {
	m := hmac.New(sha256.New, o.secret)
	m.Write([]byte("jumpcheck-pseudonym-salt-v1:" + o.cfg.Fleet + ":" + reader))
	return m.Sum(nil)
}

func receiptAnswerKey(receipt []byte) ([]byte, error) {
	e, err := envelope.Parse(receipt, objects.ReceiptCap)
	if err != nil {
		return nil, err
	}
	v, err := jcss.Parse(e.Payload, jcss.Options{MaxBytes: objects.ReceiptCap})
	if err != nil {
		return nil, err
	}
	k := b64v(v, "answer_key")
	if len(k) != 32 {
		return nil, errors.New("no answer key")
	}
	return k, nil
}

func orCode(err error, def string) string {
	if c := reason.Of(err); c != "" {
		return c
	}
	return def
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func str(v *jcss.Value, name string) string {
	if x, ok := v.Get(name); ok {
		return x.Str
	}
	return ""
}

func num(v *jcss.Value, name string) int64 {
	if x, ok := v.Get(name); ok {
		return int64(x.Num)
	}
	return 0
}

func b64v(v *jcss.Value, name string) []byte {
	if x, ok := v.Get(name); ok {
		b, _ := base64.StdEncoding.DecodeString(x.Str)
		return b
	}
	return nil
}

func setOf(v *jcss.Value, name string) []string {
	var out []string
	if x, ok := v.Get(name); ok {
		for _, e := range x.Arr {
			out = append(out, e.Str)
		}
	}
	return out
}

func sorted(s []string) []string {
	c := append([]string(nil), s...)
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j] < c[j-1]; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
	return c
}

// writeAtomic writes a file through a temporary file, fsync and rename.
func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// opening writes the opening leaf of a read or export, synced and sent before anything is decrypted (SPEC-opener 4
// step 5). A resumed job writes none: the logged one must carry this receipt, ctl index and scope.
func (o *Opener) opening(ctx context.Context, j Job, logs []string, from, to int64, own ownOpening, resumed,
	covered bool) (ownOpening, *Refusal, error) {
	lv := make([]any, len(logs))
	for i, l := range logs {
		lv[i] = l
	}
	orec := jcss.Obj{"v": 1, "kind": "opening", "t": o.now(), "purpose": "read", "request_id": j.RequestID,
		"receipt": objects.Digest(j.Receipt), "ctl_idx": j.CtlIdx, "logs": lv, "from_idx": from, "to_idx": to}
	if resumed {
		scope := objects.Digest(j.Receipt) + "|" + strconv.FormatInt(j.CtlIdx, 10) + "|" + strings.Join(logs, ",") + "|" +
			strconv.FormatInt(from, 10) + "|" + strconv.FormatInt(to, 10)
		if scope != own.scope {
			return own, refuse(reason.ReceiptReplay, "the opener's log holds an opening for this request id with "+
				"another receipt or scope"), nil
		}
	} else {
		if !covered {
			o.watch[j.CtlIdx] = objects.Digest(j.CtlLeaf)
			if err := o.saveWatch(); err != nil {
				return own, nil, err
			}
		}
		if _, err := o.writeOwn(orec); err != nil {
			return own, nil, err
		}
		own = o.openings[j.RequestID]
	}
	return own, nil, o.flush(ctx)
}
