package nodelog

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

const (
	fleet  = "cea2865eea286e6d9e303a7064fcfde0"
	nodeID = "node-1"
	origin = "logs.a.example/jumpcheck/" + fleet + "/" + nodeID
)

type kit struct {
	cfg   Config
	audit hpke.PrivateKey
	pub   ed25519.PublicKey
}

func newKit(t *testing.T) *kit {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ak, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	st := State{BundleSerial: 7, BundleDigest: objects.Digest([]byte("bundle 7")), ManifestSerial: 1, TopologySerial: 1}
	return &kit{cfg: Config{Dir: t.TempDir(), Fleet: fleet, Node: nodeID, Origin: origin, LogKey: priv,
		Audit: ak.PublicKey(), State: func() State { return st }}, audit: ak, pub: pub}
}

func (k *kit) open(t *testing.T) *Log {
	t.Helper()
	l, err := Open(k.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	return l
}

func event(n int) []byte {
	b, err := jcss.Encode(jcss.Obj{"v": 1, "kind": "node_event", "t": int64(1790000000 + n), "event": "start",
		"detail": jcss.Obj{"n": int64(n)}})
	if err != nil {
		panic(err)
	}
	return b
}

func (k *kit) lines(t *testing.T) [][]byte {
	t.Helper()
	lines, torn, err := readLeaves(k.cfg.Dir)
	if err != nil || torn {
		t.Fatalf("leaves: %v, torn %v", err, torn)
	}
	return lines
}

func (k *kit) rewrite(t *testing.T, lines [][]byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(k.cfg.Dir, leavesFile), append(bytes.Join(lines, []byte("\n")), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (k *kit) verify(t *testing.T) *Report {
	t.Helper()
	rep, err := Verify(k.cfg.Dir, origin, k.pub)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// The leaves the writer stores are the leaves of SPEC-formats 10: the format's own verifier accepts them in order,
// opens every record with the audit key through the epoch key files, and a restart starts a new epoch at the next
// index.
func TestWrittenLeavesVerifyAndOpen(t *testing.T) {
	k := newKit(t)
	l := k.open(t)
	for i := 0; i < 4; i++ {
		idx, err := l.Append(event(i), Opts{})
		if err != nil || idx != uint64(i+1) { // leaf 0 is the epoch leaf
			t.Fatalf("append %d: idx %d, %v", i, idx, err)
		}
	}
	if _, err := l.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	l.Close()
	l = k.open(t) // a restart: epoch 2, its epoch leaf at index 5
	if _, err := l.Append(event(9), Opts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if l.Size() != 7 {
		t.Fatalf("size %d, want 7", l.Size())
	}
	st := &objects.LeafState{Fleet: fleet, Audit: k.audit, KeyFiles: map[string][]byte{}}
	for _, e := range []string{"1", "2"} {
		b, err := os.ReadFile(filepath.Join(k.cfg.Dir, "epoch-"+e+".key.json"))
		if err != nil {
			t.Fatal(err)
		}
		st.KeyFiles[nodeID+"/"+e] = b
	}
	opened := 0
	for i, line := range k.lines(t) {
		rec, err := st.Append(line)
		if err != nil {
			t.Fatalf("leaf %d refused by the format's verifier: %v\n%s", i, err, line)
		}
		if rec != nil {
			if rec.Kind != "node_event" {
				t.Fatalf("leaf %d opened as %s", i, rec.Kind)
			}
			opened++
		}
	}
	if opened != 5 {
		t.Fatalf("%d records opened, want 5", opened)
	}
	if rep := k.verify(t); !rep.OK() || rep.Leaves != 7 || rep.Checkpoints != 2 || rep.Covered != 7 {
		t.Fatalf("verify: %+v", rep)
	}
	// a leaf with the clear state member (as for bundle_apply) is a well-formed stored leaf
	if _, err := l.Append(event(10), Opts{State: true}); err != nil {
		t.Fatal(err)
	}
	lines := k.lines(t)
	if last := string(lines[len(lines)-1]); !strings.Contains(last, `"state":{"bundle_digest":`) {
		t.Fatalf("no state member in %s", last)
	}
}

// O4: one byte flipped in the middle of the file: the verifier names the first bad line, without any key. A second
// change further down does not move the answer.
func TestVerifyNamesTheFirstBadLine(t *testing.T) {
	k := newKit(t)
	l := k.open(t)
	for i := 0; i < 11; i++ {
		if _, err := l.Append(event(i), Opts{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	l.Close()
	lines := k.lines(t)
	flip := func(n int) { // one bit of one character inside the ciphertext: still a parsing leaf with the same idx
		line := lines[n-1]
		i := bytes.Index(line, []byte(`"ct":"`)) + 20
		line[i] ^= 1
	}
	flip(6)
	flip(9)
	k.rewrite(t, lines)
	rep := k.verify(t)
	if len(rep.Problems) != 2 || rep.Problems[0].Line != 6 || rep.Problems[0].Code != "leaf_changed" ||
		rep.Problems[1].Line != 9 {
		t.Fatalf("problems %+v: want line 6 first, then line 9", rep.Problems)
	}
	if _, err := Open(k.cfg); err == nil {
		t.Fatal("the writer opened a log that no longer matches its checkpoint")
	}
}

// L9: the verifier reports missing indices and deleted segments, not only a bad signature: a segment removed from
// the middle, and leaves cut off the end below a checkpoint.
func TestVerifyReportsMissingLeaves(t *testing.T) {
	k := newKit(t)
	l := k.open(t)
	for i := 0; i < 9; i++ {
		if _, err := l.Append(event(i), Opts{}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	l.Close()
	whole := k.lines(t)
	k.rewrite(t, append(append([][]byte{}, whole[:3]...), whole[5:]...)) // leaves 3 and 4 deleted
	rep := k.verify(t)
	if rep.OK() || rep.Problems[0].Line != 4 || rep.Problems[0].Code != "leaf_missing" ||
		!strings.Contains(rep.Problems[0].Text, "leaves 3 to 4 are missing") {
		t.Fatalf("deleted segment: %+v", rep.Problems)
	}
	k.rewrite(t, whole[:7]) // the last three leaves cut off
	rep = k.verify(t)
	found := false
	for _, p := range rep.Problems {
		found = found || p.Code == "log_truncated" && strings.Contains(p.Text, "leaves 7 to 9 are missing")
	}
	if !found {
		t.Fatalf("truncated log: %+v", rep.Problems)
	}
	if _, err := Open(k.cfg); err == nil {
		t.Fatal("the writer opened a truncated log")
	}
	// a checkpoint signed by another key is named as such
	k.rewrite(t, whole)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if rep, _ := Verify(k.cfg.Dir, origin, other); rep.OK() || rep.Problems[0].Code != "checkpoint_invalid" {
		t.Fatalf("foreign key: %+v", rep.Problems)
	}
}

// O1, O6: at the cap ordinary records are refused with ErrFull while the reserve still takes the records that end
// an access already begun; past the reserve those are refused too. Nothing partial is left behind.
func TestCapAndReserve(t *testing.T) {
	k := newKit(t)
	k.cfg.Cap, k.cfg.Reserve = 4000, 1200
	l := k.open(t)
	n := 0
	for ; ; n++ {
		if _, err := l.Append(event(n), Opts{}); err != nil {
			if !errors.Is(err, ErrFull) {
				t.Fatal(err)
			}
			break
		}
	}
	if n < 3 || l.Free() > 400 {
		t.Fatalf("%d ordinary records fitted, %d bytes free", n, l.Free())
	}
	r := 0
	for ; ; r++ {
		if _, err := l.Append(event(n+r), Opts{Reserved: true}); err != nil {
			if !errors.Is(err, ErrFull) {
				t.Fatal(err)
			}
			break
		}
	}
	if r < 2 {
		t.Fatalf("%d reserved records fitted in a reserve of 1200 bytes", r)
	}
	if _, err := l.Append(event(0), Opts{}); !errors.Is(err, ErrFull) {
		t.Fatalf("ordinary append past the cap: %v", err)
	}
	fi, err := os.Stat(filepath.Join(k.cfg.Dir, leavesFile))
	if err != nil || fi.Size() > 4000 {
		t.Fatalf("leaves file %d bytes, cap 4000 (%v)", fi.Size(), err)
	}
	if _, err := l.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if rep := k.verify(t); !rep.OK() || rep.Leaves != uint64(1+n+r) {
		t.Fatalf("verify after the cap: %+v, want %d leaves", rep, 1+n+r)
	}
}

// A crash in the middle of a write leaves a partial line: the verifier names it, the writer drops it at the next
// start and the log goes on at the same index.
func TestTornLineIsDropped(t *testing.T) {
	k := newKit(t)
	l := k.open(t)
	if _, err := l.Append(event(1), Opts{}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	f, err := os.OpenFile(filepath.Join(k.cfg.Dir, leavesFile), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"ct":"AAAA`)
	f.Close()
	if rep := k.verify(t); rep.OK() || rep.Problems[0].Code != "line_torn" || rep.Problems[0].Line != 3 {
		t.Fatalf("torn line: %+v", rep.Problems)
	}
	l = k.open(t)
	idx, err := l.Append(event(2), Opts{})
	if err != nil || idx != 3 { // 0 epoch, 1 record, 2 the new epoch leaf, 3 this record
		t.Fatalf("append after a torn line: idx %d, %v", idx, err)
	}
	if _, err := l.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	if rep := k.verify(t); !rep.OK() {
		t.Fatalf("verify: %+v", rep.Problems)
	}
	_ = strconv.Itoa
}

// O6: an open_ok holds the room of its close. With the reserve down to one open and its close, a second open is
// refused although its own bytes would fit, and the first close is still written.
func TestOpenHoldsRoomForItsClose(t *testing.T) {
	k := newKit(t)
	probe := k.open(t)
	one, _ := probe.Append(event(0), Opts{})
	_ = one
	probe.Close()
	lines := k.lines(t)
	rec := int64(len(lines[1]) + 1)
	used := int64(len(lines[0])+1) + rec
	k2 := newKit(t)
	k2.cfg.Reserve = rec + CloseRoom + 10 // one open and the room of its close
	k2.cfg.Cap = used + rec + k2.cfg.Reserve
	_ = used
	l := k2.open(t)
	if _, err := l.Append(event(1), For("open_ok")); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := l.Append(event(2), For("open_ok")); !errors.Is(err, ErrFull) {
		t.Fatalf("second open: %v, want ErrFull (it would eat the first open's close)", err)
	}
	if _, err := l.Append(event(3), For("close")); err != nil {
		t.Fatalf("the close of the first open: %v", err)
	}
}

// Red team R14: an access record is written while an upload batch is being read; the batch keeps to the size it saw.
func TestBatchDoesNotHoldTheLog(t *testing.T) {
	k := newKit(t)
	l := k.open(t)
	for i := 0; i < 3; i++ {
		if _, err := l.Append(event(i), Opts{}); err != nil {
			t.Fatal(err)
		}
	}
	appended := false
	batchHook = func() {
		done := make(chan error, 1)
		go func() { _, err := l.Append(event(99), Opts{}); done <- err }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("append during a batch: %v", err)
			}
			appended = true
		case <-time.After(5 * time.Second):
			t.Error("an append waited for the batch: Batch holds the log's lock")
		}
	}
	defer func() { batchHook = nil }()
	leaves, _, note, err := l.Batch(0, 100, 1<<20)
	batchHook = nil
	if err != nil || !appended {
		t.Fatalf("batch: %v, appended %v", err, appended)
	}
	if len(leaves) != 4 { // the epoch leaf and three events: not the record appended meanwhile
		t.Fatalf("batch has %d leaves, want the 4 it saw", len(leaves))
	}
	if !bytes.HasPrefix(bytes.SplitN(note, []byte("\n"), 2)[1], []byte("4\n")) {
		t.Fatalf("checkpoint is not at size 4:\n%s", note)
	}
	rest, _, _, err := l.Batch(4, 100, 1<<20)
	if err != nil || len(rest) != 1 {
		t.Fatalf("the record appended during the batch: %d leaves, %v", len(rest), err)
	}
}
