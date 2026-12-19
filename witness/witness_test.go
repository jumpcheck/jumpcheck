package witness

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/merkle"
	"github.com/jumpcheck/jumpcheck/formats/objects"
)

const origin = "logs.acme.example/jumpcheck/f1/node-1"

// testLog is a log under test: leaf hashes and an Ed25519 log key named by its origin.
type testLog struct {
	t      *testing.T
	origin string
	key    ed25519.PrivateKey
	leaves []merkle.Hash
}

func newLog(t *testing.T, origin string, n int) *testLog {
	seed := sha256.Sum256([]byte("log key " + origin))
	l := &testLog{t: t, origin: origin, key: ed25519.NewKeyFromSeed(seed[:])}
	l.grow(n)
	return l
}

func (l *testLog) grow(n int) {
	for i := 0; i < n; i++ {
		l.leaves = append(l.leaves, sha256.Sum256([]byte(l.origin+" leaf "+strconv.Itoa(len(l.leaves)))))
	}
}

func (l *testLog) vkey() *objects.Vkey {
	pub := l.key.Public().(ed25519.PublicKey)
	s := l.origin + "+" + hex.EncodeToString(keyID(l.origin, objects.VkeyLog, pub)) + "+" +
		base64.StdEncoding.EncodeToString(append([]byte{objects.VkeyLog}, pub...))
	v, err := objects.ParseVkey(s, objects.VkeyLog)
	if err != nil {
		l.t.Fatal(err)
	}
	return v
}

func (l *testLog) text(size int, root merkle.Hash) string {
	return l.origin + "\n" + strconv.Itoa(size) + "\n" + base64.StdEncoding.EncodeToString(root[:]) + "\n"
}

// note is the signed checkpoint at size, as the node's log writes it.
func (l *testLog) note(size int) []byte {
	return l.noteText(l.text(size, merkle.Root(l.leaves[:size])))
}

func (l *testLog) noteText(text string) []byte {
	pub := l.key.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(l.key, []byte(text))
	raw := append(keyID(l.origin, objects.VkeyLog, pub), sig...)
	return []byte(text + "\n" + sigPrefix + l.origin + " " + base64.StdEncoding.EncodeToString(raw) + "\n")
}

func (l *testLog) proof(from, to int) []merkle.Hash {
	p, err := merkle.ConsistencyProof(l.leaves[:to], uint64(from))
	if err != nil {
		l.t.Fatal(err)
	}
	return p
}

func body(old int, proof []merkle.Hash, note []byte) []byte {
	var b bytes.Buffer
	b.WriteString("old " + strconv.Itoa(old) + "\n")
	for _, h := range proof {
		b.WriteString(base64.StdEncoding.EncodeToString(h[:]) + "\n")
	}
	b.WriteString("\n")
	b.Write(note)
	return b.Bytes()
}

var now = time.Unix(1_800_000_000, 0)

func newWitness(t *testing.T, dir string, key crypto.Signer, logs ...*testLog) *Witness {
	var vks []*objects.Vkey
	for _, l := range logs {
		vks = append(vks, l.vkey())
	}
	w, err := New(Config{Name: "witness.other.example", Key: key, Logs: vks, Dir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func mldsaKey(t *testing.T) *mldsa.PrivateKey {
	seed := sha256.Sum256([]byte("witness ml-dsa"))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("witness ed25519"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func status(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return http.StatusOK
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("not a witness error: %v", err)
	}
	return e.Status
}

// cosignatureOK checks a returned line with the verifier's own code: the vkey parsed as a manifest would carry it,
// and the cosignature value checked as VerifyCheckpoint checks it.
func cosignatureOK(t *testing.T, w *Witness, l *testLog, size int, line []byte) {
	t.Helper()
	wv, err := objects.ParseWitnessVkey(w.Vkey())
	if err != nil {
		t.Fatalf("vkey: %v", err)
	}
	s := string(line)
	if !strings.HasPrefix(s, sigPrefix+wv.Name+" ") || !strings.HasSuffix(s, "\n") || strings.Count(s, "\n") != 1 {
		t.Fatalf("line shape: %q", s)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(s, sigPrefix+wv.Name+" "), "\n"))
	if err != nil || !bytes.Equal(raw[:4], keyID(wv.Name, wv.Kind, wv.Raw)) {
		t.Fatalf("key id: %v", err)
	}
	ts := int64(binary.BigEndian.Uint64(raw[4:12]))
	if ts != now.Unix() {
		t.Fatalf("time %d", ts)
	}
	root := merkle.Root(l.leaves[:size])
	text := []byte(l.text(size, root))
	if !objects.CosignatureValid(wv, l.origin, uint64(size), root[:], text, ts, raw[12:]) {
		t.Fatal("cosignature does not verify")
	}
	if objects.CosignatureValid(wv, l.origin, uint64(size)+1, root[:], []byte(l.text(size+1, root)), ts, raw[12:]) {
		t.Fatal("cosignature verifies for another size")
	}
}

func TestCosignBothKeyTypes(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  crypto.Signer
		kind byte
	}{{"mldsa44", mldsaKey(t), objects.VkeyWitnessMLDSA}, {"ed25519", edKey(), objects.VkeyWitness}} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLog(t, origin, 7)
			w := newWitness(t, t.TempDir(), tc.key, l)
			if wv, err := objects.ParseWitnessVkey(w.Vkey()); err != nil || wv.Kind != tc.kind {
				t.Fatalf("vkey %v kind", err)
			}
			line, err := w.AddCheckpoint(body(0, nil, l.note(5)))
			if err != nil {
				t.Fatal(err)
			}
			cosignatureOK(t, w, l, 5, line)
			line, err = w.AddCheckpoint(body(5, l.proof(5, 7), l.note(7)))
			if err != nil {
				t.Fatal(err)
			}
			cosignatureOK(t, w, l, 7, line)
			// The same head again is consistent with itself: cosigned again.
			if _, err := w.AddCheckpoint(body(7, nil, l.note(7))); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// O3: the node loses its last leaves (deleted, or a restore from an old backup) and keeps logging. Whatever it then
// submits, the witness does not cosign it, and it records the attempt as an incident.
func TestTruncatedLogIsRefusedAndRecorded(t *testing.T) {
	l := newLog(t, origin, 10)
	w := newWitness(t, t.TempDir(), mldsaKey(t), l)
	if _, err := w.AddCheckpoint(body(0, nil, l.note(10))); err != nil {
		t.Fatal(err)
	}
	// Five leaves deleted, the node restarted and logged three new ones: size 8, a different tree.
	l.leaves = l.leaves[:5]
	l.origin = origin
	for i := 0; i < 3; i++ {
		l.leaves = append(l.leaves, sha256.Sum256([]byte("after restart "+strconv.Itoa(i))))
	}
	// The node believes it cosigned nothing (its state went with the leaves): old 0. 409 tells it the size is 10.
	_, err := w.AddCheckpoint(body(0, nil, l.note(8)))
	if e := (*Error)(nil); !errors.As(err, &e) || e.Status != http.StatusConflict || e.Size != 10 {
		t.Fatalf("want 409 with size 10, got %v", err)
	}
	// It cannot prove 10 -> 8, nor 10 -> 12 after more leaves: the old tree is gone.
	if s := status(t, func() error { _, err := w.AddCheckpoint(body(10, nil, l.note(8))); return err }()); s != http.StatusBadRequest {
		t.Fatalf("old above size: %d", s)
	}
	l.grow(4) // size 12
	fake := l.proof(8, 12)
	if s := status(t, func() error { _, err := w.AddCheckpoint(body(10, fake, l.note(12))); return err }()); s != http.StatusUnprocessableEntity {
		t.Fatalf("bad proof: %d", s)
	}
	in, err := w.Incidents()
	if err != nil {
		t.Fatal(err)
	}
	kinds := []string{}
	for _, i := range in {
		kinds = append(kinds, i.Kind)
		if i.Origin != origin || i.Cosigned != 10 {
			t.Fatalf("incident %+v", i)
		}
	}
	if strings.Join(kinds, ",") != "rollback,rollback,inconsistent" {
		t.Fatalf("incidents %v", kinds)
	}
	if in[2].Offered != 12 || !strings.Contains(in[2].Note, "\n12\n") {
		t.Fatalf("incident keeps the offered checkpoint: %+v", in[2])
	}
}

func TestForkAtSameSize(t *testing.T) {
	l := newLog(t, origin, 5)
	w := newWitness(t, t.TempDir(), mldsaKey(t), l)
	if _, err := w.AddCheckpoint(body(0, nil, l.note(5))); err != nil {
		t.Fatal(err)
	}
	other := l.noteText(l.text(5, sha256.Sum256([]byte("another tree"))))
	if s := status(t, func() error { _, err := w.AddCheckpoint(body(5, nil, other)); return err }()); s != http.StatusUnprocessableEntity {
		t.Fatalf("fork: %d", s)
	}
	if in, _ := w.Incidents(); len(in) != 1 || in[0].Kind != "fork" {
		t.Fatalf("incidents %+v", in)
	}
}

func TestRefusals(t *testing.T) {
	l := newLog(t, origin, 7)
	stranger := newLog(t, "logs.acme.example/jumpcheck/f1/node-9", 3)
	w := newWitness(t, t.TempDir(), mldsaKey(t), l)
	forged := newLog(t, origin, 7)
	seed := sha256.Sum256([]byte("not the log key"))
	forged.key = ed25519.NewKeyFromSeed(seed[:])
	badSig := append([]byte(nil), l.note(5)...)
	badSig[len(badSig)-5] ^= 1 // inside the base64 of the signature
	zeroWrong := l.noteText(l.text(0, sha256.Sum256([]byte("x"))))
	for _, tc := range []struct {
		name string
		in   []byte
		want int
	}{
		{"unknown origin", body(0, nil, stranger.note(3)), http.StatusNotFound},
		// a line under the log's name, but not by its key: not the log's signature
		{"no log signature: other key", body(0, nil, forged.note(5)), http.StatusForbidden},
		{"log signature broken", body(0, nil, badSig), http.StatusForbidden},
		{"proof from size 0", body(0, l.proof(5, 7)[:1], l.note(5)), http.StatusUnprocessableEntity},
		{"size 0 with another root", body(0, nil, zeroWrong), http.StatusUnprocessableEntity},
		{"no old line", []byte("\n" + string(l.note(5))), http.StatusBadRequest},
		{"old with leading zero", bytes.Replace(body(0, nil, l.note(5)), []byte("old 0"), []byte("old 00"), 1), http.StatusBadRequest},
		{"crlf", bytes.ReplaceAll(body(0, nil, l.note(5)), []byte("\n"), []byte("\r\n")), http.StatusBadRequest},
		{"proof line not a hash", []byte("old 0\nAAAA\n\n" + string(l.note(5))), http.StatusBadRequest},
		{"64 proof lines", body(0, make([]merkle.Hash, 64), l.note(5)), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if s := status(t, func() error { _, err := w.AddCheckpoint(tc.in); return err }()); s != tc.want {
				t.Fatalf("got %d, want %d", s, tc.want)
			}
		})
	}
	if in, _ := w.Incidents(); len(in) != 0 {
		t.Fatalf("refusals before any cosignature are not incidents: %+v", in)
	}
}

// The witness's memory survives a restart: what it cosigned binds it.
func TestStatePersists(t *testing.T) {
	dir := t.TempDir()
	l := newLog(t, origin, 7)
	if _, err := newWitness(t, dir, mldsaKey(t), l).AddCheckpoint(body(0, nil, l.note(7))); err != nil {
		t.Fatal(err)
	}
	_, err := newWitness(t, dir, mldsaKey(t), l).AddCheckpoint(body(0, nil, l.note(5)))
	if e := (*Error)(nil); !errors.As(err, &e) || e.Status != http.StatusConflict || e.Size != 7 {
		t.Fatalf("after restart: %v", err)
	}
}

func TestHTTP(t *testing.T) {
	l := newLog(t, origin, 7)
	w := newWitness(t, t.TempDir(), mldsaKey(t), l)
	srv := httptest.NewServer(w.Handler())
	defer srv.Close()
	post := func(b []byte) (*http.Response, string) {
		resp, err := http.Post(srv.URL+"/add-checkpoint", "text/plain", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp, string(out)
	}
	resp, out := post(body(0, nil, l.note(7)))
	if resp.StatusCode != 200 || !strings.HasPrefix(out, sigPrefix+"witness.other.example ") {
		t.Fatalf("200: %d %q", resp.StatusCode, out)
	}
	resp, out = post(body(0, nil, l.note(7)))
	if resp.StatusCode != 409 || resp.Header.Get("Content-Type") != "text/x.tlog.size" || out != "7\n" {
		t.Fatalf("409: %d %q %q", resp.StatusCode, resp.Header.Get("Content-Type"), out)
	}
	if r, err := http.Get(srv.URL + "/add-checkpoint"); err != nil || r.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %v", r.StatusCode)
	}
}

func TestConfig(t *testing.T) {
	for _, name := range []string{"", "has space", "a+b", strings.Repeat("n", 65)} {
		if _, err := New(Config{Name: name, Key: edKey(), Dir: t.TempDir()}); err == nil {
			t.Fatalf("name %q accepted", name)
		}
	}
	l := newLog(t, origin, 1)
	if _, err := New(Config{Name: "w", Key: edKey(), Logs: []*objects.Vkey{l.vkey(), l.vkey()}, Dir: t.TempDir()}); err == nil {
		t.Fatal("log listed twice accepted")
	}
}
