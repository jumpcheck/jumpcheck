package opener

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/controller/apiserver"
	"github.com/jumpcheck/jumpcheck/controller/ctllog"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// cosign adds the demo witness's cosignature/v1 line to a signed note (as controller/ctllog's tests do).
func cosign(note []byte, at int64) []byte {
	text, _, _ := bytes.Cut(note, []byte("\n\n"))
	text = append(text, '\n')
	wk := edKey("witness-a1")
	name := "witness-a1.example"
	msg := append([]byte("cosignature/v1\ntime "+strconv.FormatInt(at, 10)+"\n"), text...)
	sig := binary.BigEndian.AppendUint64(nil, uint64(at))
	sig = append(sig, ed25519.Sign(wk, msg)...)
	h := sha256.Sum256(append([]byte(name+"\n\x04"), wk.Public().(ed25519.PublicKey)...))
	line := "\xe2\x80\x94 " + name + " " + base64.StdEncoding.EncodeToString(append(h[:4], sig...)) + "\n"
	return ctllog.AddCosignature(note, line)
}

// The opener reads its own log back from the controller up to the cosigned checkpoint: a copy that matches the
// disk passes; a disk that lost leaves the witnesses already cosigned stops the opener (R4).
func TestOwnLogIsReadBack(t *testing.T) {
	r := newRig(t)
	r.readWithOpener(r.opener(), "t1")
	if err := r.fleet.AddCheckpoint("opn", cosign(r.fleet.Pending["opn"], now)); err != nil {
		t.Fatal(err)
	}
	o := r.opener()
	if err := o.Sync(context.Background()); err != nil || o.checked != 2 {
		t.Fatalf("a matching cosigned copy: %v, %d checked", err, o.checked)
	}
	b, err := os.ReadFile(filepath.Join(r.dir, ownLog))
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := bytes.Cut(b, []byte("\n"))
	if err := os.WriteFile(filepath.Join(r.dir, ownLog), append(first, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	o = r.opener()
	if err := o.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "ALARM") {
		t.Fatalf("a disk behind the cosigned copy: %v", err)
	}
}

// hostile wraps the opener's transport: edit may fail a call or rewrite the controller's reply to it.
type hostile struct {
	edit func(op string, body []byte, resp []byte) ([]byte, error)
}

func (h *hostile) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || h.edit == nil {
		return resp, err
	}
	rb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	op := req.URL.Path[strings.LastIndexByte(req.URL.Path, '/')+1:]
	if rb, err = h.edit(op, body, rb); err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(rb))
	resp.ContentLength = int64(len(rb))
	return resp, nil
}

// queued logs one read with no opener running and claims its job.
func (r *rig) queued(o *Opener) Job {
	r.t.Helper()
	if _, _, code, rel := r.read("t1"); code != 202 {
		r.t.Fatalf("receipt: %d %v", code, rel)
	}
	if err := o.Sync(context.Background()); err != nil {
		r.t.Fatal(err)
	}
	var out struct {
		Jobs []Job `json:"jobs"`
	}
	if err := o.call(context.Background(), "claim", map[string]int{"max": 1, "wait_s": 0}, &out); err != nil || len(out.Jobs) != 1 {
		r.t.Fatalf("claim: %v %d", err, len(out.Jobs))
	}
	return out.Jobs[0]
}

func isNodeLog(op string, body []byte) bool {
	return op == "log" && bytes.Contains(body, []byte(`"node-1"`))
}

// A transport fault after the opening leaves the job to be offered again: the restarted opener resumes from its
// logged opening instead of refusing the read as a replay, and writes no second opening.
func TestOpeningResumesAfterAFault(t *testing.T) {
	r := newRigWith(t, 10_000_000, false)
	o := r.opener()
	j := r.queued(o)
	o.cfg.Client = &http.Client{Transport: &hostile{edit: func(op string, body, rb []byte) ([]byte, error) {
		if isNodeLog(op, body) {
			return nil, errors.New("connection reset")
		}
		return rb, nil
	}}}
	if _, rf, err := o.Handle(context.Background(), j); err == nil || rf != nil || len(o.own) != 1 {
		t.Fatalf("a transport fault after the opening is an error, not a refusal: %v %v, %d leaves", rf, err, len(o.own))
	}
	o2 := r.opener()
	if err := o2.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	sealed, rf, err := o2.Handle(context.Background(), j)
	if err != nil || rf != nil || sealed == nil {
		t.Fatalf("resume: %v %v", rf, err)
	}
	if len(o2.own) != 2 || len(o2.openings) != 1 {
		t.Fatalf("one opening and one answer, got %d leaves", len(o2.own))
	}
	if _, _, err := objects.OpenAnswer(r.answer, r.fleet.ID, j.RequestID, sealed); err != nil {
		t.Fatal(err)
	}
	// The answer was made but its result never reached the controller: the same sealed answer goes again.
	o3 := r.opener()
	if err := o3.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	again, rf, err := o3.Handle(context.Background(), j)
	if err != nil || rf != nil || !bytes.Equal(again, sealed) || len(o3.own) != 2 {
		t.Fatalf("a lost result is resent, not reopened: %v %v", rf, err)
	}
}

// A checkpoint of another log, served for this one, is refused, and the opener's state of that log is untouched.
func TestCheckpointOfAnotherLogIsRefused(t *testing.T) {
	r := newRigWith(t, 10_000_000, false)
	o := r.opener()
	j := r.queued(o)
	o.cfg.Client = &http.Client{Transport: &hostile{edit: func(op string, body, rb []byte) ([]byte, error) {
		if isNodeLog(op, body) {
			var out struct {
				Checkpoint []byte `json:"checkpoint"`
			}
			if err := json.Unmarshal(rb, &out); err != nil || out.Checkpoint == nil {
				return rb, nil
			}
			ctl := r.opener()
			var c struct {
				Leaves     [][]byte `json:"leaves"`
				Checkpoint []byte   `json:"checkpoint"`
			}
			if err := ctl.call(context.Background(), "log", map[string]any{"log": "ctl", "from": 0}, &c); err != nil || c.Checkpoint == nil {
				return nil, errors.New("test: no cosigned ctl head to substitute")
			}
			return json.Marshal(c)
		}
		return rb, nil
	}}}
	_, rf, err := o.Handle(context.Background(), j)
	if err != nil || rf == nil || rf.Code != reason.InclusionInvalid {
		t.Fatalf("the ctl checkpoint served as node-1's: %v %v", rf, err)
	}
	if lg := o.nodes.Logs["node-1"]; lg != nil && len(lg.Leaves) > 0 {
		t.Fatalf("node-1 state took %d leaves of another log", len(lg.Leaves))
	}
}

// A controller that withholds newer manifests cannot keep the opener on one past its end.
func TestEndedManifestStopsTheOpener(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	if err := o.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := o.current(o.man, 60); err != nil {
		t.Fatalf("the demo manifest is current: %v", err)
	}
	o.cfg.Now = func() int64 { return now + objects.ManifestMaxWin + 86400 }
	if err := o.current(o.man, 60); err == nil || !strings.Contains(err.Error(), "ended") {
		t.Fatalf("an ended manifest: %v", err)
	}
}

// The opener watches the ctl index of a read it opened before a cosigned head covered it; a different leaf there
// later stops the opener, across a restart.
func TestCtlForkStopsTheOpener(t *testing.T) {
	r := newRigWith(t, 10_000_000, false)
	o := r.opener()
	j := r.queued(o)
	if _, rf, err := o.Handle(context.Background(), j); err != nil || rf != nil {
		t.Fatalf("read: %v %v", rf, err)
	}
	if o.watch[j.CtlIdx] == "" {
		t.Skip("the demo ctl head already covers the read: nothing to watch")
	}
	b, err := os.ReadFile(filepath.Join(r.dir, watchF))
	if err != nil || !bytes.Contains(b, []byte(objects.Digest(j.CtlLeaf))) {
		t.Fatalf("watch file: %s %v", b, err)
	}
	o.watch[j.CtlIdx] = objects.Digest([]byte("another leaf"))
	m := o.mirrors["ctl"]
	for uint64(len(m.leaves)) <= uint64(j.CtlIdx) {
		m.leaves = append(m.leaves, j.CtlLeaf)
	}
	m.head = &objects.Checkpoint{Log: "ctl", Size: uint64(len(m.leaves))}
	if err := o.checkWatch(); err == nil || !strings.Contains(err.Error(), "ALARM") {
		t.Fatalf("a forked ctl leaf: %v", err)
	}
}

// A last own-log line a crash cut short is dropped at start; the opener still starts.
func TestTornOwnLogTail(t *testing.T) {
	r := newRig(t)
	r.readWithOpener(r.opener(), "t1")
	f, err := os.OpenFile(filepath.Join(r.dir, ownLog), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("eyJ2Ijox")
	f.Close()
	o := r.opener()
	if err := o.Sync(context.Background()); err != nil || len(o.own) != 2 {
		t.Fatalf("torn tail: %v, %d leaves", err, len(o.own))
	}
}

// T1 hides the session id behind the reader's salt as well, so two readers cannot join rows on it.
func TestT1SessionIDIsPseudonymous(t *testing.T) {
	r := newRig(t)
	id, _, rel := r.readWithOpener(r.opener(), "t1")
	_, ans, err := objects.OpenAnswer(r.answer, r.fleet.ID, id, b64d(t, rel["answer"]))
	if err != nil {
		t.Fatal(err)
	}
	var a Answer
	_ = json.Unmarshal(ans, &a)
	if s, _ := a.Rows[0].Fields["sid"].(string); !strings.HasPrefix(s, "sn1:") || len(s) != 36 {
		t.Fatalf("T1 sid: %v", a.Rows[0].Fields["sid"])
	}
}

// A signed call is never followed to where a redirect points.
func TestRedirectsAreNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hit = true }))
	defer other.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, other.URL+req.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer ts.Close()
	cl, err := Client(edKey("opener-a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Post(ts.URL+"/opener/v1/x", "application/json", strings.NewReader("{}")); err == nil || hit {
		t.Fatalf("redirect followed: %v, hit %v", err, hit)
	}
}

// The opener learns the manifest serial the nodes run on from their cosigned logs, keeps it across a restart, and
// stops when the controller's chain ends below it (decision 2026-12-07 R3).
func TestWithheldManifestStopsTheOpener(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	r.readWithOpener(o, "t1")
	if o.hw < 1 || o.hw > int64(o.man.Serial) {
		t.Fatalf("high-water %d from the node logs, manifest %d", o.hw, o.man.Serial)
	}
	ahead := []byte(strconv.FormatInt(int64(o.man.Serial)+1, 10) + "\n")
	if err := writeAtomic(filepath.Join(r.dir, hwF), ahead); err != nil {
		t.Fatal(err)
	}
	o2 := r.opener()
	if err := o2.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "withholds a manifest") {
		t.Fatalf("a chain below the high-water: %v", err)
	}
}

// The log operation pages: a sync follows the pages to the checkpoint, and a controller that says "more" without
// leaves is refused instead of followed (red team R5).
func TestLogIsPaged(t *testing.T) {
	old := apiserver.LogPageLeaves
	apiserver.LogPageLeaves = 2
	t.Cleanup(func() { apiserver.LogPageLeaves = old })
	r := newRig(t)
	o := r.opener()
	calls := 0
	o.cfg.Client = &http.Client{Transport: &hostile{edit: func(op string, body, rb []byte) ([]byte, error) {
		if isNodeLog(op, body) {
			calls++
		}
		return rb, nil
	}}}
	r.readWithOpener(o, "t1")
	if calls != 3 {
		t.Fatalf("5 leaves in pages of 2: %d calls, want 3", calls)
	}

	r2 := newRigWith(t, 10_000_000, false)
	o2 := r2.opener()
	j := r2.queued(o2)
	calls = 0
	o2.cfg.Client = &http.Client{Transport: &hostile{edit: func(op string, body, rb []byte) ([]byte, error) {
		if isNodeLog(op, body) {
			calls++
			return []byte(`{"leaves":[],"checkpoint":null,"more":true}`), nil
		}
		return rb, nil
	}}}
	_, rf, err := o2.Handle(context.Background(), j)
	if err != nil || rf == nil || rf.Code != reason.SizeExceeded || calls != 1 {
		t.Fatalf("endless pages: %v %v after %d calls", rf, err, calls)
	}
}

// After a restart the controller refuses opener requests dated before its start plus skew, so a request captured
// before the restart cannot be replayed against the emptied nonce store (red team R7).
func TestRequestsFromBeforeARestartAreRefused(t *testing.T) {
	r := newRig(t)
	o := r.opener()
	r.srv.Started = now
	err := o.Sync(context.Background())
	var f *Fault
	if !errors.As(err, &f) || f.Status != 401 {
		t.Fatalf("a request dated at the restart: %v", err)
	}
	r.srv.Started = now - 61
	if err := o.Sync(context.Background()); err != nil {
		t.Fatalf("a request dated past the fence: %v", err)
	}
}

// With OpenerCert the controller refuses an opener call that arrives without a client certificate (red team R7).
func TestOpenerCertificateCanBeRequired(t *testing.T) {
	r := newRig(t)
	r.srv.OpenerCert = true
	err := r.opener().Sync(context.Background())
	var f *Fault
	if !errors.As(err, &f) || f.Status != 403 {
		t.Fatalf("no client certificate: %v", err)
	}
}
