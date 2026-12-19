package node

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
	"golang.org/x/crypto/ssh"
)

// sealedLab is a lab whose node-3 writes its records through the real log writer into dir, with the lab kit's log
// key. reopen closes the log and opens it again with a cap, as a restart on a nearly full volume would.
type sealedLab struct {
	*lab
	dir    string
	log    atomic.Pointer[nodelog.Log]
	write  atomic.Pointer[func(jcss.Obj) error]
	key    ed25519.PrivateKey
	dials  atomic.Int64
	issued int64
}

func newSealedLab(t *testing.T) *sealedLab {
	s := &sealedLab{dir: t.TempDir(), issued: time.Now().Unix()}
	k, err := ssh.ParseRawPrivateKey(vecgen.LabKit(s.issued, 3600)["nodes/node-3/logkey"])
	if err != nil {
		t.Fatal(err)
	}
	s.key = *k.(*ed25519.PrivateKey)
	s.lab = newLab(t, s.issued, func(id string, c *Config) {
		if id != "node-3" {
			return
		}
		lg, w, err := nodelog.ForNode(c.State, s.dir, s.key, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		s.log.Store(lg)
		s.write.Store(&w)
		keep, dial := c.Record, c.Dial
		c.Record = func(r jcss.Obj) error {
			if err := (*s.write.Load())(r); err != nil {
				return err
			}
			return keep(r) // the lab's own copy, for the test's reading
		}
		c.Dial = func(ctx context.Context, a string) (net.Conn, error) { s.dials.Add(1); return dial(ctx, a) }
	})
	t.Cleanup(func() { s.log.Load().Close() })
	return s
}

func (s *sealedLab) reopen(limit, reserve int64) {
	s.t.Helper()
	s.log.Load().Close()
	lg, w, err := nodelog.ForNode(s.states["node-3"], s.dir, s.key, limit, reserve)
	if err != nil {
		s.t.Fatal(err)
	}
	s.log.Store(lg)
	s.write.Store(&w)
}

// login3 logs in at node-1 and node-3 and returns the client at node-3.
func (s *sealedLab) login3() (*ssh.Client, error) {
	sg := s.signer("ok")
	c1, err := ssh.Dial("tcp", s.addr["node-1"], clientConfig(sg))
	if err != nil {
		return nil, err
	}
	s.t.Cleanup(func() { c1.Close() })
	hop, err := c1.Dial("tcp", "10.0.2.10:22")
	if err != nil {
		return nil, err
	}
	cc, chans, reqs, err := ssh.NewClientConn(hop, "10.0.2.10:22", clientConfig(sg))
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(cc, chans, reqs), nil
}

// opened runs every stored leaf of node-3's log through the format's own verifier with the fleet's audit key and
// the node's state (so each auth_ok is checked against its certificate, signature and ticket again), and returns
// the opened records by kind.
func (s *sealedLab) opened() map[string][]*jcss.Value {
	s.t.Helper()
	ak, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(vecgen.X25519Priv("audit-a"))
	if err != nil {
		s.t.Fatal(err)
	}
	st := &objects.LeafState{Fleet: s.states["node-3"].Fleet, Audit: ak, KeyFiles: map[string][]byte{},
		Nodes: map[string]*objects.FleetState{"node-3": s.states["node-3"]}}
	names, _ := filepath.Glob(filepath.Join(s.dir, "epoch-*.key.json"))
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			s.t.Fatal(err)
		}
		e := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(n), "epoch-"), ".key.json")
		st.KeyFiles["node-3/"+e] = b
	}
	b, err := os.ReadFile(filepath.Join(s.dir, "leaves.jsonl"))
	if err != nil {
		s.t.Fatal(err)
	}
	out := map[string][]*jcss.Value{}
	for i, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		rec, err := st.Append([]byte(line))
		if err != nil {
			s.t.Fatalf("leaf %d refused by the format's verifier: %v", i, err)
		}
		if rec != nil {
			out[rec.Kind] = append(out[rec.Kind], rec.V)
		}
	}
	return out
}

func (s *sealedLab) verified() *nodelog.Report {
	s.t.Helper()
	if _, err := s.log.Load().Checkpoint(); err != nil {
		s.t.Fatal(err)
	}
	man, _ := s.states["node-3"].Stored()
	rep, err := nodelog.Verify(s.dir, man.Origin+"/node-3", s.key.Public().(ed25519.PublicKey))
	if err != nil {
		s.t.Fatal(err)
	}
	return rep
}

// O2 with the chain: one access and a flood of ten thousand refused opens go through the real log writer. The
// log verifies against its checkpoint, every leaf passes the format's verifier and opens with the audit key, and
// the refusals are all accounted for by 16 records and the suppressed counts.
func TestSealedLogHoldsAnAccessAndAFlood(t *testing.T) {
	const flood = 10000
	s := newSealedLab(t)
	c3, err := s.login3()
	if err != nil {
		t.Fatal(err)
	}
	c, err := c3.Dial("tcp", "10.0.3.10:22")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c)
	c.Close()
	for i := 0; i < flood; i++ {
		if c, err := c3.Dial("tcp", "10.0.3.99:22"); err == nil {
			c.Close()
			t.Fatal("an unlisted target opened")
		}
	}
	c3.Close()
	time.Sleep(400 * time.Millisecond) // the close record and the last window's count
	if rep := s.verified(); !rep.OK() || rep.Covered != rep.Leaves {
		t.Fatalf("verify: %+v", rep)
	}
	recs := s.opened()
	var counted int64
	for _, r := range recs["suppressed"] {
		v, _ := r.Get("count")
		counted += int64(v.Num)
	}
	if len(recs["auth_ok"]) != 1 || len(recs["open_ok"]) != 1 || len(recs["close"]) != 1 ||
		int64(len(recs["open_refused"]))+counted != flood || len(recs["open_refused"]) > 2*refuseBurst {
		t.Fatalf("auth_ok %d, open_ok %d, close %d, open_refused %d + suppressed %d (want %d refusals in all)",
			len(recs["auth_ok"]), len(recs["open_ok"]), len(recs["close"]), len(recs["open_refused"]), counted, flood)
	}
	fi, _ := os.Stat(filepath.Join(s.dir, "leaves.jsonl"))
	t.Logf("%d refusals: %d leaves, %d bytes on disk", flood, s.log.Load().Size(), fi.Size())
	if fi.Size() > 64<<10 {
		t.Fatalf("the log grew to %d bytes under the flood", fi.Size())
	}
}

// O1 with the real writer: the node restarts on a volume with room for almost nothing but its reserve. The first
// record that does not fit makes the audit unavailable: the live stream is closed (on_audit_full close) and its
// close record is still written, from the reserve; a new open is refused with audit_unavailable before anything is
// dialled; a new login is refused. The log still verifies and every leaf opens.
func TestVolumeFullRefusesAccess(t *testing.T) {
	s := newSealedLab(t)
	c3, err := s.login3()
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	live, err := c3.Dial("tcp", "10.0.3.10:22")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, live)
	fi, err := os.Stat(filepath.Join(s.dir, "leaves.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	const reserve = 4096
	s.reopen(fi.Size()+700+reserve, reserve) // the new epoch leaf fits; an ordinary record after it does not

	if c, err := c3.Dial("tcp", "10.0.3.99:22"); err == nil { // refused anyway; its record is the one that does not fit
		c.Close()
		t.Fatal("an unlisted target opened")
	}
	if err := within(5*time.Second, func() error { _, err := live.Read(make([]byte, 1)); return err }); err == nil ||
		errors.Is(err, errTimeout) {
		t.Fatalf("the live stream stayed open on a full volume: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	before := s.dials.Load()
	refusedBefore := s.nodes["node-3"].Count("open_refused:" + reason.AuditUnavailable)
	if _, err := c3.Dial("tcp", "10.0.3.10:22"); err == nil ||
		s.nodes["node-3"].Count("open_refused:"+reason.AuditUnavailable) != refusedBefore+1 {
		t.Fatalf("open on a full volume: %v, want a refusal counted as %s (SF-19: the client sees no code)", err,
			reason.AuditUnavailable)
	}
	if s.dials.Load() != before {
		t.Fatal("the node dialled a target on a full volume")
	}
	if c, err := s.login3(); err == nil {
		c.Close()
		t.Fatal("a login was admitted on a full volume")
	}
	if rep := s.verified(); !rep.OK() {
		t.Fatalf("verify: %+v", rep.Problems)
	}
	recs := s.opened()
	if len(recs["open_ok"]) != 1 || len(recs["close"]) != 1 {
		t.Fatalf("open_ok %d, close %d: the admitted access must be recorded to its end", len(recs["open_ok"]), len(recs["close"]))
	}
	if why, _ := recs["close"][0].Get("reason"); why.Str != "audit_full" {
		t.Fatalf("close reason %q, want audit_full", why.Str)
	}
	if len(recs["auth_ok"]) != 1 || len(recs["open_refused"]) != 0 {
		t.Fatalf("auth_ok %d, open_refused %d: nothing after the volume filled may be half recorded",
			len(recs["auth_ok"]), len(recs["open_refused"]))
	}
}

// O6: an unauthenticated flood cannot make the audit unavailable. With the volume at its cap for ordinary records,
// five hundred refused logins (a key no certificate covers) write nothing: they are counters. The log does not
// grow and audit_unavailable is never counted.
func TestUnauthenticatedFloodWritesNothing(t *testing.T) {
	s := newSealedLab(t)
	fi, err := os.Stat(filepath.Join(s.dir, "leaves.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	s.reopen(fi.Size()+700+4096, 4096)
	size := s.log.Load().Size()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	stray, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for i := 0; i < 500; i++ {
		if c, err := ssh.Dial("tcp", s.addr["node-3"], clientConfig(stray)); err == nil {
			c.Close()
			t.Fatal("a stray key logged in")
		}
		refused++
	}
	n3 := s.nodes["node-3"]
	if got := s.log.Load().Size(); got != size {
		t.Fatalf("the log grew from %d to %d leaves under an unauthenticated flood", size, got)
	}
	if n3.Count("audit_unavailable") != 0 {
		t.Fatalf("audit_unavailable counted %d times", n3.Count("audit_unavailable"))
	}
	t.Logf("%d refused logins, 0 leaves", refused)
}
