package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Limits bound what one peer can hold (red team 2026-12-07, findings 3 and 4; X5, O2). Zero values take the defaults.
type Limits struct {
	Handshakes int // connections not yet logged in, node-wide (default 64)
	PerSource  int // connections from one source address, logged in or not (default 16)
	Channels   int // open channels per connection (default 16)
	// HopChannels caps channels of a session that hops on to the next node (default 4: ssh -J needs one). Each such
	// channel is a handshake at the next node (spike 2026-12-07, N15).
	HopChannels int
	// PeerHandshakes is the handshake pool for connections from predecessor nodes' egress addresses (default 256).
	// They are not capped per source: every user behind a predecessor arrives from its address (N15).
	PeerHandshakes int
	// The front listener's own pools (H15): handshakes (default 64), connections per claimed source, IPv6 per /64
	// (default 16), and all its connections, logged in or not (default 256).
	FrontHandshakes, FrontPerSource, FrontConns int
	Handshake                                   time.Duration // time to log in (default 20 s)
	AuthTries                                   int           // publickey attempts per connection (default 3)
}

// Config is what a Node needs.
type Config struct {
	State   *objects.FleetState // from Load
	HostKey ed25519.PrivateKey  // the key whose fingerprint the topology pins for this node
	Now     func() int64        // nil means time.Now
	// Dial opens the TCP stream of an allowed open; nil means a dial from this node's topology egress address of the
	// target's family, or from EgressBind when set, 10 s timeout (N13; New fails when the address is not on the
	// host). Tests and labs whose addresses differ from the topology's map the pinned literal here.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// EgressBind is the local address to dial from (at most one per family) when the topology's egress address is
	// not on the host, behind 1:1 NAT (an AWS Elastic IP, an Azure public IP): the topology keeps the public address
	// the next node checks, and the node dials from this one. Empty means the topology's egress addresses.
	EgressBind []string
	// Clock reports the host clock at each authentication and open and once a minute; nil means the kernel's
	// synchronised flag, with Authenticated from TimeAuthenticated. Opens see Synced (on_unsynced); the wall clock
	// raises the time floor only while both hold (SPEC-formats 1.5, SF-18; N8).
	Clock func() HostClock
	// TimeAuthenticated declares the host's time source authenticated (for example chrony with NTS).
	TimeAuthenticated bool
	// Front configures ServeFront (H15); nil means no front listener.
	Front *Front
	// Boot reads elapsed time in seconds on a clock that nobody can set and that counts suspend (CLOCK_BOOTTIME on
	// Linux); nil means the system's. The holdover floor follows it whatever the sync state (H13).
	Boot func() int64
	// Source maps the peer's address to the address checked against the topology's egress sets; nil means its IP
	// literal (IPv6 in brackets, as the topology writes it).
	Source func(net.Addr) string
	// Record writes one evidence record (SPEC-formats 10.3: auth_ok, open_ok, open_refused, close) and returns once it
	// is committed. Called synchronously; it must be quick. An error means the record was not written: the node then
	// refuses logins and opens with audit_unavailable until a record is written again (O1, L9).
	Record func(rec jcss.Obj) error
	// Spool reports the heartbeat's spool (SPEC-formats 8, J9): the size the controller last acknowledged and the
	// bytes of evidence above it. nil reports 0 and 0 (no upload configured).
	Spool func() (evidenceFrom, bytes uint64)
	// Refused is told about each refused login with its code and source. Pre-authentication events are counters,
	// never evidence records (O6); nil means count only.
	Refused func(code, src string)
	// StatePath is the node's state file (N7): the time floor and the spent break-glass nonces, written atomically
	// before a break-glass login is admitted. Empty means no state file, and every break-glass login is refused.
	StatePath string
	Limits    Limits
	// Split, when set, serves every connection through a worker (SPEC-node-split.md); nil serves them here.
	Split *Split
	// Isolation is what the isolation probe showed at start (SPEC-node-split 6.4): reported in every heartbeat and
	// held against the policy's isolation_min (J12). nil is a node without the probe (one process, or a test).
	Isolation *Isolation
}

// Node serves one node.
type Node struct {
	// EgressMissing are the node's egress addresses its host does not have at start: opens to their family fail
	// until it has them (M1); the command reports them.
	EgressMissing []string
	cfg           Config
	host          ssh.Signer
	mu            sync.Mutex // objects.Auth and objects.Open share the node state
	handsem       chan struct{}
	peersem       chan struct{}
	peers         map[string]bool // predecessor nodes' egress addresses
	state         *persisted      // nil without Config.StatePath; guarded by mu
	clk           HostClock       // the host clock read by the current locked call; guarded by mu
	floorAt       int64           // Boot reading when the floor was last persisted; guarded by mu
	holdF         int64           // holdover base: the floor at Boot reading holdB (H13); guarded by mu
	holdB         int64
	tAuth         int64     // island-mode 7 rule 4 with I22: the last authenticated reading or bundle issued; guarded by mu
	tick          sync.Once // starts the floor ticker at the first Serve
	srcMu         sync.Mutex
	perSrc        map[string]int
	chanSeq       atomic.Uint64
	Counters      sync.Map        // reason code or event -> *atomic.Int64 (heartbeat verdict counters)
	auditDown     atomic.Bool     // the last evidence record could not be written (O1, L9)
	live          map[*login]bool // logins past the handshake, for re-evaluation at a bundle load; guarded by mu
	// sessKeys holds the browser session keys of connections admitted on this node: one connection per session key
	// (SPEC-formats 12.3 step 11, R21); guarded by mu.
	sessKeys map[string]bool
}

// login is one connection's state between the auth callbacks and the channel loop: never shared between
// connections (red team finding 11).
type login struct {
	heldKey  string // a browser session key this connection holds (SPEC-formats 12.3 step 11); guarded by mu
	sig      []byte
	sess     *objects.Session
	cert     *ssh.Certificate
	sid      string
	rawSID   []byte
	deadline time.Time // on the monotonic clock: see login.at (S7)
	t0       time.Time // the decision, read from the monotonic clock
	t0Wall   int64     // the same instant on the node's wall clock
	endWhy   string    // the close reason when the deadline ends the session
	// For re-evaluation at a bundle load (sync.go); from registration on, sess, deadline, endWhy, serial, expiry and
	// chans are guarded by Node.mu.
	userSig   []byte
	src, user string
	via       *arrival // non-nil for a login on the front listener (H15)
	nonce     []byte   // H16: the nonce this node sent first to a predecessor's connection (pred_auth key)
	bc        *bannerConn
	hop       []byte // H16: the predecessor's statement envelope as received (from bc, or from the worker's auth)
	kill      func() // ends the connection: the SSH connection, or the worker and its sockets (split)
	serial    uint64 // the bundle serial sess was decided or last rechecked under
	expiry    *time.Timer
	chans     map[uint64]*liveChan
	ref       refusals // O2: refused opens past the burst are counted, not written one by one
}

// predAuthKey: the bundle in force asks previous hops for signed statements (H16).
func (n *Node) predAuthKey() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	v, ok := n.cfg.State.Node.Bundle.Policy.Get("pred_auth")
	return ok && v.Str == "key"
}

// authSrc is the source objects.Auth sees: none for a front arrival (H-D1).
func (lg *login) authSrc(src string) string {
	if lg.via != nil {
		return ""
	}
	return src
}

// New checks the configuration.
func New(cfg Config) (*Node, error) {
	if cfg.State == nil || cfg.State.Node.Bundle == nil {
		return nil, errors.New("node: no verified bundle in force")
	}
	host, err := ssh.NewSignerFromKey(cfg.HostKey)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = func() int64 { return time.Now().Unix() }
	}
	if cfg.Source == nil {
		cfg.Source = ipLiteral
	}
	if cfg.Clock == nil {
		cfg.Clock = systemClock(cfg.TimeAuthenticated)
	}
	if cfg.Boot == nil {
		cfg.Boot = bootClock()
	}
	if cfg.Record == nil {
		cfg.Record = func(jcss.Obj) error { return nil }
	}
	if cfg.Refused == nil {
		cfg.Refused = func(string, string) {}
	}
	l := &cfg.Limits
	for _, d := range []struct {
		p *int
		v int
	}{{&l.Handshakes, 64}, {&l.PerSource, 16}, {&l.Channels, 16}, {&l.AuthTries, 3}, {&l.HopChannels, 4},
		{&l.PeerHandshakes, 256}, {&l.FrontHandshakes, 64}, {&l.FrontPerSource, 16}, {&l.FrontConns, 256}} {
		if *d.p <= 0 {
			*d.p = d.v
		}
	}
	if l.Handshake <= 0 {
		l.Handshake = 20 * time.Second
	}
	nd := &Node{cfg: cfg, host: host, handsem: make(chan struct{}, l.Handshakes),
		peersem: make(chan struct{}, l.PeerHandshakes), perSrc: map[string]int{}, peers: map[string]bool{},
		live: map[*login]bool{}, sessKeys: map[string]bool{}}
	if ts := cfg.State.Topologies; len(ts) > 0 { // the newest topology: every other member's egress is a peer source
		t, err := objects.TopologyOf(ts[len(ts)-1])
		if err != nil {
			return nil, err
		}
		for _, m := range t.Members {
			if m.Node == cfg.State.Bundle.Node && cfg.Dial == nil {
				from := m.Egress
				if len(cfg.EgressBind) > 0 {
					if err := oneEach(cfg.EgressBind); err != nil {
						return nil, err
					}
					from = cfg.EgressBind
				}
				if nd.cfg.Dial, nd.EgressMissing, err = egressDialer(from, 10*time.Second); err != nil {
					return nil, err
				}
			}
			if m.Node != cfg.State.Bundle.Node {
				for _, e := range m.Egress {
					nd.peers[e] = true
				}
			}
		}
	}
	var iso Isolation
	if cfg.Isolation != nil {
		iso = *cfg.Isolation
	}
	if !objects.IsolationMeets(cfg.State.Node.Bundle.Policy, iso) { // J12: below the fleet's minimum, no start
		return nil, fmt.Errorf("node: %s: isolation %s is below the policy's isolation_min", reason.IsolationBelowPolicy,
			iso)
	}
	if nd.cfg.Dial == nil {
		return nil, errors.New("node: not a member of the topology in force, so no egress address to dial from")
	}
	if cfg.StatePath != "" {
		p, err := loadState(cfg.StatePath)
		if err != nil {
			return nil, err
		}
		st := cfg.State
		if p.Floor > st.Node.Floor {
			st.Node.Floor = p.Floor
		}
		if p.Reset != nil { // a pending time reset keeps its lowered floor over the bundle in force (SPEC-formats 9)
			st.Node.Floor, st.Node.Reset = p.Floor, p.Reset
		}
		if len(p.ResetNonce) != 16 {
			p.ResetNonce = objects.NewResetNonce()
		}
		st.Node.ResetNonce, st.Node.BuildTime = p.ResetNonce, BuildTime
		p.Boot++
		p.prune(st.Node.Floor)
		if p.Bundle > st.Bundle.HighWater { // S1: the node file is older than a bundle this node already applied
			return nil, fmt.Errorf("node: %s: bundle serial %d is below serial %d already applied (state file %s)",
				reason.SerialRollback, st.Bundle.HighWater, p.Bundle, cfg.StatePath)
		}
		p.Bundle = st.Bundle.HighWater
		if p.Approval != nil { // the node file's bundle is judged again against the ratchet this node already moved
			a, err := st.Node.Bundle.Reapprove(st, p.Approval.state())
			if err != nil {
				return nil, fmt.Errorf("node: %s: the node file's bundle does not pass the policy approval this node "+
					"already applied (state file %s); install a node file with the newest approval", reason.Of(err), cfg.StatePath)
			}
			st.Bundle.Approval = a
		}
		p.Approval = toApproval(st.Bundle.Approval)
		if p.created { // S2: a new state file, so the spent nonces of a box this one replaced are unknown
			p.FreshUntil = max(cfg.Now(), st.Node.Floor) + freshFor + st.Skew
		}
		for k := range p.Spent {
			raw, err := base64.StdEncoding.DecodeString(k)
			if err != nil {
				return nil, errors.New("node state file: bad nonce " + k)
			}
			st.Node.Spent[string(raw)] = true
		}
		p.Floor = st.Node.Floor
		if err := p.save(cfg.StatePath); err != nil { // fail at start, not at the first break-glass login
			return nil, err
		}
		nd.state, nd.tAuth = p, p.TAuth
		if p.Live > 0 { // channels open when the node last stopped: closed for the verifier, first in the log (J12)
			if err := nd.Event("unclosed", jcss.Obj{"count": p.Live}); err != nil {
				return nil, fmt.Errorf("node: %s: the unclosed record of the last stop: %w", reason.AuditUnavailable, err)
			}
			p.Live = 0
			if err := p.save(cfg.StatePath); err != nil {
				return nil, err
			}
		}
	}
	nd.holdF, nd.holdB = cfg.State.Node.Floor, cfg.Boot()
	nd.floorAt = nd.holdB - floorEvery // the first raise is persisted at once
	return nd, nil
}

// mappedSource reports a connection that arrived on an IPv6 address of this node from an IPv4-mapped source
// (::ffff:a.b.c.d). Go prints such a source as the plain IPv4 address, so without this check it would match an IPv4
// entry of the topology's egress sets although it did not arrive over IPv4 (M2). A node listens on named addresses,
// never on a dual-stack wildcard, so a genuine IPv4 connection always has an IPv4 local address.
func mappedSource(local, remote net.Addr) bool {
	l, ok := local.(*net.TCPAddr)
	r, ok2 := remote.(*net.TCPAddr)
	return ok && ok2 && l.IP.To4() == nil && r.IP.To4() != nil
}

func ipLiteral(a net.Addr) string {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return ""
	}
	if ta.IP.To4() != nil {
		return ta.IP.To4().String()
	}
	return "[" + ta.IP.String() + "]"
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Count returns a counter's value (tests and the heartbeat).
func (n *Node) Count(k string) int64 {
	if v, ok := n.Counters.Load(k); ok {
		return v.(*atomic.Int64).Load()
	}
	return 0
}

// record writes one evidence record. A failure makes the audit unavailable: logins and opens are refused with
// audit_unavailable until a record is written again (the open_refused record of such a refusal is the probe), and
// live channels follow the policy's on_audit_full (O1, L9: no access without its evidence).
func (n *Node) record(rec jcss.Obj) error {
	err := n.cfg.Record(rec)
	if err == nil {
		if rec["kind"] != "close" { // a close is written from the reserve: it says nothing about room for the rest
			n.auditDown.Store(false)
		}
		return nil
	}
	n.count("audit_unavailable")
	if !n.auditDown.Swap(true) {
		go n.auditFull()
	}
	return err
}

// Event writes a node_event record (SPEC-formats 10.3) for the process around the node, such as a listen retry.
func (n *Node) Event(event string, detail jcss.Obj) error {
	return n.record(jcss.Obj{"v": 1, "kind": "node_event", "t": n.cfg.Now(), "event": event, "detail": detail})
}

// auditFull ends the live channels when the policy says close; with keep they run on, and their close records are
// attempted when they end.
func (n *Node) auditFull() {
	n.locked(func(st *objects.FleetState) {
		if b := st.Node.Bundle; b == nil {
			return
		} else if v, ok := b.Policy.Get("on_audit_full"); !ok || v.Str != "close" {
			return
		}
		for lg := range n.live {
			for id, c := range lg.chans {
				n.count("closed:audit_full")
				c.stop <- "audit_full"
				delete(lg.chans, id)
			}
		}
	})
}

// CountEvent counts an event of a part outside the node's own code (the log upload: upload_behind, upload_refused).
func (n *Node) CountEvent(k string) { n.count(k) }

func (n *Node) count(k string) {
	v, _ := n.Counters.LoadOrStore(k, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}

// locked runs f under the node state lock, released even when f panics (red team finding 2).
func (n *Node) locked(f func(st *objects.FleetState)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.cfg.State
	st.Now = n.cfg.Now()
	defer func() { st.Node.Session = nil }()
	n.clk = n.cfg.Clock()
	boot := n.cfg.Boot()
	// H13 (island-mode 7 rule 1): elapsed boot time raises the floor whatever the sync state, and is not capped at
	// the bundle's not_after: elapsed time cannot glitch forward. Time while the box is off is not counted.
	if d := boot - n.holdB; d > 0 && n.holdF+d > st.Node.Floor {
		st.Node.Floor = n.holdF + d
	}
	st.SetClock(n.clk.Synced && n.clk.Authenticated) // the wall clock raises the floor only then (section 1.5)
	if boot-n.holdB >= floorEvery || boot < n.holdB {
		n.holdF, n.holdB = st.Node.Floor, boot
	}
	if n.clk.Synced && n.clk.Authenticated && n.tAuth < st.Now {
		n.tAuth = st.Now
	}
	if v, ok := st.Node.Bundle.Wrapper.Get("issued"); ok && int64(v.Num) > n.tAuth {
		n.tAuth = int64(v.Num) // I22: a bundle is signed time
	}
	raised := st.Node.Floor > n.state.floor() || n.tAuth > n.state.tAuth()
	if n.state != nil && raised && boot-n.floorAt >= floorEvery {
		oldF, oldT := n.state.Floor, n.state.TAuth
		n.state.Floor, n.state.TAuth = max(n.state.Floor, st.Node.Floor), max(n.state.TAuth, n.tAuth)
		if err := n.state.save(n.cfg.StatePath); err != nil {
			n.state.Floor, n.state.TAuth = oldF, oldT // retried at the next call; the values in memory still hold
			n.count("state_write:floor")
		} else {
			n.floorAt = boot
		}
	}
	f(st)
}

// clockLoop reads the clock once a minute, so an idle node also raises and persists its floor.
func (n *Node) clockLoop() {
	for range time.Tick(time.Minute) {
		n.locked(func(*objects.FleetState) {})
	}
}

// Algorithms: M6 for key exchange (post-quantum hybrid first, curve25519 as fallback, nothing older); AEAD ciphers
// only; no non-ETM MAC is offered (the MACs are unused with AEAD ciphers).
var (
	kexAlgos    = []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}
	cipherAlgos = []string{ssh.CipherAES256GCM, ssh.CipherAES128GCM} // AES-GCM only (M8)
	macAlgos    = []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM}
)

// kexFor is the key exchange offer under the bundle in force: only the post-quantum hybrid when the policy's
// kex_min is pq_hybrid (H12, T-D9).
func (n *Node) kexFor() []string {
	kex := kexAlgos
	n.mu.Lock()
	if v, ok := n.cfg.State.Node.Bundle.Policy.Get("kex_min"); ok && v.Str == "pq_hybrid" {
		kex = kexAlgos[:1]
	}
	n.mu.Unlock()
	return kex
}

// serverConfig is per connection: certificates only, and the full decision once the user's signature verified.
func (n *Node) serverConfig(lg *login) *ssh.ServerConfig {
	c := &ssh.ServerConfig{
		Config:        ssh.Config{KeyExchanges: n.kexFor(), Ciphers: cipherAlgos, MACs: macAlgos},
		ServerVersion: "SSH-2.0-jumpcheck",
		MaxAuthTries:  n.cfg.Limits.AuthTries,
		// SPEC-formats 3: user certificates are Ed25519 or sk-Ed25519, and P-256 for browser origin on a node with a
		// browser rule (OD-6). Without this list x/crypto advertises and verifies RSA (SHA-1 included), ECDSA and
		// ML-DSA signatures before the decision refuses the key (N16).
		PublicKeyAuthAlgorithms: n.authAlgos(),
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := key.(*ssh.Certificate)
			if !ok {
				return nil, errors.New("certificate required")
			}
			if cert.Key.Type() == ssh.KeyAlgoECDSA256 { // 13.1: steps 1 to 5 before the library's ECDSA math
				var err error
				n.locked(func(st *objects.FleetState) { err = objects.PreSignature(st, cert.Marshal()) })
				if err != nil {
					code := reason.Of(err)
					if code == "" {
						code = reason.CertMalformed
					}
					return nil, n.refuse(code, n.cfg.Source(conn.RemoteAddr()))
				}
			}
			return &ssh.Permissions{}, nil // steps 1 to 12 run once the signature verified
		},
		AuthSignatureCallback: func(_ ssh.ConnMetadata, _ ssh.PublicKey, sig []byte) { lg.sig = sig },
		VerifiedPublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey, p *ssh.Permissions,
			_ string) (*ssh.Permissions, error) {
			return n.decide(lg, conn, key, p)
		},
	}
	c.AddHostKey(n.host)
	return c
}

// authAlgos is the publickey algorithm list for one connection: ECDSA P-256 only while the bundle has a browser rule.
// The library then verifies the user's P-256 signature leniently; decide repeats it with the rules of SPEC-formats
// 3.1, so both must pass.
func (n *Node) authAlgos() []string {
	algos := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519}
	browser := false
	n.locked(func(st *objects.FleetState) { browser = st.BrowserNode() })
	if browser {
		algos = append(algos, ssh.KeyAlgoECDSA256)
	}
	return algos
}

func (n *Node) refuse(code, src string) error {
	n.count("auth_refused:" + code)
	n.cfg.Refused(code, src)
	return fmt.Errorf("refused: %s", code)
}

// decide is steps 1 to 12 with the session id and the user's signature (SPEC-formats 13.1), then the auth_ok record.
// Refusals are counted, not recorded (O6).
func (n *Node) decide(lg *login, conn ssh.ConnMetadata, key ssh.PublicKey,
	perms *ssh.Permissions) (*ssh.Permissions, error) {
	sig := lg.sig
	lg.sig = nil
	lg.hop = lg.bc.hop
	in := authIn{user: conn.User(), sid: conn.SessionID(), sig: sig, cert: key.(*ssh.Certificate),
		src: n.cfg.Source(conn.RemoteAddr()), clientVersion: conn.ClientVersion()}
	if am, ok := conn.(ssh.AlgorithmsConnMetadata); ok { // H12: the key exchange this session was keyed with
		in.kex = am.Algorithms().KeyExchange
	}
	if err := n.authorize(lg, in); err != nil {
		return nil, err
	}
	return perms, nil
}

// authIn is what a login decision needs, whether it comes from the SSH library in this process or from a worker
// (SPEC-node-split 4.4): the session id is the first exchange hash, which a split monitor signed itself.
type authIn struct {
	user          string
	sid, sig      []byte
	cert          *ssh.Certificate
	src           string // the source as the monitor saw it
	clientVersion []byte
	kex           string
	fromWorker    bool // client_version and kex came from a worker process (J12 worker_reported)
}

// authorize is steps 1 to 12 with the session id and the user's signature (SPEC-formats 13.1), then the auth_ok
// record. Refusals are counted, not recorded (O6).
func (n *Node) authorize(lg *login, in authIn) error {
	sig, cert, sid, src := in.sig, in.cert, in.sid, in.src
	if lg.via != nil { // H-D1: a front's claim decides nothing; the refusal callback still sees it
		src = lg.via.claimed
	}
	if sig == nil {
		return n.refuse(reason.SigInvalid, src)
	}
	if len(in.user) > 64 { // user_raw is at most 64 bytes in the record (red team finding 5)
		return n.refuse(reason.FieldInvalid, src)
	}
	var err error
	var sess *objects.Session
	var now int64
	stateCode := ""
	n.locked(func(st *objects.FleetState) {
		err = objects.Auth(st, objects.AuthRequest{Cert: cert.Marshal(), SID: sid, UserSig: sig, Source: lg.authSrc(src),
			User: in.user, Front: lg.via != nil, Hop: lg.hop, Nonce: lg.nonce})
		sess, now, lg.serial = st.Node.Session, st.Now, st.Bundle.HighWater
		lg.t0, lg.t0Wall = time.Now(), st.Now
		if err == nil && sess != nil && !n.holdSessionKey(lg, sess) { // 12.3 step 11: held from here, released at close
			stateCode = reason.LimitExceeded
			delete(st.Node.SIDs, string(sid))
			sess = nil
		}
		if err == nil && sess != nil && sess.Break {
			if stateCode = n.spend(st, sess, int64(cert.ValidBefore)); stateCode != "" {
				delete(st.Node.Spent, sess.Nonce)
				delete(st.Node.SIDs, string(sid))
				sess = nil
			}
		}
	})
	if stateCode != "" {
		return n.refuse(stateCode, src)
	}
	if err != nil || sess == nil {
		code := reason.Of(err)
		if code == "" {
			code = reason.SigInvalid
		}
		return n.refuse(code, src)
	}
	pred := "client"
	if sess.Pos > 0 {
		pred = sess.Path[sess.Pos-1]
	}
	rec := jcss.Obj{"v": 1, "kind": "auth_ok", "t": now, "sid": b64(sid), "user_raw": b64([]byte(in.user)),
		"alg": cert.Type(), "cert": b64(cert.Marshal()), "user_sig": b64(sig),
		"host_key": b64(n.host.PublicKey().Marshal()), "key_fp": objects.Fingerprint(cert.Key.Marshal()),
		"ca_fp": objects.Fingerprint(cert.SignatureKey.Marshal()), "serial": int64(cert.Serial),
		"principal": cert.ValidPrincipals[0], "pred": pred}
	if sess.PredNode != "" { // H16
		rec["hop"], rec["pred_node"] = b64(lg.hop), sess.PredNode
	}
	if lg.via == nil {
		rec["src"] = src
	} else { // H15
		rec["via"] = "front"
		if lg.via.front.cfg.ID != "" {
			rec["front"] = lg.via.front.cfg.ID
		}
		if lg.via.claimed != "" {
			rec["src_claimed"] = lg.via.claimed
		}
	}
	if v := in.clientVersion; len(v) <= 64 {
		rec["client_version"] = b64(v)
	}
	if in.kex != "" {
		rec["kex"] = in.kex
	}
	if in.fromWorker {
		var rep []any
		for _, k := range []string{"client_version", "kex"} { // set order
			if _, ok := rec[k]; ok {
				rep = append(rep, k)
			}
		}
		if len(rep) > 0 {
			rec["worker_reported"] = rep
		}
	}
	hs, err := n.hostSig(rec)
	if err != nil { // no signed record, no login (N10)
		return n.refuse("internal", src)
	}
	rec["host_sig"] = b64(hs)
	end, why := sessionEnd(int64(cert.ValidBefore), sess, n.cfg.State.Skew, objects.BundleEnd(n.cfg.State))
	lg.sess, lg.cert, lg.sid, lg.rawSID, lg.deadline, lg.endWhy = sess, cert, b64(sid), sid, lg.at(end), why
	lg.userSig, lg.src, lg.user = sig, lg.authSrc(src), in.user
	if n.auditDown.Load() || n.record(rec) != nil { // no record, no login (N10, L9)
		return n.refuse(reason.AuditUnavailable, src)
	}
	n.count("auth_ok")
	if sess.Break {
		n.count("break_glass")
		err = n.record(jcss.Obj{"v": 1, "kind": "break_glass", "t": now, "sid": b64(sid), "ca_fp": rec["ca_fp"],
			"serial": rec["serial"], "key_fp": rec["key_fp"], "rule": ruleID(sess.Rule),
			"after_s": max(now-sess.BreakFrom, 0)})
		if err != nil {
			return n.refuse(reason.AuditUnavailable, src)
		}
	}
	return nil
}

// holdSessionKey is section 12.3 step 11 (R21): a browser session key is held by one connection on this node at a
// time, from its admission until the connection closes. It reports false when another connection holds it. Native
// sessions hold nothing. The caller holds mu.
func (n *Node) holdSessionKey(lg *login, sess *objects.Session) bool {
	if lg.heldKey != "" { // a second authentication on this connection: release what the first one held
		delete(n.sessKeys, lg.heldKey)
		lg.heldKey = ""
	}
	if sess.SessionKey == "" {
		return true
	}
	if n.sessKeys[sess.SessionKey] {
		return false
	}
	n.sessKeys[sess.SessionKey], lg.heldKey = true, sess.SessionKey
	return true
}

// spend persists a break-glass nonce before the login is admitted (N7): it stays spent across restarts until the
// certificate that spent it has expired. It returns a refusal code, or "" when the state file holds the nonce.
func (n *Node) spend(st *objects.FleetState, sess *objects.Session, validBefore int64) string {
	if n.state == nil || st.Now < n.state.FreshUntil {
		return "state_unavailable"
	}
	n.state.prune(st.Node.Floor)
	n.state.Spent[nonceKey(sess.Nonce)] = validBefore + st.Skew
	if st.Node.Floor > n.state.Floor {
		n.state.Floor = st.Node.Floor
	}
	if err := n.state.save(n.cfg.StatePath); err != nil {
		delete(n.state.Spent, nonceKey(sess.Nonce))
		return "state_write"
	}
	return ""
}

func ruleKind(r *jcss.Value) string {
	if r == nil {
		return ""
	}
	v, _ := r.Get("kind")
	return v.Str
}

func ruleID(r *jcss.Value) string {
	if r == nil {
		return ""
	}
	v, _ := r.Get("id")
	return v.Str
}

// hostSig is the auth_ok record's host_sig: the host key's SSHSIG over the record without host_sig (N10). It
// exists only for a login the node admitted, unlike the key-exchange signature every client receives.
func (n *Node) hostSig(rec jcss.Obj) ([]byte, error) {
	m, err := objects.AuthOKSigned(rec)
	if err != nil {
		return nil, err
	}
	return sshsig.Sign(n.cfg.HostKey, objects.NSAuthOK, m)
}

// Serve accepts connections until l closes.
func (n *Node) Serve(l net.Listener) error {
	n.tick.Do(func() { go n.clockLoop() })
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		if mappedSource(c.LocalAddr(), c.RemoteAddr()) { // M2: never read as the IPv4 address it embeds
			n.count("conn_refused:v4_mapped")
			c.Close()
			continue
		}
		src := n.cfg.Source(c.RemoteAddr())
		if n.peers[src] {
			select {
			case n.peersem <- struct{}{}:
				go n.serveConn(c, src, n.peersem, nil)
			default:
				n.count("conn_refused:peer_handshakes")
				c.Close()
			}
			continue
		}
		n.srcMu.Lock()
		if n.perSrc[src] >= n.cfg.Limits.PerSource {
			n.srcMu.Unlock()
			n.count("conn_refused:per_source")
			c.Close()
			continue
		}
		n.perSrc[src]++
		n.srcMu.Unlock()
		select {
		case n.handsem <- struct{}{}:
		default: // too many handshakes in progress: refuse rather than queue (X5)
			n.count("conn_refused:handshakes")
			n.release(src)
			c.Close()
			continue
		}
		go n.serveConn(c, src, n.handsem, nil)
	}
}

func (n *Node) release(src string) {
	if n.peers[src] {
		return
	}
	n.srcMu.Lock()
	if n.perSrc[src]--; n.perSrc[src] <= 0 {
		delete(n.perSrc, src)
	}
	n.srcMu.Unlock()
}

// serveConn serves one accepted connection in the node's process model: itself, or as the monitor of a worker.
func (n *Node) serveConn(c net.Conn, src string, sem chan struct{}, a *arrival) {
	if n.cfg.Split != nil {
		n.handleSplit(c, src, sem, a)
		return
	}
	n.handle(c, src, sem, a)
}

// handle runs one connection: handshake, then direct-tcpip opens only, until the session's deadline.
func (n *Node) handle(c net.Conn, src string, sem chan struct{}, a *arrival) {
	if a != nil {
		defer a.release()
	} else {
		defer n.release(src)
	}
	defer c.Close()
	defer n.recovered("handle")
	handshaking := true
	defer func() {
		if handshaking {
			<-sem
		}
	}()
	_ = c.SetDeadline(time.Now().Add(n.cfg.Limits.Handshake))
	lg := &login{via: a}
	defer func() { // session ids and browser session keys live as long as their connection (N7, 12.3 step 11)
		n.mu.Lock()
		if lg.rawSID != nil {
			delete(n.cfg.State.Node.SIDs, string(lg.rawSID))
		}
		if lg.heldKey != "" {
			delete(n.sessKeys, lg.heldKey)
		}
		n.mu.Unlock()
	}()
	bc := &bannerConn{Conn: c}
	if a == nil && n.peers[src] && n.predAuthKey() { // H16: ask the previous node for a signed hop statement
		lg.nonce = make([]byte, objects.HopNonceLen)
		_, _ = rand.Read(lg.nonce)
		if _, err := c.Write([]byte(hopNonceLine + base64.StdEncoding.EncodeToString(lg.nonce) + "\r\n")); err != nil {
			return
		}
		bc.hopOK = true
	}
	lg.bc = bc
	sc, chans, reqs, err := ssh.NewServerConn(bc, n.serverConfig(lg))
	if bc.bad {
		n.count("banner_invalid")
	}
	handshaking = false
	<-sem
	if err != nil {
		return
	}
	defer sc.Close()
	_ = c.SetDeadline(time.Time{})
	if lg.sess == nil {
		return
	}
	hop := lg.sess.Pos < len(lg.sess.Path)-1 // the path comes from the ticket; a recheck does not change it
	n.locked(func(st *objects.FleetState) {  // from here a bundle load re-evaluates this login (Z2, F3)
		lg.kill, lg.chans = func() { sc.Close() }, map[uint64]*liveChan{}
		lg.expiry = time.AfterFunc(time.Until(lg.deadline), lg.kill)
		n.live[lg] = true
		n.recheck(st, lg) // a bundle applied since decide; a no-op otherwise
		st.Node.Session = nil
	})
	defer func() {
		n.mu.Lock()
		delete(n.live, lg)
		lg.expiry.Stop()
		n.mu.Unlock()
		n.writeSuppressed(lg, lg.ref.take(0)) // what the last window counted
	}()
	go ssh.DiscardRequests(reqs) // no global requests: remote forwards are refused
	limit := n.cfg.Limits.Channels
	if hop {
		limit = n.cfg.Limits.HopChannels
	}
	open := make(chan struct{}, limit)
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			_ = nc.Reject(ssh.Prohibited, "only direct-tcpip")
			continue
		}
		select {
		case open <- struct{}{}:
		default:
			n.count("open_refused:channels")
			_ = nc.Reject(ssh.ResourceShortage, "too many channels")
			continue
		}
		go func() {
			defer func() { <-open }()
			defer func() {
				if r := recover(); r != nil { // the channel gets an answer: a client never waits on a dead open
					n.count("panic:open")
					_ = nc.Reject(ssh.ConnectionFailed, "internal error")
				}
			}()
			n.open(sc, lg, nc)
		}()
	}
}

// Refused opens are evidence, but a client that asks ten thousand times must not fill the log (O2). Per login the
// first refuseBurst refusals of each refuseWindow seconds are written as open_refused records; the rest are counted
// per reason and written as one suppressed record per reason when the window turns or the connection ends.
const (
	refuseWindow = 10
	refuseBurst  = 16
)

type refusals struct {
	mu    sync.Mutex
	start int64 // the window's first second
	n     int   // open_refused records written in this window
	sup   map[string]*span
}

type span struct{ count, from, to int64 }

// take starts a new window at now and returns what the old one counted.
func (r *refusals) take(now int64) map[string]*span {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.sup
	r.start, r.n, r.sup = now, 0, nil
	return old
}

func (n *Node) writeSuppressed(lg *login, sup map[string]*span) {
	codes := make([]string, 0, len(sup))
	for c := range sup {
		codes = append(codes, c)
	}
	sort.Strings(codes) // the same refusals give the same records
	for _, c := range codes {
		n.count("suppressed")
		_ = n.record(jcss.Obj{"v": 1, "kind": "suppressed", "t": n.cfg.Now(), "sid": lg.sid, "reason": c,
			"count": sup[c].count, "from": sup[c].from, "to": sup[c].to})
	}
}

// openRefused counts one refused open and writes its record, or adds it to the window's suppressed count. A refusal
// for audit_unavailable is always attempted: it is the probe that ends the outage (O1).
func (n *Node) openRefused(lg *login, code string, targetRaw []byte) {
	n.count("open_refused:" + code)
	now := n.cfg.Now()
	r := &lg.ref
	r.mu.Lock()
	turned := now-r.start >= refuseWindow
	r.mu.Unlock()
	if turned {
		n.writeSuppressed(lg, r.take(now))
	}
	r.mu.Lock()
	write := code == reason.AuditUnavailable || r.n < refuseBurst
	if write {
		r.n++
	} else {
		if r.sup == nil {
			r.sup = map[string]*span{}
		}
		s := r.sup[code]
		if s == nil {
			s = &span{from: now}
			r.sup[code] = s
		}
		s.count, s.to = s.count+1, now
	}
	r.mu.Unlock()
	if write {
		_ = n.record(jcss.Obj{"v": 1, "kind": "open_refused", "t": now, "sid": lg.sid, "reason": code,
			"target_raw": b64(targetRaw)})
	}
}

// recovered keeps one connection's fault from taking the node down; the fault is counted.
func (n *Node) recovered(where string) {
	if r := recover(); r != nil {
		n.count("panic:" + where)
	}
}

type directTCPIP struct {
	Host     string
	Port     uint32
	OrigHost string
	OrigPort uint32
}

// openRefusal is why admitOpen refused, for the SSH answer in this process.
type openRefusal struct {
	why ssh.RejectionReason
	msg string
}

// admittedOpen is a channel step 13 admitted, with its target dialled.
type admittedOpen struct {
	ch0    uint64
	out    net.Conn
	sess   *objects.Session
	lc     *liveChan
	target string
	refuse func(code string) // records a refusal after admission (hop exchange, accept)
}

// admitOpen is step 13 for one channel up to a dialled target, shared by both process models: the direct-tcpip
// request is parsed here (in the monitor, SPEC-node-split 1), the decision and the dial run, and a bundle applied
// while dialling is checked again. Refusals are recorded or counted before it returns.
func (n *Node) admitOpen(lg *login, raw []byte) (*admittedOpen, *openRefusal) {
	ch0 := n.chanSeq.Add(1)
	var d directTCPIP
	refused := func(code string) {
		tr := raw
		if len(tr) > 128 {
			tr = tr[:128]
		}
		n.openRefused(lg, code, tr)
	}
	if n.auditDown.Load() { // O1: nothing is dialled while its evidence cannot be written; this refusal is the probe
		refused(reason.AuditUnavailable)
		return nil, &openRefusal{ssh.Prohibited, reason.AuditUnavailable}
	}
	if err := ssh.Unmarshal(raw, &d); err != nil || d.Port > 65535 {
		refused(reason.FieldInvalid)
		return nil, &openRefusal{ssh.ConnectionFailed, "bad direct-tcpip request"}
	}
	target := net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port)))
	var err error
	var sess *objects.Session
	var deadline time.Time
	n.locked(func(st *objects.FleetState) {
		sess, deadline = lg.sess, lg.deadline
		st.Node.Session = sess
		err = objects.Open(st, target, n.clk.Synced)
	})
	if err != nil {
		refused(reason.Of(err))
		return nil, &openRefusal{ssh.Prohibited, reason.Of(err)}
	}
	ctx, cancel := context.WithDeadline(context.Background(), minTime(deadline, time.Now().Add(10*time.Second)))
	out, err := n.cfg.Dial(ctx, target)
	cancel()
	if err != nil {
		refused("connect_failed")
		return nil, &openRefusal{ssh.ConnectionFailed, "target unreachable"}
	}
	lc := &liveChan{target: target, rule: ruleID(sess.Rule), kind: ruleKind(sess.Rule), scope: sess.Scope,
		stop: make(chan string, 1)}
	n.locked(func(st *objects.FleetState) { // a bundle may have been applied while dialing: step 13 again
		if lg.sess != sess && !n.channelPasses(st, lg.sess, lc) {
			err = reason.New("bundle_change")
		} else {
			lg.chans[ch0] = lc
		}
		st.Node.Session = nil
	})
	if err != nil {
		out.Close()
		refused(reason.Of(err))
		return nil, &openRefusal{ssh.Prohibited, reason.Of(err)}
	}
	return &admittedOpen{ch0: ch0, out: out, sess: sess, lc: lc, target: target, refuse: refused}, nil
}

// forget removes an admitted channel from re-evaluation.
func (n *Node) forget(lg *login, ch0 uint64) {
	n.mu.Lock()
	delete(lg.chans, ch0)
	n.mu.Unlock()
}

// openOK writes the open_ok record of an admitted channel (L9: no record, no relay).
func (n *Node) openOK(lg *login, a *admittedOpen) error {
	sess := a.sess
	rec := jcss.Obj{"v": 1, "kind": "open_ok", "t": n.cfg.Now(), "sid": lg.sid, "ch": int64(a.ch0), "target": a.target,
		"scope": sess.Scope, "origin": sess.Origin}
	if !sess.Break { // a break-glass session has no ticket; its break_glass record names the rule (N7)
		rec["ticket_id"] = sess.TicketID
	}
	if r := sess.Rule; r != nil {
		if v, ok := r.Get("id"); ok {
			rec["rule"] = v.Str
		}
		if v, ok := r.Get("kind"); ok {
			rec["rule_kind"] = v.Str
		}
	}
	if err := n.record(rec); err != nil {
		n.count("open_refused:" + reason.AuditUnavailable)
		return err
	}
	n.liveDelta(1)
	return nil
}

// open is step 13 for one channel, then the relay, all in this process.
func (n *Node) open(sc *ssh.ServerConn, lg *login, nc ssh.NewChannel) {
	a, rf := n.admitOpen(lg, nc.ExtraData())
	if rf != nil { // SF-19: the client learns only that the open failed; the code is in the record and counters
		_ = nc.Reject(ssh.Prohibited, "refused")
		return
	}
	out, sess, lc, ch0 := a.out, a.sess, a.lc, a.ch0
	defer out.Close()
	defer n.forget(lg, ch0)
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	if ruleKind(sess.Rule) == "hop" { // H16: answer the next node's nonce line before the client's bytes flow
		pre, err := n.hopHello(out, lg, sess, a.target)
		if err == nil && pre != nil {
			_, err = ch.Write(pre)
		}
		if err != nil {
			a.refuse("connect_failed")
			return
		}
	}
	start := time.Now()
	if n.openOK(lg, a) != nil { // L9: the open is not recorded, so nothing is relayed and the channel closes
		return
	}
	var from io.Reader = out
	var in, outN atomic.Int64
	done := make(chan string, 2)
	modbus := ruleKind(sess.Rule) == "modbus" // P2: the node enforces view (reads only)
	go func() {
		defer n.recovered("relay")
		var k int64
		var err error
		if modbus {
			k, err = modbusReadOnly(out, ch)
		} else {
			k, _ = io.Copy(out, ch)
		}
		outN.Store(k)
		if errors.Is(err, errViewViolation) { // nothing more reaches the target; the channel ends now
			n.count("view_violation:modbus")
			out.Close()
			ch.Close()
			done <- "view_violation"
			return
		}
		if tc, ok := out.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- "client"
	}()
	go func() {
		defer n.recovered("relay")
		k, _ := io.Copy(ch, from)
		in.Store(k)
		_ = ch.CloseWrite()
		done <- "target"
	}()
	connEnd := make(chan struct{})
	go func() { _ = sc.Wait(); close(connEnd) }()
	why, violated := "", false
	for got := 0; why == ""; {
		select {
		case r := <-done:
			if r == "view_violation" {
				violated = true
			}
			if got++; got == 2 {
				why = r
				if violated {
					why = "view_violation"
				}
			}
		case r := <-lc.stop: // re-evaluation at a bundle load ended this channel
			why = r
		case <-connEnd:
			why = "client"
			n.mu.Lock()
			if !time.Now().Before(lg.deadline) {
				why = lg.endWhy
			}
			n.mu.Unlock()
		}
	}
	out.Close()
	ch.Close()
	n.closeRec(lg, ch0, why, in.Load(), outN.Load(), start)
}

// closeRec writes the close record of an opened channel: every open_ok has one.
func (n *Node) closeRec(lg *login, ch uint64, why string, in, out int64, start time.Time) {
	n.closeRecBy(lg, ch, why, in, out, start, false)
}

// closeRecBy is closeRec; reported marks a reason a worker process gave (J12 worker_reported).
func (n *Node) closeRecBy(lg *login, ch uint64, why string, in, out int64, start time.Time, reported bool) {
	rec := jcss.Obj{"v": 1, "kind": "close", "t": n.cfg.Now(), "sid": lg.sid, "ch": int64(ch), "reason": why,
		"bytes_in": in, "bytes_out": out, "dur_ms": time.Since(start).Milliseconds()}
	if reported {
		rec["worker_reported"] = true
	}
	_ = n.record(rec)
	n.liveDelta(-1)
}

// liveDelta keeps the state file's count of open channels (SR-13), so a restart can close them for the verifier.
func (n *Node) liveDelta(d int64) {
	if n.state == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.state.Live += d; n.state.Live < 0 {
		n.state.Live = 0
	}
	if err := n.state.save(n.cfg.StatePath); err != nil {
		n.count("state_write")
	}
}

// sessionEnd is when a session ends and the close reason then: the earliest of the certificate's valid_before, the
// ticket's not_after + skew (J1, Z1), the break-glass window (N7) and, for a ticketed session, the bundle's
// not_after + skew (S3, N8: past it only break-glass works).
func sessionEnd(validBefore int64, sess *objects.Session, skew, bundleEnd int64) (int64, string) {
	end, why := validBefore, "cert_expired"
	earlier := func(t int64, w string) {
		if t < end {
			end, why = t, w
		}
	}
	if sess.NotAfter != 0 {
		earlier(sess.NotAfter+skew, "ticket_expired")
	}
	if sess.Break {
		earlier(sess.BreakUntil, "break_glass_window")
	} else {
		earlier(bundleEnd, "bundle_expired")
	}
	return end, why
}

// at places a wall-clock end (Unix seconds) on the monotonic clock. It is the earlier of two readings: the decision's
// instant plus the seconds the end lay ahead of it then, and the end as the wall clock shows it now. A wall clock set
// back after the login therefore extends nothing (S7); one set forward ends the session early, which fails closed.
// time.Unix(end, 0) alone would be compared against the wall clock again at every use.
func (lg *login) at(end int64) time.Time {
	now := time.Now()
	return minTime(lg.t0.Add(time.Duration(end-lg.t0Wall)*time.Second), now.Add(time.Unix(end, 0).Sub(now)))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
