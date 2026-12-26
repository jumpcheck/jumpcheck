// Command jumpcheck-node runs one jump node (package node; ADR-0002).
//
//	jumpcheck-node -config node.json -hostkey hostkey [-listen addr,...] [-records records.jsonl] [-state state.json]
//		[-sync https://host/path | -sync /path/bundle.env] [-sync-every 1m]
//		[-front-listen addr|unix:/path -front-sources a,b | -front-uid N] [-front-id id] [-front-proxy v2|none]
//		[-log dir -logkey key [-heartbeat url] [-upload url [-upload-every 30s]]]
//
// -upload sends the log to the controller (SPEC-formats 8, J9): batches from the size the controller holds, each
// with the node's checkpoint at its end; the heartbeat's spool reports what is not yet acknowledged. The upload
// stops, and says so, when the controller refuses a batch as not extending what it holds or holds more leaves than
// this log: a log that lost leaves is for the operator to look at (O3).
//
// The node listens on the addresses its bundle names (Z5) unless -listen overrides them (development). Records
// (auth_ok, break_glass, open_ok, open_refused, close) are written as JSON lines to -records until the node log
// writer exists. -state is the node's state file (time floor, spent break-glass nonces); without it break-glass is
// refused. -sync pulls the node's bundle envelope every -sync-every (HTTPS, plain HTTP to loopback only, or a file a
// mirror keeps current) and applies it; live sessions are re-evaluated (Z2, F3). A newer manifest or topology still
// needs a restart with a new node file. -front-listen adds a front listener (H15, ADR-0001 amendment 2): raw SSH from a
// TCP-mode proxy that terminates TLS on 443, after a strict PROXY v2 header; only position 0 from client logs in
// there, break-glass only where the bundle allows it, and the claimed address decides nothing. First cut: one
// process, no privilege separation yet (P3, P4).
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/node"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
	"github.com/jumpcheck/jumpcheck/node/upload"
)

// Split flags (SPEC-node-split): -unsandboxed-dev and -worker-uid.
var (
	unsandboxedDev bool
	workerUID      string
)

func main() {
	if len(os.Args) >= 2 { // a process the monitor started (SPEC-node-split 3 and 6.4)
		switch os.Args[1] {
		case "worker":
			os.Exit(node.WorkerMain())
		case "canary":
			os.Exit(node.CanaryMain())
		case "filter":
			os.Exit(node.FilterMain())
		}
	}
	if err := node.MonitorStart(); err != nil { // before anything is opened (SPEC-node-split 2 step 1)
		fmt.Fprintln(os.Stderr, "jumpcheck-node:", err)
		os.Exit(2)
	}
	flag.BoolVar(&unsandboxedDev, "unsandboxed-dev", false, "DEVELOPMENT ONLY: serve connections without the worker "+
		"sandbox (on Linux unconfined worker processes, elsewhere in one process); warns at start")
	flag.StringVar(&workerUID, "worker-uid", "", "uid:gid for worker processes where the host refuses user "+
		"namespaces (the fallback separation; needs CAP_SETUID and CAP_SETGID)")
	cfgF := flag.String("config", "", "the node file (nodes/<id>/node.json of a lab kit)")
	hostF := flag.String("hostkey", "", "the host key (OpenSSH Ed25519 private key) the topology pins")
	listen := flag.String("listen", "", "comma-separated listen addresses; default: the bundle's listen set")
	recF := flag.String("records", "", "with -clear-records: append records as JSON lines here (default: stdout)")
	clearF := flag.Bool("clear-records", false, "LAB ONLY: write records in clear instead of a sealed -log; an auth_ok "+
		"record carries the user's certificate, signature and ticket (L3)")
	stateF := flag.String("state", "", "the node's state file; without it break-glass logins are refused")
	bindF := flag.String("egress-bind", "", "comma-separated local addresses to dial from, at most one per family, "+
		"when the topology's egress address is a 1:1 NAT address not on this host; default: the topology's egress")
	timeAuth := flag.Bool("time-authenticated", false, "the host's time source is authenticated (for example chrony "+
		"with NTS): only then does the synchronised wall clock raise the time floor")
	syncF := flag.String("sync", "", "pull the bundle from this https URL (http only to loopback) or file")
	every := flag.Duration("sync-every", time.Minute, "pull interval, 10s to 1h")
	var hb heartbeatFlags
	flag.StringVar(&hb.url, "heartbeat", "", "POST a signed heartbeat to this https URL (the controller's "+
		"/node/v1/fleets/<fleet>/heartbeat; http only to loopback); needs -log and -state (O5)")
	flag.DurationVar(&hb.every, "heartbeat-every", time.Minute, "heartbeat interval, 10s to 1h")
	flag.StringVar(&hb.upload, "upload", "", "upload the log to this https URL (the controller's "+
		"/node/v1/fleets/<fleet>/logs/<node>/leaves; http only to loopback); needs -log (J9, L1)")
	flag.DurationVar(&hb.uploadEvery, "upload-every", 30*time.Second, "upload interval, 5s to 1h")
	var fr frontFlags
	flag.StringVar(&fr.listen, "front-listen", "", "front listener: one or two of host:port or unix:/path (H15)")
	flag.StringVar(&fr.sources, "front-sources", "", "comma-separated addresses a TCP front connects from (1 to 4)")
	flag.IntVar(&fr.uid, "front-uid", -1, "uid a unix-socket front must run as (Linux)")
	flag.StringVar(&fr.id, "front-id", "", "the front's id, written to auth_ok.front")
	flag.StringVar(&fr.proxy, "front-proxy", "v2", "v2 (strict PROXY v2 header required) or none")
	var lf logFlags
	flag.StringVar(&lf.dir, "log", "", "the node's audit log directory: records are sealed and chained there "+
		"(SPEC-formats 10); required unless -clear-records")
	flag.StringVar(&lf.key, "logkey", "", "the node's log key (OpenSSH Ed25519 private key); its public half is the "+
		"topology member's log_vkey")
	flag.Int64Var(&lf.cap, "log-cap", 0, "most bytes the log may hold; 0: the volume is the limit")
	flag.Int64Var(&lf.reserve, "log-reserve", 1<<20, "bytes of -log-cap kept for open_ok and close records")
	flag.DurationVar(&lf.every, "checkpoint-every", time.Minute, "how often the log's head is signed, 1s to 1h")
	verF := flag.Bool("version", false, "print the version this binary checks against min_version, and exit")
	flag.Parse()
	if *verF {
		fmt.Println(node.Version)
		return
	}
	if err := recordMode(lf.dir, *recF, *clearF); err != nil {
		fmt.Fprintln(os.Stderr, "jumpcheck-node:", err)
		os.Exit(2)
	}
	if *clearF {
		log.Printf("LAB MODE (-clear-records): records are written in clear and carry certificates, signatures " +
			"and tickets; never run a node this way outside a lab")
	}
	if err := run(*cfgF, *hostF, *listen, *recF, *stateF, *bindF, *timeAuth, *syncF, *every, fr, lf, hb); err != nil {
		fmt.Fprintln(os.Stderr, "jumpcheck-node:", err)
		os.Exit(1)
	}
}

type frontFlags struct {
	listen, sources, id, proxy string
	uid                        int
}

// config checks the front flags against the listen set and returns the node's Front (nil without -front-listen).
func (f frontFlags) config(listen []string) (*node.Front, []string, error) {
	if f.listen == "" {
		return nil, nil, nil
	}
	addrs := strings.Split(f.listen, ",")
	if len(addrs) > 2 {
		return nil, nil, errors.New("-front-listen: at most two addresses")
	}
	fc := &node.Front{ID: f.id, UID: f.uid, Proxy: f.proxy}
	if f.sources != "" {
		fc.Sources = strings.Split(f.sources, ",")
	}
	for _, a := range addrs {
		for _, l := range listen {
			if a == l {
				return nil, nil, fmt.Errorf("-front-listen %s is also in the listen set", a)
			}
		}
		switch {
		case strings.HasPrefix(a, "unix:") && (runtime.GOOS != "linux" || f.uid < 0):
			return nil, nil, errors.New("-front-listen unix: needs Linux and -front-uid (H-D10)")
		case !strings.HasPrefix(a, "unix:") && (len(fc.Sources) == 0 || len(fc.Sources) > 4):
			return nil, nil, errors.New("-front-listen " + a + ": needs 1 to 4 -front-sources")
		}
	}
	return fc, addrs, nil
}

type logFlags struct {
	dir, key     string
	cap, reserve int64
	every        time.Duration
}

// open opens the node's audit log for the loaded state and returns the record writer for it. The log key must be
// the one the topology names for this node: a log signed with another key would verify for nobody.
func (f logFlags) open(st *objects.FleetState) (*nodelog.Log, func(jcss.Obj) error, error) {
	if f.key == "" {
		return nil, nil, errors.New("-log needs -logkey")
	}
	if f.every < time.Second || f.every > time.Hour {
		return nil, nil, errors.New("-checkpoint-every: 1s to 1h")
	}
	kb, err := os.ReadFile(f.key)
	if err != nil {
		return nil, nil, err
	}
	k, err := ssh.ParseRawPrivateKey(kb)
	if err != nil {
		return nil, nil, fmt.Errorf("-logkey: %w", err)
	}
	lk, ok := k.(*ed25519.PrivateKey)
	if !ok {
		return nil, nil, errors.New("-logkey: not an Ed25519 key")
	}
	return nodelog.ForNode(st, f.dir, *lk, f.cap, f.reserve)
}

func run(cfgF, hostF, listen, recF, stateF, bindF string, timeAuth bool, syncF string, every time.Duration,
	fr frontFlags, lf logFlags, hf heartbeatFlags) error {
	if hf.url != "" && (lf.dir == "" || stateF == "" || hf.every < 10*time.Second || hf.every > time.Hour) {
		return errors.New("-heartbeat needs -log (its checkpoint), -state (boot_count and seq) and " +
			"-heartbeat-every of 10s to 1h")
	}
	if hf.upload != "" {
		if err := upload.CheckURL(hf.upload); err != nil || lf.dir == "" || hf.uploadEvery < 5*time.Second || hf.uploadEvery > time.Hour {
			return errors.New("-upload needs an https URL (http only to loopback), -log and -upload-every of 5s to 1h")
		}
	}
	var src node.Source
	switch {
	case syncF == "":
	case every < 10*time.Second || every > time.Hour:
		return errors.New("-sync-every: 10s to 1h")
	case strings.HasPrefix(syncF, "https://") || strings.HasPrefix(syncF, "http://"):
		var err error
		if src, err = node.HTTPSource(syncF); err != nil {
			return err
		}
	default:
		src = node.FileSource(syncF)
	}
	var bind []string
	if bindF != "" {
		bind = strings.Split(bindF, ",")
	}
	if cfgF == "" || hostF == "" {
		return errors.New("-config and -hostkey are required; see -h")
	}
	b, err := os.ReadFile(cfgF)
	if err != nil {
		return err
	}
	st, err := node.Load(b, time.Now().Unix())
	if err != nil {
		return err
	}
	hb, err := os.ReadFile(hostF)
	if err != nil {
		return err
	}
	k, err := ssh.ParseRawPrivateKey(hb)
	if err != nil {
		return fmt.Errorf("-hostkey: %w", err)
	}
	hk, ok := k.(*ed25519.PrivateKey)
	if !ok {
		return errors.New("-hostkey: not an Ed25519 key")
	}
	out := os.Stdout
	if recF != "" {
		if out, err = os.OpenFile(recF, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600); err != nil {
			return err
		}
	}
	var mu sync.Mutex
	enc := json.NewEncoder(out)
	errEnc := json.NewEncoder(os.Stderr)
	addrs := strings.Split(listen, ",")
	if listen == "" {
		addrs = nil
		if v, ok := st.Node.Bundle.Policy.Get("listen"); ok {
			for _, a := range v.Arr {
				addrs = append(addrs, a.Str)
			}
		}
	}
	if len(addrs) == 0 {
		return errors.New("no listen address")
	}
	front, faddrs, err := fr.config(addrs)
	if err != nil {
		return err
	}
	record := func(r jcss.Obj) error {
		mu.Lock()
		defer mu.Unlock()
		return enc.Encode(r)
	}
	var nlog node.HeartbeatLog
	var up *upload.Uploader
	var spool func() (uint64, uint64)
	if lf.dir != "" {
		l, sealed, err := lf.open(st)
		if err != nil {
			return err
		}
		defer l.Close()
		record, nlog = sealed, l
		if hf.upload != "" {
			up = &upload.Uploader{URL: hf.upload, Log: l}
			spool = up.Spool
		}
		go func() { // sign the head when the log grew; a failed checkpoint is reported, the next tick tries again
			signed := uint64(0)
			for range time.Tick(lf.every) {
				if size := l.Size(); size != signed {
					if _, err := l.Checkpoint(); err != nil {
						log.Printf("node %s: checkpoint: %v", st.Bundle.Node, err)
						continue
					}
					signed = size
				}
			}
		}()
	}
	split, iso, err := startSplit()
	if err != nil {
		fmt.Fprintln(os.Stderr, "jumpcheck-node:", err)
		os.Exit(2)
	}
	n, err := node.New(node.Config{State: st, HostKey: *hk, StatePath: stateF, TimeAuthenticated: timeAuth,
		EgressBind: bind, Front: front, Spool: spool, Split: split, Isolation: iso,
		Record: record, Refused: func(code, src string) { // operational log, not evidence (O6)
			mu.Lock()
			defer mu.Unlock()
			_ = errEnc.Encode(map[string]string{"refused": code, "src": src})
		}})
	if err != nil {
		return err
	}
	for _, a := range n.EgressMissing { // M1: one family of a dual-stack bundle on a single-family host
		log.Printf("node %s: egress address %s is not on this host: opens to its family fail until it is",
			st.Bundle.Node, a)
	}
	if src != nil {
		go n.Sync(context.Background(), src, every)
	}
	if up != nil {
		up.Count = n.CountEvent
		go func() { // stops on a refusal or a log behind the controller: those need the operator
			err := up.Run(context.Background(), hf.uploadEvery, func(err error) {
				log.Printf("node %s: upload: %v", st.Bundle.Node, err)
			})
			if err != nil {
				log.Printf("node %s: upload stopped: %v", st.Bundle.Node, err)
			}
		}()
	}
	if hf.url != "" {
		digest, err := selfDigest()
		if err != nil {
			return err
		}
		go func() {
			if err := n.Heartbeats(context.Background(), hf.url, hf.every, nlog, digest); err != nil {
				log.Printf("node %s: heartbeat: %v", st.Bundle.Node, err)
			}
		}()
	}
	errc := make(chan error, len(addrs)+len(faddrs))
	for _, a := range faddrs {
		netw, addr := "tcp", a
		if p, ok := strings.CutPrefix(a, "unix:"); ok {
			netw, addr = "unix", p
		}
		l, err := net.Listen(netw, addr)
		if err != nil {
			return fmt.Errorf("front listen %s: %w", a, err)
		}
		log.Printf("node %s front listener on %s (id %q, proxy %s)", st.Bundle.Node, a, front.ID, front.Proxy)
		go func() { errc <- n.ServeFront(l) }()
	}
	for i, a := range addrs {
		go func() { // Z5: each named address is served as soon as it can be bound; the others do not wait for it
			l := listenRetry(context.Background(), a, time.Second, time.Minute, func(attempt int64, wait time.Duration, err error) {
				log.Printf("node %s: listen %s: %v; retry %d in %s", st.Bundle.Node, a, err, attempt, wait)
				_ = n.Event("listen_retry", jcss.Obj{"listen": int64(i), "attempt": attempt, "wait_s": int64(wait / time.Second)})
			})
			if l == nil {
				return
			}
			log.Printf("node %s listening on %s", st.Bundle.Node, a)
			errc <- n.Serve(l)
		}()
	}
	return <-errc
}

// listenRetry binds addr, and only addr: an address the host does not have yet (an interface that comes up late, a
// port still held) is retried with a doubling wait from first up to max, each failure reported to retry, until it
// binds or ctx ends (then nil). It never falls back to a wildcard or to another address (Z5).
func listenRetry(ctx context.Context, addr string, first, max time.Duration,
	retry func(attempt int64, wait time.Duration, err error)) net.Listener {
	wait := first
	for attempt := int64(1); ; attempt++ {
		l, err := net.Listen("tcp", addr)
		if err == nil {
			return l
		}
		retry(attempt, wait, err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		if wait *= 2; wait > max {
			wait = max
		}
	}
}

// recordMode settles where records go (L3, operator decision 2026-12-12): a sealed log by default; clear records only
// in an explicit lab mode, never beside a sealed log, so nobody runs a node in clear by leaving out a flag.
func recordMode(logDir, recF string, clear bool) error {
	switch {
	case logDir != "" && (clear || recF != ""):
		return errors.New("-log seals the records: -clear-records and -records do not go with it")
	case logDir == "" && !clear:
		return errors.New("no audit log: give -log DIR and -logkey KEY, or -clear-records for a lab run " +
			"(records in clear carry certificates, signatures and tickets)")
	case recF != "" && !clear:
		return errors.New("-records writes records in clear: it needs -clear-records")
	}
	return nil
}

// heartbeatFlags: where and how often the node sends its signed heartbeat (SPEC-formats 8, O5).
type heartbeatFlags struct {
	url   string
	every time.Duration
	// upload is where the log goes (SPEC-formats 8, J9), every uploadEvery.
	upload      string
	uploadEvery time.Duration
}

// selfDigest is the heartbeat's binary_digest: the SHA-256 of this executable's file.
func selfDigest() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return objects.Digest(b), nil
}

// parseWorkerUID reads -worker-uid uid:gid. Both are 32-bit ids above 0 and below 4294967295 (-1, "no id", to
// setuid): a wider number would wrap when the worker's credential is set, and 4294967296 would become 0, root, so the
// fallback separation would silently be none (CodeQL alerts 3 and 4).
func parseWorkerUID(s string) (uid, gid uint32, err error) {
	u, g, ok := strings.Cut(s, ":")
	id := func(v string) (uint32, bool) {
		n, err := strconv.ParseUint(v, 10, 32)
		return uint32(n), err == nil && n > 0 && n < 1<<32-1
	}
	uid, ok1 := id(u)
	gid, ok2 := id(g)
	if !ok || !ok1 || !ok2 {
		return 0, 0, fmt.Errorf("-worker-uid %q: want uid:gid, both from 1 to 4294967294", s)
	}
	return uid, gid, nil
}

// startSplit runs the isolation probe and returns the split, or refuses start (SPEC-node-split 2 step 3).
func startSplit() (*node.Split, *node.Isolation, error) {
	if unsandboxedDev && runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "WARNING: -unsandboxed-dev: connections are served in one process (development only)")
		return node.InProcess(), &node.Isolation{Mode: "dev_unsandboxed", NS: []string{}}, nil
	}
	o := node.SplitOptions{Unsandboxed: unsandboxedDev}
	if workerUID != "" {
		uid, gid, err := parseWorkerUID(workerUID)
		if err != nil {
			return nil, nil, err
		}
		o.WorkerUID, o.WorkerGID = uid, gid
	}
	sp, iso, err := node.ProcessSplit(o)
	if err != nil {
		return nil, nil, err
	}
	if unsandboxedDev {
		fmt.Fprintln(os.Stderr, "WARNING: -unsandboxed-dev: worker processes are not confined (development only)")
	}
	fmt.Fprintln(os.Stderr, "isolation:", iso)
	return sp, &iso, nil
}
