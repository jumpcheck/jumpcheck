package bastion

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/node/nodelog"
)

// Log is where records go: a nodelog.Log opened for the adapter's bst- log.
type Log interface {
	Append(record []byte, opt nodelog.Opts) (uint64, error)
	Size() uint64
}

// Adapter seals one bastion's journal lines into its log (SPEC-formats 10.9): OpenSSH's, or Warpgate's JSON log.
type Adapter struct {
	Log      Log
	Source   string // "openssh" (the default), "warpgate" or "teleport"
	Host     Host
	Daemon   map[string]bool // trusted executables of the bastion: /usr/sbin/sshd, sshd-session, sshd-auth
	Journald map[string]bool // journald's executable, for its "Suppressed" lines about Unit
	Unit     string          // the daemon's unit name, as journald names it in "Suppressed ... from <unit>"
	// Units, when set, keeps only the connections of these units (a host that runs a second sshd). A pid is the
	// unit's when one of its lines came from the unit; its session child inherits that through "User child is on
	// pid", since pam_systemd moves both into the user's session scope after login. Empty: every process of Daemon.
	Units map[string]bool
	State string        // the resume file
	Every time.Duration // the heartbeat: a preauth record at least this often
	Now   func() int64
	Logf  func(format string, a ...any)

	daemon  string              // the daemon-wide level
	levels  map[int64]string    // pid -> the level of its connection
	local   map[int64][2]string // pid -> local address and port, from its "Connection from" line
	pre     map[string]int64
	low     int64
	lastSeq map[string]int64 // boot -> the last sealed seq
	ours    map[int64]bool   // pids admitted by Units
	authed  map[string]bool  // Warpgate: sessions that had their UserAuthenticated1 line
	split   int64            // Warpgate, Teleport: lines the journal split, sealed in parts as unparsed
	tp      tpState
}

// tpState is the Teleport adapter's own (section 10.9, Teleport).
type tpState struct {
	pid, uid      int64
	seen          map[string][32]byte // uid -> the digest of its fields without cluster_name (T7)
	order         []string            // the uids in seen, oldest first: at most 65536 kept
	dup, conflict int64
	cut           int64 // audit lines cut at the line cap (T14)
	gap           bool  // a poll did not read INFO: no line is sealed until one does
	gapFrom       int64 // the last poll that read INFO
	lastInfo      int64
	awaiting      bool // a poll read INFO and its own "Log level requested" line has not arrived yet (T6)
	awaitFrom     int64
}

func (a *Adapter) source() string {
	if a.Source == "" {
		return "openssh"
	}
	return a.Source
}

// resume is the state file: the cursor of the last entry handled, and while a record is being sealed, the entry and
// the log size before it (a crash in between is settled by the log's size at the next start).
type resume struct {
	Cursor  string `json:"cursor"`
	Pending string `json:"pending,omitempty"`
	Size    uint64 `json:"size,omitempty"`
}

func (a *Adapter) now() int64 {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now().Unix()
}

func (a *Adapter) logf(f string, v ...any) {
	if a.Logf != nil {
		a.Logf(f, v...)
	}
}

func (a *Adapter) seal(r jcss.Obj) error {
	r["v"], r["t"] = 1, a.now()
	b, err := jcss.Encode(r)
	if err != nil {
		return fmt.Errorf("bastion: encoding a %v record: %w", r["kind"], err)
	}
	_, err = a.Log.Append(b, nodelog.Opts{})
	return err
}

// Cursor reads the state file and returns the cursor to follow from. A record whose sealing was interrupted counts
// as sealed when the log grew past the size noted before it.
func (a *Adapter) Cursor() (string, error) {
	b, err := os.ReadFile(a.State)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var r resume
	if err := json.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("bastion: state file %s: %w", a.State, err)
	}
	if r.Pending != "" && a.Log.Size() > r.Size {
		return r.Pending, nil
	}
	return r.Cursor, nil
}

// save writes the state file atomically (temp file, fsync, rename).
func (a *Adapter) save(r resume) error {
	b, _ := json.Marshal(r)
	tmp, err := os.CreateTemp(filepath.Dir(a.State), ".state-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), a.State)
}

// config seals the configuration in force, then the event that read it (start or reload).
func (a *Adapter) config(event string) error {
	c, err := a.Host.Config()
	if err != nil {
		return err
	}
	if len(c.Text) > 32768 {
		return errors.New("bastion: the configuration is more than 32768 bytes")
	}
	if a.source() == "teleport" {
		return a.configTeleport(event, c)
	}
	if a.source() == "warpgate" {
		a.daemon = c.Level
		if a.daemon == "" {
			a.logf("bastion: Warpgate's log filter is not its default (RUST_LOG set or --debug): no session line " +
				"is sealed, only their count (section 10.9). Remove RUST_LOG and -d from the unit and restart Warpgate")
		}
		// v0.32.0 restricts none of these by file (section 10.9, red team W9); forwards are not limited to a list
		allows := []any{"agent", "remote_forward", "shell", "streamlocal", "subsystem", "tty", "x11"}
		if err := a.seal(jcss.Obj{"kind": "bastion_config", "source": "warpgate", "version": c.Version,
			"config": b64(c.Text), "digest": objects.Digest(c.Text), "allows": allows, "permit_open": false,
			"journal": jcss.Obj{"rate_interval_s": c.Journal.RateIntervalS, "rate_burst": c.Journal.RateBurst,
				"retention_s": c.Journal.RetentionS}}); err != nil {
			return err
		}
		return a.seal(jcss.Obj{"kind": "adapter_event", "event": event, "detail": jcss.Obj{"pid": int64(os.Getpid())}})
	}
	a.daemon = LevelOf(options(c.Text)["loglevel"])
	if a.daemon == "" {
		return fmt.Errorf("bastion: sshd LogLevel is %q; the adapter needs VERBOSE or DEBUG1 (section 10.9: below "+
			"VERBOSE no line links a login to its session). Set LogLevel VERBOSE in sshd_config and reload sshd",
			options(c.Text)["loglevel"])
	}
	allows, permit := Allows(c.Text)
	al := make([]any, len(allows))
	for i, x := range allows {
		al[i] = x
	}
	if err := a.seal(jcss.Obj{"kind": "bastion_config", "source": "openssh", "version": c.Version,
		"config": b64(c.Text), "digest": objects.Digest(c.Text), "allows": al, "permit_open": permit,
		"journal": jcss.Obj{"rate_interval_s": c.Journal.RateIntervalS, "rate_burst": c.Journal.RateBurst,
			"retention_s": c.Journal.RetentionS}}); err != nil {
		return err
	}
	return a.seal(jcss.Obj{"kind": "adapter_event", "event": event, "detail": jcss.Obj{"pid": int64(os.Getpid())}})
}

// admit applies Units: a line of a named unit admits its pid; a line from elsewhere counts only for a pid already
// admitted (a session moved into the user's scope).
func (a *Adapter) admit(e Entry) bool {
	if len(a.Units) == 0 {
		return true
	}
	if a.Units[e.Unit] {
		a.ours[e.PID] = true
		return true
	}
	if strings.HasSuffix(e.Unit, ".service") { // another sshd's service: a recycled pid is no longer ours
		delete(a.ours, e.PID)
		return false
	}
	return a.ours[e.PID] // a session scope: ours only if its connection began in the unit
}

// heartbeat seals the pre-authentication counts, zero included, and the count of lines below VERBOSE if any.
func (a *Adapter) heartbeat() error {
	d := jcss.Obj{}
	for _, k := range []string{"invalid_user", "failed", "closed", "other"} {
		d[k] = a.pre[k]
	}
	if err := a.seal(jcss.Obj{"kind": "adapter_event", "event": "preauth", "detail": d}); err != nil {
		return err
	}
	a.pre = map[string]int64{}
	if a.low > 0 {
		if err := a.seal(jcss.Obj{"kind": "adapter_event", "event": "low_level",
			"detail": jcss.Obj{"lines": a.low}}); err != nil {
			return err
		}
		a.low = 0
	}
	if a.split > 0 {
		if err := a.seal(jcss.Obj{"kind": "adapter_event", "event": "split",
			"detail": jcss.Obj{"lines": a.split}}); err != nil {
			return err
		}
		a.split = 0
	}
	if a.source() == "teleport" {
		return a.heartbeatTeleport()
	}
	return nil
}

var (
	reSuppressed = regexp.MustCompile(`^Suppressed ([0-9]+) messages from (\S+)$`)
	reConnFrom   = regexp.MustCompile(`^Connection from \S+ port [0-9]+ on (\S+) port ([0-9]+)`)
	reReload     = regexp.MustCompile(`^Received SIGHUP; restarting\.$`)
)

// Run starts the log's records (the configuration, then start, or a gap when the journal lost the cursor) and seals
// entries until ctx ends or the source fails. Every preauth heartbeat also saves the cursor.
func (a *Adapter) Run(ctx context.Context, src Source, cursorLost bool) error {
	a.levels, a.local, a.pre, a.lastSeq = map[int64]string{}, map[int64][2]string{}, map[string]int64{}, map[string]int64{}
	a.ours, a.authed = map[int64]bool{}, map[string]bool{}
	a.tp.seen = map[string][32]byte{}
	if err := a.config("start"); err != nil {
		return err
	}
	if a.source() == "teleport" {
		a.tp.lastInfo = a.now()
		if err := a.pollTeleport(); err != nil {
			return err
		}
	}
	if cursorLost {
		if err := a.seal(jcss.Obj{"kind": "adapter_event", "event": "gap", "detail": jcss.Obj{}}); err != nil {
			return err
		}
	}
	type item struct {
		e   Entry
		err error
	}
	ch := make(chan item)
	go func() {
		for {
			e, err := src.Next(ctx)
			select {
			case ch <- item{e, err}:
			case <-ctx.Done():
				return
			}
			if err != nil && !isEntryErr(err) {
				return
			}
		}
	}()
	tick := time.NewTicker(a.Every)
	defer tick.Stop()
	cursor := ""
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			if err := a.heartbeat(); err != nil {
				return err
			}
			if cursor != "" {
				if err := a.save(resume{Cursor: cursor}); err != nil {
					return err
				}
			}
		case it := <-ch:
			if it.err != nil {
				if isEntryErr(it.err) {
					a.logf("bastion: skipping an entry: %v", it.err)
					continue
				}
				return it.err
			}
			sealed, err := a.handle(it.e, cursor)
			if err != nil {
				return err
			}
			cursor = it.e.Cursor
			if sealed {
				if err := a.save(resume{Cursor: cursor}); err != nil {
					return err
				}
			}
		}
	}
}

type entryErr struct{ error }

func isEntryErr(err error) bool {
	var e entryErr
	return errors.As(err, &e)
}

// handle classifies one entry: journald's suppression notice, a pre-authentication line (counted), a reload, a line
// below VERBOSE (counted), or a line to seal. It reports whether it sealed a bastion_line.
func (a *Adapter) handle(e Entry, last string) (bool, error) {
	msg := string(e.Msg)
	if a.Journald[e.Exe] {
		if m := reSuppressed.FindStringSubmatch(msg); m != nil && (m[2] == a.Unit || strings.HasSuffix(m[2], "/"+a.Unit)) {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			return false, a.seal(jcss.Obj{"kind": "adapter_event", "event": "suppressed",
				"detail": jcss.Obj{"count": n}})
		}
		return false, nil
	}
	if !a.Daemon[e.Exe] {
		return false, nil // not the bastion's own process (R8)
	}
	if !a.admit(e) {
		return false, nil // another instance of the daemon (Units)
	}
	if a.source() == "warpgate" {
		return a.handleWarpgate(e, last)
	}
	if a.source() == "teleport" {
		return a.handleTeleport(e, last)
	}
	if m := reConnFrom.FindStringSubmatch(msg); m != nil { // a new connection on this pid
		a.local[e.PID] = [2]string{m[1], m[2]}
		delete(a.levels, e.PID)
	}
	if c := objects.PreauthOpenSSH(msg); c != "" {
		a.pre[c]++
		return false, nil
	}
	if reReload.MatchString(msg) {
		if err := a.config("reload"); err != nil {
			return false, err
		}
	}
	event, facts := objects.ParseOpenSSH(msg)
	level, ok := a.levels[e.PID]
	if !ok {
		level = a.daemon
	}
	if event == "login" {
		user, _ := base64.StdEncoding.DecodeString(fmt.Sprint(facts["user"]))
		loc := a.local[e.PID]
		lport, _ := strconv.ParseInt(loc[1], 10, 64)
		l, err := a.Host.Level(string(user), fmt.Sprint(facts["src"]), loc[0], lport)
		if err != nil {
			a.logf("bastion: the level of pid %d is the daemon's: %v", e.PID, err)
			l = a.daemon
		}
		level = l
		a.levels[e.PID] = l
	}
	if event == "child" {
		if c, ok := facts["child"].(int64); ok {
			a.levels[c] = level
			if a.ours[e.PID] {
				a.ours[c] = true
			}
		}
	}
	if level == "" {
		a.low++
		return false, nil
	}
	if len(msg) >= 7 && msg[:5] == "debug" && level == "verbose" {
		level = "debug1" // the line itself shows the level is higher than computed
	}
	// A connection logs "Connection closed" before "Transferred" and "Closing connection" (box run 2026-12-13), so
	// nothing ends at a close: a pid's level and admission are reset when a new connection starts on it.
	if len(a.levels) > 65536 {
		a.levels = map[int64]string{} // pid reuse guard; levels fall back to the daemon's
	}
	if len(a.ours) > 65536 {
		a.ours = map[int64]bool{} // pid reuse guard: later lines of old sessions are no longer admitted
	}
	line := e.Msg
	if len(line) > 1024 {
		line = line[:1024]
	}
	return a.sealLine(e, line, level, event, facts, last)
}

// handleWarpgate classifies one Warpgate entry (section 10.9, Warpgate): a line below the measured filter (counted),
// a pre-authentication line (counted), or a line to seal; a "Reloaded config" line reads the configuration again.
func (a *Adapter) handleWarpgate(e Entry, last string) (bool, error) {
	if e.LineBreak == "" && objects.WarpgateIs(string(e.Msg), "warpgate::commands::run", "Warpgate") {
		// Warpgate (re)started: its process, command line and filter may differ from those read before
		if err := a.config("reload"); err != nil {
			return false, err
		}
	}
	if a.daemon == "" {
		a.low++
		return false, nil
	}
	line, cut := e.Msg, e.LineBreak != ""
	if len(line) > objects.WarpgateLineCap {
		line, cut = line[:objects.WarpgateLineCap], true
	}
	msg := string(line)
	if !cut {
		if c := objects.PreauthWarpgate(msg, func(s string) bool { return a.authed[s] }); c != "" {
			a.pre[c]++
			return false, nil
		}
	}
	event, facts := objects.ParseWarpgate(msg)
	if cut {
		a.split++ // a part of a longer line, split by the journal or cut here: sealed as unparsed, counted (W13)
	}
	if event == "login" {
		if len(a.authed) > 65536 {
			a.authed = map[string]bool{} // a bound; later lines of old sessions then count as pre-authentication
		}
		a.authed[fmt.Sprint(facts["session"])] = true
	}
	sealed, err := a.sealLine(e, line, a.daemon, event, facts, last)
	if err != nil {
		return sealed, err
	}
	if objects.WarpgateIs(msg, "warpgate::config", "Reloaded config") {
		return sealed, a.config("reload") // the file may have changed (W16)
	}
	return sealed, nil
}

// sealLine seals one bastion_line, once per (boot, seq), with the resume state saved first.
func (a *Adapter) sealLine(e Entry, line []byte, level, event string, facts jcss.Obj, last string) (bool, error) {
	if len(line) == 0 {
		return false, nil
	}
	boot := b64(e.Boot)
	if s, ok := a.lastSeq[boot]; ok && e.Seq <= s {
		return false, nil // already sealed (the journal gave it again)
	}
	if facts == nil {
		facts = jcss.Obj{}
	}
	exe := e.Exe
	if len(exe) > 255 {
		exe = exe[:255]
	}
	if err := a.save(resume{Cursor: last, Pending: e.Cursor, Size: a.Log.Size()}); err != nil {
		return false, err
	}
	if err := a.seal(jcss.Obj{"kind": "bastion_line", "source": a.source(), "level": level, "line": b64(line),
		"boot": boot, "seq": e.Seq, "seq_id": b64(e.SeqID), "src_t": e.T, "pid": e.PID, "exe": exe, "uid": e.UID,
		"event": event, "facts": facts}); err != nil {
		return false, err
	}
	a.lastSeq[boot] = e.Seq
	return true, nil
}

// configTeleport seals a Teleport bastion_config and the event that read it, with the main process it read.
func (a *Adapter) configTeleport(event string, c Config) error {
	if c.Teleport == nil {
		return errors.New("bastion: the host gave no Teleport configuration")
	}
	a.daemon, a.tp.pid, a.tp.uid = c.Level, c.Teleport.PID, c.Teleport.UID
	if a.daemon == "" {
		a.logf("bastion: Teleport's level is not INFO (severity or -d): no line is sealed, only their count " +
			"(section 10.9). Set teleport.log.severity to INFO, remove -d and restart Teleport")
	}
	svc := make([]any, len(c.Teleport.Services))
	for i, s := range c.Teleport.Services {
		svc[i] = s
	}
	allows := []any{"agent", "remote_forward", "shell", "streamlocal", "subsystem", "tty", "x11"}
	if err := a.seal(jcss.Obj{"kind": "bastion_config", "source": "teleport", "version": c.Version,
		"config": b64(c.Text), "digest": objects.Digest(c.Text), "allows": allows, "permit_open": false,
		"journal": jcss.Obj{"rate_interval_s": c.Journal.RateIntervalS, "rate_burst": c.Journal.RateBurst,
			"retention_s": c.Journal.RetentionS},
		"services": svc, "host_uuid": c.Teleport.HostUUID, "recording_mode": c.Teleport.RecordingMode,
		"proxy_protocol": c.Teleport.ProxyProtocol}); err != nil {
		return err
	}
	return a.seal(jcss.Obj{"kind": "adapter_event", "event": event,
		"detail": jcss.Obj{"pid": int64(os.Getpid()), "main_pid": c.Teleport.PID}})
}

// tpHost is the adapter's Host as a TeleportHost.
func (a *Adapter) tpHost() (TeleportHost, error) {
	h, ok := a.Host.(TeleportHost)
	if !ok {
		return nil, errors.New("bastion: a Teleport adapter needs a Teleport host")
	}
	return h, nil
}

// pollTeleport asks the debug service for the level (section 10.9, Teleport, red team T5, T6): INFO ends a window
// and awaits the poll's own line; anything else, a failure or a timeout opens one.
func (a *Adapter) pollTeleport() error {
	h, err := a.tpHost()
	if err != nil {
		return err
	}
	now := a.now()
	lvl, err := h.PollLevel()
	if err == nil && lvl == "INFO" {
		if a.tp.gap {
			if err := a.sealGap(a.tp.gapFrom, now); err != nil {
				return err
			}
			a.tp.gap = false
		}
		a.tp.lastInfo, a.tp.awaiting, a.tp.awaitFrom = now, true, now
		return nil
	}
	if err != nil {
		a.logf("bastion: polling Teleport's level: %v", err)
	} else {
		a.logf("bastion: Teleport's level is %s, not INFO: lines are counted, not sealed, until it is INFO again", lvl)
	}
	if !a.tp.gap {
		a.tp.gap, a.tp.gapFrom = true, a.tp.lastInfo
	}
	return nil
}

func (a *Adapter) sealGap(from, to int64) error {
	return a.seal(jcss.Obj{"kind": "adapter_event", "event": "level_gap",
		"detail": jcss.Obj{"from_t": from, "to_t": to}})
}

// heartbeatTeleport: a poll whose own line did not arrive is a window (T6); a new main process is read again (T5a);
// then the level is polled and the Teleport counts sealed.
func (a *Adapter) heartbeatTeleport() error {
	if a.tp.awaiting {
		a.tp.awaiting = false
		if !a.tp.gap {
			if err := a.sealGap(a.tp.awaitFrom, a.now()); err != nil {
				return err
			}
		}
	}
	h, err := a.tpHost()
	if err != nil {
		return err
	}
	if pid, err := h.MainPID(); err != nil {
		a.logf("bastion: %v", err)
	} else if pid != a.tp.pid {
		if err := a.config("reload"); err != nil {
			return err
		}
	}
	if err := a.pollTeleport(); err != nil {
		return err
	}
	for _, c := range []struct {
		event string
		n     *int64
	}{{"duplicate", &a.tp.dup}, {"uid_conflict", &a.tp.conflict}, {"audit_cut", &a.tp.cut}} {
		if *c.n > 0 {
			if err := a.seal(jcss.Obj{"kind": "adapter_event", "event": c.event,
				"detail": jcss.Obj{"lines": *c.n}}); err != nil {
				return err
			}
			*c.n = 0
		}
	}
	return nil
}

// handleTeleport classifies one Teleport entry (section 10.9, Teleport): a line of another unit or user (ignored,
// T4), the poll's own line (consumed, T6), a line while the level is not INFO (counted), a second copy of an audit
// event (counted, T7), a pre-authentication line (counted), or a line to seal.
func (a *Adapter) handleTeleport(e Entry, last string) (bool, error) {
	if e.Unit != a.Unit || e.UID != a.tp.uid {
		return false, nil
	}
	msg := string(e.Msg)
	if e.LineBreak == "" && objects.TeleportStarted(msg) && e.PID != a.tp.pid {
		if h, err := a.tpHost(); err == nil {
			if pid, err := h.MainPID(); err == nil && pid != a.tp.pid {
				if err := a.config("reload"); err != nil {
					return false, err
				}
			}
		}
	}
	if e.LineBreak == "" && objects.TeleportPollLine(msg) {
		a.tp.awaiting = false
		return false, nil
	}
	if a.daemon == "" || a.tp.gap {
		a.low++
		return false, nil
	}
	if l := objects.TeleportLevel(msg); l == "debug" || l == "trace" {
		a.low++ // the line itself shows the level is above INFO: counted, never sealed (section 10.9, Teleport)
		return false, nil
	}
	line, cut := e.Msg, e.LineBreak != ""
	if len(line) > objects.TeleportLineCap {
		line, cut = line[:objects.TeleportLineCap], true
	}
	msg = string(line)
	if cut {
		if strings.Contains(msg, `"message":"emitting audit event"`) {
			a.tp.cut++
		} else {
			a.split++
		}
		return a.sealLine(e, line, "info", "unparsed", nil, last)
	}
	if uid, rest, ok := objects.TeleportAudit(msg); ok && uid != "" {
		d := sha256.Sum256(rest)
		if prev, seen := a.tp.seen[uid]; seen {
			if prev == d {
				a.tp.dup++
				return false, nil
			}
			a.tp.conflict++ // the same uid, other content: sealed, counted
		} else {
			a.tp.seen[uid] = d
			a.tp.order = append(a.tp.order, uid)
			if len(a.tp.order) > 65536 {
				delete(a.tp.seen, a.tp.order[0])
				a.tp.order = a.tp.order[1:]
			}
		}
	}
	if c := objects.PreauthTeleport(msg); c != "" {
		a.pre[c]++
		return false, nil
	}
	event, facts := objects.ParseTeleport(msg)
	return a.sealLine(e, line, "info", event, facts, last)
}
