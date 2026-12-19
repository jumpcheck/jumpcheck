package objects

import (
	"encoding/base64"
	"sort"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// MeasuredOpenSSH are the OpenSSH releases whose lines the patterns of section 10.9 were measured on (spike 2 and
// the box runs of 2026-12-13). A bastion_config naming another version is stated, not refused (unmeasured_version).
var MeasuredOpenSSH = []string{"9.2", "9.6", "10.0"}

// MeasuredWarpgate are the Warpgate releases whose JSON log section 10.9 was measured on (the 2026-12-15 spike).
var MeasuredWarpgate = []string{"v0.32.0"}

// MeasuredTeleport are the Teleport releases whose JSON process log section 10.9 was measured on (the 2026-12-15
// spike).
var MeasuredTeleport = []string{"v18.11.10"}

// BastionLog is what a verdict says about one bastion log besides its records (SPEC-formats 10.9): what the
// bastion's configuration lets happen without a logged target, the levels in force, what the journal dropped, and
// the window the log covers. Counts come from opened records only; Sealed counts the records the bundle did not open.
type BastionLog struct {
	Log             string
	Source, Version string
	Configs         int
	Allows          []string // union over the opened bastion_config records, sorted
	RateBurst       int64    // the largest journal rate_burst of those records; 0 = the journal does not drop
	Levels          []string // record levels of the opened lines, sorted
	Events          map[string]int
	Lines, Sealed   int
	Preauth         int64 // pre-authentication lines, counted by the adapter, never sealed
	LowLevel        int64 // lines of connections below VERBOSE, counted, not sealed
	Suppressed      int64 // lines the journal dropped, as it reported them
	Gaps            int
	First, Until    int64 // t of the first opened record; the newest cosignature of the log's last checkpoint
	// Unlinked counts child lines (forwards, transfers) whose pid no earlier opened child record of the same boot
	// names: stated, not refused (the adapter may have started mid-session, or the child record is sealed).
	Unlinked int
	children map[string]bool // boot and pid of every opened child record

	// Warpgate (section 10.9, Warpgate): lines the journal split, audit lines of a type the reader does not know,
	// and per session what the opened lines show.
	Split           int64
	UnmeasuredTypes int
	logins, targets map[string]bool // sessions with an opened login, with an opened target_start
	ssh             map[string]bool // sessions with an SSH event or a target_end of protocol SSH

	// Teleport (section 10.9, Teleport): the coverage of the last opened bastion_config, session events of this
	// host's SSH service and those auth relayed from other members, and the adapter's counts.
	Services                        []string
	HostUUID                        string
	RecordingMode, ProxyProtocol    string
	Local, Relayed                  int
	LevelGaps, LevelChangeSeen      int
	Duplicates, Conflicts, AuditCut int64
	OtherProcess                    int // lines of a process of the unit other than its main process when read
	mainPID                         int64
}

// tpSessionEvents carry the node_id of the SSH service that wrote them.
var tpSessionEvents = map[string]bool{"session_start": true, "session_join": true, "session_leave": true,
	"exec": true, "session_end": true, "session_data": true, "sftp": true}

// WarpgateLogins counts the opened logins: those of sessions an SSH line names, and those with no target session
// ("credentials accepted, no target session", red team W10).
func (b *BastionLog) WarpgateLogins() (ssh, noTarget int) {
	for s := range b.logins {
		if b.ssh[s] {
			ssh++
		}
		if !b.targets[s] {
			noTarget++
		}
	}
	return ssh, noTarget
}

// wgSSHEvents are the events only the SSH module writes.
var wgSSHEvents = map[string]bool{"exec": true, "shell": true, "forward_request": true, "remote_forward": true,
	"target_refused": true}

// childEvents are the events a session child writes (section 10.9, the process column).
var childEvents = map[string]bool{"forward_refused": true, "forward_request": true, "forward_ok": true, "transferred": true}

// Measured reports whether the configuration's version is among MeasuredOpenSSH (OpenSSH_<x.y>p...), or for
// Warpgate among MeasuredWarpgate (`warpgate v0.32.0`).
func (b *BastionLog) Measured() bool {
	if b.Source == "teleport" {
		for _, m := range MeasuredTeleport {
			if b.Version == "Teleport "+m {
				return true
			}
		}
		return false
	}
	if b.Source == "warpgate" {
		for _, m := range MeasuredWarpgate {
			if b.Version == "warpgate "+m {
				return true
			}
		}
		return false
	}
	v := strings.TrimPrefix(b.Version, "OpenSSH_")
	if v == b.Version {
		return false
	}
	for _, m := range MeasuredOpenSSH {
		if rest, ok := strings.CutPrefix(v, m); ok && (rest == "" || rest[0] == 'p' || rest[0] == ' ') {
			return true
		}
	}
	return false
}

func (b *BastionLog) add(r *Record) {
	v := r.V
	if t := num(v, "t"); b.First == 0 || t < b.First {
		b.First = t
	}
	switch r.Kind {
	case "bastion_config":
		b.Configs++
		b.Source, b.Version = str(v, "source"), str(v, "version")
		if a, ok := v.Get("allows"); ok {
			for _, x := range a.Arr {
				b.Allows = appendNew(b.Allows, x.Str)
			}
		}
		if j, ok := v.Get("journal"); ok {
			b.RateBurst = max(b.RateBurst, num(j, "rate_burst"))
		}
		if b.Source == "teleport" {
			b.Services = nil
			if s, ok := v.Get("services"); ok {
				for _, x := range s.Arr {
					b.Services = append(b.Services, x.Str)
				}
			}
			b.HostUUID, b.RecordingMode, b.ProxyProtocol = str(v, "host_uuid"), str(v, "recording_mode"),
				str(v, "proxy_protocol")
		}
	case "bastion_line":
		b.Lines++
		ev := str(v, "event")
		b.Events[ev]++
		b.Levels = appendNew(b.Levels, str(v, "level"))
		boot := str(v, "boot")
		if b.children == nil {
			b.children = map[string]bool{}
		}
		if str(v, "source") == "warpgate" {
			b.warpgateLine(v, ev)
			break
		}
		if str(v, "source") == "teleport" {
			b.teleportLine(v, ev)
			break
		}
		if f, ok := v.Get("facts"); ok && ev == "child" {
			b.children[boot+"/"+strconv.FormatInt(num(f, "child"), 10)] = true
		} else if childEvents[ev] && !b.children[boot+"/"+strconv.FormatInt(num(v, "pid"), 10)] {
			b.Unlinked++
		}
	case "adapter_event":
		d, _ := v.Get("detail")
		switch str(v, "event") {
		case "preauth":
			for _, m := range d.Obj {
				b.Preauth += int64(m.Val.Num)
			}
		case "low_level":
			b.LowLevel += num(d, "lines")
		case "suppressed":
			b.Suppressed += num(d, "count")
		case "gap":
			b.Gaps++
		case "split":
			b.Split += num(d, "lines")
		case "start", "reload":
			b.mainPID = num(d, "main_pid")
		case "level_gap":
			b.LevelGaps++
		case "duplicate":
			b.Duplicates += num(d, "lines")
		case "uid_conflict":
			b.Conflicts += num(d, "lines")
		case "audit_cut":
			b.AuditCut += num(d, "lines")
		}
	}
}

func (b *BastionLog) warpgateLine(v *jcss.Value, ev string) {
	if b.logins == nil {
		b.logins, b.targets, b.ssh = map[string]bool{}, map[string]bool{}, map[string]bool{}
	}
	f, _ := v.Get("facts")
	s := str(f, "session")
	switch {
	case ev == "login":
		b.logins[s] = true
	case ev == "target_start":
		b.targets[s] = true
	case ev == "target_end" && str(f, "protocol") == "SSH", wgSSHEvents[ev]:
		b.ssh[s] = true
	case ev == "unparsed":
		line, _ := base64.StdEncoding.DecodeString(str(v, "line"))
		if m, ok := warpgateEntry(string(line)); ok && m["target"] == "audit" && !WarpgateMeasuredType(m["_type"]) {
			b.UnmeasuredTypes++
		}
	}
}

func (b *BastionLog) teleportLine(v *jcss.Value, ev string) {
	if b.mainPID != 0 && num(v, "pid") != b.mainPID {
		b.OtherProcess++
	}
	f, _ := v.Get("facts")
	if tpSessionEvents[ev] {
		if str(f, "node_id") == b.HostUUID && b.HostUUID != "" {
			b.Local++
		} else {
			b.Relayed++
		}
	}
	if ev != "unparsed" {
		return
	}
	line, _ := base64.StdEncoding.DecodeString(str(v, "line"))
	top, _, ok := tpObject(line)
	if !ok {
		return
	}
	switch msg, _ := tpString(top, "message"); msg {
	case "Changed log level.":
		b.LevelChangeSeen++
	case "emitting audit event":
		fl, _, ok := tpObject(top["fields"])
		e, _ := tpString(fl, "event")
		c, _ := tpString(fl, "code")
		if ok && !TeleportMeasuredType(e, c) {
			b.UnmeasuredTypes++
		}
	}
}

func appendNew(s []string, x string) []string {
	for _, y := range s {
		if y == x {
			return s
		}
	}
	s = append(s, x)
	sort.Strings(s)
	return s
}
