package objects

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// Teleport's JSON process log (SPEC-formats 10.9, Teleport, case V7), as Teleport v18.11.10 writes it
// (evidence/2026-12-15-teleport-log-spike.txt; codes from lib/events/codes.go at that tag). A line is one JSON object
// with string members timestamp, level, caller and message; an audit event is a line with message "emitting audit
// event" and an object `fields` holding the event.

// TeleportLineCap is Warpgate's: the longest line a leaf holds with the line twice in base64 and a command repeated.
const TeleportLineCap = WarpgateLineCap

// teleportEvents maps an audit (event, code) to the event a sealed line gets. Codes marked "source" are read from
// Teleport's codes.go and not yet seen in a measurement.
var teleportEvents = map[[2]string]string{
	{"session.start", "T2000I"}: "session_start",
	{"session.join", "T2001I"}:  "session_join", // source
	{"session.leave", "T2003I"}: "session_leave",
	{"session.end", "T2004I"}:   "session_end",
	{"session.data", "T2006I"}:  "session_data",
	{"exec", "T3002I"}:          "exec",
	{"exec", "T3002E"}:          "exec", // source
	{"port.local", "T3003I"}:    "forward_local",
	{"port.local", "T3003S"}:    "forward_local",
	{"port.local", "T3003E"}:    "forward_local", // source
	{"port.remote", "T3003I"}:   "forward_remote",
	{"port.remote", "T3003S"}:   "forward_remote", // source
	{"port.remote", "T3003E"}:   "forward_remote", // source
	{"port", "T3003E"}:          "forward_denied", // source
	{"user.login", "T1000I"}:    "web_login",      // source
	{"cert.create", "TC000I"}:   "cert_issued",
	{"sftp", "TS001I"}:          "sftp",
	{"sftp", "TS007I"}:          "sftp",
}

// teleportAdmin are the (event, code) pairs measured as changes to who may do what (red team T13: the list is thin;
// what is not here is unparsed and counted).
var teleportAdmin = map[[2]string]bool{
	{"user.create", "T1002I"}: true, {"user.delete", "T1004I"}: true, {"role.created", "T9000I"}: true,
	{"reset_password_token.create", "T6000I"}: true,
}

// teleportPreauthEvents are audit events counted, never sealed, when success is false (red team T3).
var teleportPreauthEvents = map[string]bool{"auth": true, "user.login": true, "instance.join": true, "bot.join": true}

// teleportPreauth maps an exact message to its pre-authentication class (red team T3).
var teleportPreauth = map[string]string{
	"Error occurred in handshake for new SSH conn":   "failed",
	"Failed to send an event to auditd":              "failed",
	"Failed to append Trace to ConnectionDiagnostic": "failed",
	"failed to decode ssh identity from cert":        "failed",
	"Access attempt denied for user":                 "failed",
	"cannot join the cluster with invalid token":     "failed",
	"Failure to join cluster occurred":               "failed",
	"handling new resumable SSH connection":          "other",
	"handing resumable connection to the SSH server": "other",
	"resumable connection completed":                 "other",
	"error while reading resumption handshake":       "other",
	"unknown tag in handshake":                       "other",
}

// teleportLost are the messages that mark audit events lost before they were written (red team T8).
var teleportLost = map[string]bool{
	"Failed to emit audit event. This server's connection to the auth service appears to be slow.": true,
	"Failed to emit event": true, "Failed to emit port forward deny audit event": true,
}

// TeleportMeasuredType reports whether an audit (event, code) is one the reader knows.
func TeleportMeasuredType(event, code string) bool {
	k := [2]string{event, code}
	if _, ok := teleportEvents[k]; ok || teleportAdmin[k] {
		return true
	}
	return teleportPreauthEvents[event] || event == "session.data"
}

var (
	reTPCode  = regexp.MustCompile(`^T[A-Z0-9]{3,5}[IWEOS]$`)
	reTPEvent = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
	reTPExit  = regexp.MustCompile(`^-?[0-9]{1,10}$`)
	reTPTime  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,18}Z$`)
	reTPProto = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)
)

// tpObject reads one JSON object member by member. dup reports a repeated member name; ok is false for anything that
// is not one object (trailing data included).
func tpObject(raw []byte) (m map[string]json.RawMessage, dup, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false, false
	}
	m = map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, false, false
		}
		k, isStr := t.(string)
		if !isStr {
			return nil, false, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false, false
		}
		if _, seen := m[k]; seen {
			dup = true
			continue // the first value stands; a strict reader refuses the line anyway
		}
		m[k] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false, false
	}
	return m, dup, true
}

func tpString(m map[string]json.RawMessage, k string) (string, bool) {
	v, ok := m[k]
	if !ok || len(v) == 0 || v[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(v, &s) != nil {
		return "", false
	}
	return s, true
}

// teleportEntry reads a line strictly: one object, valid UTF-8, no repeated member at the top or in `fields`, and
// the four string members. fields is nil for a line that is not an audit event.
func teleportEntry(line string) (top, fields map[string]json.RawMessage, ok bool) {
	if len(line) == 0 || len(line) > TeleportLineCap || !utf8.ValidString(line) {
		return nil, nil, false
	}
	top, dup, ok := tpObject([]byte(line))
	if !ok || dup {
		return nil, nil, false
	}
	for _, k := range []string{"timestamp", "level", "caller", "message"} {
		if _, ok := tpString(top, k); !ok {
			return nil, nil, false
		}
	}
	if msg, _ := tpString(top, "message"); msg == "emitting audit event" {
		f, dup, ok := tpObject(top["fields"])
		if !ok || dup {
			return nil, nil, false
		}
		return top, f, true
	}
	return top, nil, true
}

// TeleportAudit gives an audit line's uid and its fields without cluster_name, for the adapter's copy check (red
// team T7): two lines are copies when their uids are equal and not empty and these bytes are equal.
func TeleportAudit(line string) (uid string, rest []byte, ok bool) {
	_, f, ok := teleportEntry(line)
	if !ok || f == nil {
		return "", nil, false
	}
	uid, _ = tpString(f, "uid")
	delete(f, "cluster_name")
	b, err := json.Marshal(f) // Go sorts map keys: the same members give the same bytes
	if err != nil {
		return "", nil, false
	}
	return uid, b, true
}

// TeleportStarted reports a Teleport start line ("Starting Teleport", with or without "with a config file").
func TeleportStarted(line string) bool {
	top, f, ok := teleportEntry(line)
	if !ok || f != nil {
		return false
	}
	msg, _ := tpString(top, "message")
	return msg == "Starting Teleport" || msg == "Starting Teleport with a config file"
}

// ParseTeleport reads one Teleport JSON log line: its event and facts, or "unparsed" and no facts for a line that is
// not one well-formed object, names no event, or holds a member not in its measured form.
func ParseTeleport(line string) (string, jcss.Obj) {
	top, f, ok := teleportEntry(line)
	if !ok {
		return "unparsed", nil
	}
	msg, _ := tpString(top, "message")
	level, _ := tpString(top, "level")
	r := &tpReader{m: f, f: jcss.Obj{}}
	if f == nil {
		r.m = top
		switch {
		case level == "error" && msg == "Forwarding data via direct-tcpip channel failed":
			r.text("user", "teleport_user", 255)
			r.text("login", "login", 255)
			r.hostPort("src", "", "remote_addr", true)
			return r.done("forward_failed")
		case teleportLost[msg]:
			r.optToken("type", "event_type", reTPEvent)
			r.optToken("code", "code", reTPCode)
			return r.done("audit_lost")
		}
		return "unparsed", nil
	}
	event, _ := tpString(f, "event")
	code, _ := tpString(f, "code")
	k := [2]string{event, code}
	if teleportAdmin[k] {
		r.f["type"], r.f["code"] = event, code
		r.text("name", "name", 255)
		r.text("actor", "user", 255)
		if _, ok := f["user_kind"]; ok { // absent for Teleport's own changes (actor "system", built-in roles)
			r.uint("actor_kind", "user_kind")
		}
		return r.done("admin_change")
	}
	ev, known := teleportEvents[k]
	if !known {
		return "unparsed", nil
	}
	switch ev {
	case "session_start":
		r.session(true)
		r.hostPort("src", "", "addr.remote", true)
		r.token("proto", "proto", reTPProto)
		r.commandArray("command", "initial_command")
	case "session_join":
		r.session(true)
		r.hostPort("src", "", "addr.remote", true)
	case "session_leave":
		r.session(true)
	case "exec":
		r.session(true)
		r.text("command", "command", TeleportLineCap)
		r.token("exit", "exitCode", reTPExit)
	case "session_end":
		r.session(true)
		r.bool("interactive", "interactive")
	case "session_data":
		r.optSID()
		r.uuid("node_id", "server_id")
		r.uint("rx", "rx")
		r.uint("tx", "tx")
	case "forward_local", "forward_remote", "forward_denied":
		r.f["code"] = code
		r.text("user", "user", 255)
		r.text("login", "login", 255)
		r.hostPort("src", "", "addr.remote", true)
		if ev == "forward_remote" {
			r.hostPort("listen_host", "listen_port", "addr", false)
		} else {
			r.hostPort("target_host", "target_port", "addr", false)
		}
		r.bool("success", "success")
		if ev == "forward_denied" && r.f["success"] != false {
			return "unparsed", nil
		}
	case "sftp":
		r.optSID()
		r.text("user", "user", 255)
		r.text("login", "login", 255)
		r.uuid("node_id", "server_id")
		r.uint("action", "action")
		r.text("path", "path", TeleportLineCap)
	case "web_login":
		r.text("user", "user", 255)
		r.token("method", "method", reTPProto)
		r.hostPort("src", "", "addr.remote", true)
		r.bool("success", "success")
		if r.f["success"] != true {
			return "unparsed", nil
		}
		delete(r.f, "success")
	case "cert_issued":
		id, dup, ok := tpObject(f["identity"])
		if !ok || dup {
			return "unparsed", nil
		}
		r.token("cert_type", "cert_type", reTPProto)
		r.m = id
		r.text("user", "user", 255)
		r.token("expires", "expires", reTPTime)
	}
	return r.done(ev)
}

type tpReader struct {
	m   map[string]json.RawMessage
	f   jcss.Obj
	bad bool
}

func (r *tpReader) done(event string) (string, jcss.Obj) {
	if r.bad {
		return "unparsed", nil
	}
	return event, r.f
}

// session reads what a session's events share.
func (r *tpReader) session(node bool) {
	r.uuid("sid", "sid")
	r.text("user", "user", 255)
	r.text("login", "login", 255)
	if node {
		r.text("node", "server_hostname", 255)
		r.uuid("node_id", "server_id")
	}
}

// optSID reads a session id that an scp transfer leaves empty (measured for sftp and session.data): an empty sid is
// no fact, any other value a UUID.
func (r *tpReader) optSID() {
	if s, ok := tpString(r.m, "sid"); ok && s == "" {
		return
	}
	r.uuid("sid", "sid")
}

func (r *tpReader) uuid(fact, member string) {
	if v, ok := tpString(r.m, member); ok && reUUID.MatchString(v) {
		r.f[fact] = v
		return
	}
	r.bad = true
}

// text keeps text as base64 of its UTF-8 bytes (the decoded JSON string), 1 to max bytes, no control characters.
func (r *tpReader) text(fact, member string, max int) {
	v, ok := tpString(r.m, member)
	if !ok || v == "" || len(v) > max || strings.ContainsFunc(v, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		r.bad = true
		return
	}
	r.f[fact] = b64s([]byte(v))
}

func (r *tpReader) token(fact, member string, re *regexp.Regexp) {
	if v, ok := tpString(r.m, member); ok && re.MatchString(v) {
		r.f[fact] = v
		return
	}
	r.bad = true
}

func (r *tpReader) optToken(fact, member string, re *regexp.Regexp) {
	if _, present := r.m[member]; present {
		r.token(fact, member, re)
	}
}

func (r *tpReader) uint(fact, member string) {
	v, ok := r.m[member]
	if ok {
		if u, err := strconv.ParseUint(string(v), 10, 63); err == nil {
			r.f[fact] = int64(u)
			return
		}
	}
	r.bad = true
}

func (r *tpReader) bool(fact, member string) {
	switch string(r.m[member]) {
	case "true":
		r.f[fact] = true
	case "false":
		r.f[fact] = false
	default:
		r.bad = true
	}
}

// commandArray keeps initial_command as the base64 of the JSON array exactly as Teleport wrote it, so element
// boundaries stay ("a b" and "a","b" differ, red team T11) and a fact stays one string. The array holds 1 to 64
// strings without control characters (a shell's is [""]); the written text is at most TeleportLineCap bytes.
func (r *tpReader) commandArray(fact, member string) {
	raw := r.m[member]
	var a []string
	if len(raw) > TeleportLineCap || json.Unmarshal(raw, &a) != nil || len(a) == 0 || len(a) > 64 {
		r.bad = true
		return
	}
	for _, s := range a {
		if strings.ContainsFunc(s, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
			r.bad = true
			return
		}
	}
	r.f[fact] = b64s(raw)
}

// hostPort reads "host:port". addrOnly: the host is an address (IPv4, or bracketed IPv6), kept with its port as
// written in one fact. Otherwise the host is an address or RFC 1123 text, brackets removed around an IPv6 literal
// only, in hostFact, and the port in portFact (red team T9d).
func (r *tpReader) hostPort(hostFact, portFact, member string, addrOnly bool) {
	v, ok := tpString(r.m, member)
	i := strings.LastIndexByte(v, ':')
	if !ok || i <= 0 {
		r.bad = true
		return
	}
	host, port := v[:i], v[i+1:]
	bracketed := strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")
	if bracketed {
		host = host[1 : len(host)-1]
	}
	a, err := netip.ParseAddr(host)
	isAddr := err == nil && a.Zone() == "" && a.String() == host
	switch {
	case bracketed && !(isAddr && a.Is6()), !bracketed && isAddr && a.Is6(), !rePortOnly.MatchString(port):
		r.bad = true
		return
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || (!isAddr && (addrOnly || !reWGHost.MatchString(host))) {
		r.bad = true
		return
	} else if addrOnly {
		r.f[hostFact] = v
		return
	} else {
		r.f[hostFact], r.f[portFact] = host, int64(p)
	}
}

// PreauthTeleport names the class of a line the adapter counts and never seals (section 10.9, Teleport), or ""
// for a line that is sealed. It reads the message and, for an audit line, the event and success, whatever other
// members repeat (red team T16).
func PreauthTeleport(line string) string {
	if len(line) == 0 || len(line) > TeleportLineCap || !utf8.ValidString(line) {
		return ""
	}
	top, _, ok := tpObject([]byte(line))
	if !ok {
		return ""
	}
	msg, _ := tpString(top, "message")
	if c := teleportPreauth[msg]; c != "" {
		return c
	}
	if msg == "emitting audit event" {
		f, dup, ok := tpObject(top["fields"])
		ev, _ := tpString(f, "event")
		if ok && !dup && teleportPreauthEvents[ev] && string(f["success"]) == "false" {
			return "failed"
		}
	}
	return ""
}

// TeleportLevel gives a line's level member ("info", "debug", ...), whatever other members repeat; "" when none.
func TeleportLevel(line string) string {
	if len(line) == 0 || len(line) > TeleportLineCap || !utf8.ValidString(line) {
		return ""
	}
	top, _, ok := tpObject([]byte(line))
	if !ok {
		return ""
	}
	l, _ := tpString(top, "level")
	return l
}

// TeleportPollLine reports the line the debug service writes for each level request ("Log level requested"), which
// repeats its component member; the adapter consumes it (section 10.9, Teleport, red team T6).
func TeleportPollLine(line string) bool {
	if len(line) == 0 || len(line) > TeleportLineCap || !utf8.ValidString(line) {
		return false
	}
	top, _, ok := tpObject([]byte(line))
	if !ok {
		return false
	}
	msg, _ := tpString(top, "message")
	return msg == "Log level requested"
}
