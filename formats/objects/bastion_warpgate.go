package objects

import (
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// Warpgate's part of the bastion log (SPEC-formats 10.9, Warpgate, case V6): one entry of Warpgate's JSON log
// (--log-format json) read into an event and its facts. The reading depends on the entry alone, so a verifier, and
// an opener holding one record, read it again exactly as the adapter did. Which entries are sealed at all (SSH
// connections, pre-authentication counts) is the adapter's part.

// WarpgateLineCap is the longest Warpgate line a leaf holds: the line is base64 in the record, the record base64 again
// in the leaf (at most LeafCap), and an exec command repeats up to the whole line as a fact. A longer entry is sealed
// cut to this length, unparsed, and counted (box run 2026-12-15: a 60000-byte exec stopped the adapter at 49152).
const WarpgateLineCap = 8192

// warpgateSSH is the module whose lines carry an SSH connection's channels.
const warpgateSSH = "warpgate_protocol_ssh::server::session"

// warpgateAdminTypes are the audit types that record a change to who may do what (Warpgate v0.32.0, from its
// events.rs; ResourceChanged1, UserCreated1, CredentialCreated1, AccessRoleGranted1 and TargetRoleAdded1 measured in
// the 2026-12-15 spike). Logins, target sessions, approvals and Kubernetes requests are not changes (red team W3);
// a type not listed here is unparsed.
var warpgateAdminTypes = map[string]bool{
	"AccessRoleExpiryChanged1": true, "AccessRoleGranted1": true, "AccessRoleRevoked1": true,
	"AdminRoleGranted1": true, "AdminRoleRevoked1": true, "CredentialCreated1": true, "CredentialDeleted1": true,
	"CredentialUpdated1": true, "ProviderResourceReleased1": true, "ProviderSynced1": true,
	"ResourceChanged1": true, "TargetRoleAdded1": true, "TargetRoleRemoved1": true, "TicketCreated1": true,
	"TicketDeleted1": true, "UnmanagedResourcesExported1": true, "UserCreated1": true, "UserDeleted1": true,
	"UserLdapLinkChanged1": true,
}

// WarpgateMeasuredType reports whether an audit _type is one the reader knows: an event of its own or an
// admin_change. Any other _type is counted in a verdict (unmeasured_type).
func WarpgateMeasuredType(t string) bool {
	return warpgateAdminTypes[t] || t == "UserAuthenticated1" || t == "TargetSessionStarted1" ||
		t == "TargetSessionEnded1"
}

var (
	reUUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reWGHost   = regexp.MustCompile(`^(?:` + reHost + `)$`)
	reProtocol = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,15}$`)
	rePortOnly = regexp.MustCompile(`^(?:` + rePort + `)$`)
)

// warpgateEntry reads one entry: exactly one JSON object, valid UTF-8, no repeated member name (Warpgate writes
// `target` twice when a span carries a field of that name, red team W6), and string members timestamp, level,
// target and message. Members whose value is not a string are kept out; a fact read from one is then absent.
func warpgateEntry(line string) (map[string]string, bool) {
	if len(line) == 0 || len(line) > WarpgateLineCap || !utf8.ValidString(line) {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(line))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	seen := map[string]bool{}
	out := map[string]string{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, false
		}
		k, ok := t.(string)
		if !ok || seen[k] {
			return nil, false
		}
		seen[k] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		if len(raw) > 0 && raw[0] == '"' {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, false
			}
			out[k] = s
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false // anything after the object
	}
	for _, k := range []string{"timestamp", "level", "target", "message"} {
		if _, ok := out[k]; !ok {
			return nil, false
		}
	}
	return out, true
}

// WarpgateIs reports whether line is a well-formed Warpgate entry of the given module target and message.
func WarpgateIs(line, target, message string) bool {
	m, ok := warpgateEntry(line)
	return ok && m["target"] == target && m["message"] == message
}

// ParseWarpgate reads one Warpgate JSON log entry. It returns the event and its facts, or "unparsed" and no facts
// for an entry that is not one well-formed object, names no event, or holds a member not in its measured form.
func ParseWarpgate(line string) (string, jcss.Obj) {
	m, ok := warpgateEntry(line)
	if !ok {
		return "unparsed", nil
	}
	r := &wgReader{m: m, f: jcss.Obj{}}
	var event string
	switch target, msg := m["target"], m["message"]; {
	case target == "audit":
		switch t := m["_type"]; {
		case t == "UserAuthenticated1":
			event = "login"
			r.uuid("session", "session")
			r.text("user", "username", 255)
			r.uuid("user_id", "user_id")
			r.text("credential", "credentials", 255)
			r.addr("src", "client_ip")
		case t == "TargetSessionStarted1":
			event = "target_start"
			r.session()
			r.addr("src", "client_ip")
		case t == "TargetSessionEnded1":
			event = "target_end"
			r.session()
			if p, ok := m["protocol"]; ok && reProtocol.MatchString(p) {
				r.f["protocol"] = p
			} else {
				r.bad = true
			}
		case warpgateAdminTypes[t]:
			event = "admin_change"
			r.f["type"] = t
		default:
			return "unparsed", nil
		}
	case target == warpgateSSH && m["level"] == "info" && msg == "Exec command":
		event = "exec"
		r.uuid("session", "session")
		r.uuid("channel", "channel")
		r.text("command", "command", WarpgateLineCap)
	case target == warpgateSSH && m["level"] == "info" && msg == "Opening shell":
		event = "shell"
		r.uuid("session", "session")
		r.uuid("channel", "channel_id")
	case target == warpgateSSH && m["level"] == "info" && msg == "Remote port forwarding requested":
		event = "remote_forward"
		r.uuid("session", "session")
		r.host("listen_host", m["address"])
		r.port("listen_port", m["port"])
	case target == warpgateSSH && m["level"] == "info" && strings.HasPrefix(msg, "Opening direct TCP/IP channel from "):
		event = "forward_request"
		r.uuid("session", "session")
		r.port("channel", m["channel"])
		r.forward(strings.TrimPrefix(msg, "Opening direct TCP/IP channel from "))
	case target == warpgateSSH && m["level"] == "warn" && strings.HasPrefix(msg, "Target ") &&
		strings.Contains(msg, " not authorized for user "):
		event = "target_refused"
		r.uuid("session", "session")
	default:
		return "unparsed", nil
	}
	if r.bad {
		return "unparsed", nil
	}
	return event, r.f
}

type wgReader struct {
	m   map[string]string
	f   jcss.Obj
	bad bool
}

// session reads the facts a target session's start and end share.
func (r *wgReader) session() {
	r.uuid("session", "session")
	r.uuid("session_id", "session_id")
	r.text("target", "target_name", 255)
	r.uuid("target_id", "target_id")
	r.text("user", "username", 255)
	r.uuid("user_id", "user_id")
}

func (r *wgReader) uuid(fact, member string) {
	if v, ok := r.m[member]; ok && reUUID.MatchString(v) {
		r.f[fact] = v
		return
	}
	r.bad = true
}

// text keeps client- or admin-chosen text as base64 of its bytes, 1 to max bytes, no control characters.
func (r *wgReader) text(fact, member string, max int) {
	v, ok := r.m[member]
	if !ok || v == "" || len(v) > max || strings.ContainsFunc(v, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		r.bad = true
		return
	}
	r.f[fact] = b64s([]byte(v))
}

// addr keeps an address in the form Go prints it, which is the form Warpgate prints (Rust's IpAddr Display).
func (r *wgReader) addr(fact, member string) {
	v, ok := r.m[member]
	if a, err := netip.ParseAddr(v); ok && err == nil && a.Zone() == "" && a.String() == v {
		r.f[fact] = v
		return
	}
	r.bad = true
}

func (r *wgReader) host(fact, v string) {
	if reWGHost.MatchString(v) {
		r.f[fact] = v
		return
	}
	r.bad = true
}

func (r *wgReader) port(fact, v string) {
	if rePortOnly.MatchString(v) {
		if u, err := strconv.ParseUint(v, 10, 16); err == nil {
			r.f[fact] = int64(u)
			return
		}
	}
	r.bad = true
}

// forward reads "<orig>:<port> to <host>:<port>", both sides chosen by the client (red team W7): the originator a
// strict address, the host a host name or address, neither with a space, so " to " separates them once; each side
// splits at its last colon.
func (r *wgReader) forward(s string) {
	orig, dest, ok := strings.Cut(s, " to ")
	if !ok || strings.Contains(dest, " to ") || strings.Contains(orig, " ") || strings.Contains(dest, " ") {
		r.bad = true
		return
	}
	split := func(side string) (string, string, bool) {
		i := strings.LastIndexByte(side, ':')
		if i <= 0 {
			return "", "", false
		}
		return side[:i], side[i+1:], true
	}
	oa, op, ok1 := split(orig)
	th, tp, ok2 := split(dest)
	if !ok1 || !ok2 {
		r.bad = true
		return
	}
	if a, err := netip.ParseAddr(oa); err != nil || a.Zone() != "" || a.String() != oa {
		r.bad = true
		return
	}
	r.f["orig_addr"] = oa
	r.port("orig_port", op)
	r.host("target_host", th)
	r.port("target_port", tp)
}

// PreauthWarpgate names the class of a line the adapter counts and never seals (section 10.9, Warpgate), given
// whether the line's SSH connection is authenticated yet; "" for a line that is sealed. Only these exact forms
// count. authenticated reports whether a session has had its UserAuthenticated1 line.
func PreauthWarpgate(line string, authenticated func(session string) bool) string {
	m, ok := warpgateEntry(line)
	if !ok {
		return ""
	}
	target, msg, session := m["target"], m["message"], m["session"]
	switch {
	case target == warpgateSSH && session != "" && !authenticated(session) &&
		(strings.HasPrefix(msg, "Client offers public key auth as ") || strings.HasPrefix(msg, "Public key auth as ")):
		return "other"
	case target == "warpgate_core::login_protection::service" && msg == "Recorded failed login attempt":
		if m["protocol"] == "SSH" {
			return "failed"
		}
		return "other"
	case target == "audit" && m["_type"] == "UserAuthenticationFailed1":
		return "failed"
	case target == "warpgate_protocol_ssh::server" && msg == "Session failed" && session == "":
		return "closed"
	case target == warpgateSSH && msg == "Closed session" && session == "":
		return "closed"
	case target == "warpgate_common_http::logging" && (session == "" || !authenticated(session)):
		return "other"
	}
	return ""
}
