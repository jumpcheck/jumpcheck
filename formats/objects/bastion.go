package objects

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// The bastion log of SPEC-formats section 10.9 (J13): an existing bastion's own log lines, sealed by an adapter on
// its host. This file holds the OpenSSH line grammar, which the adapter uses to label a line and the verifier uses to
// read it again, and the per-record checks.

// BastionID reports whether s is a bastion adapter's id, which is also its log id: `bst-` and the rest of an id.
func BastionID(s string) bool { return reID.MatchString(s) && strings.HasPrefix(s, "bst-") }

// BastionLineCap is sshd's cut: a message of this length may have lost its end (red team R3, spike 2).
const BastionLineCap = 500

// bastionLevels orders the levels; an event needs at least its own.
var bastionLevels = map[string]int{"verbose": 1, "debug1": 2}

// bastionEventLevel is the lowest level at which sshd writes each event (section 10.9).
var bastionEventLevel = map[string]string{"login": "verbose", "child": "verbose", "forward_refused": "verbose",
	"forward_request": "debug1", "forward_ok": "debug1", "transferred": "verbose", "close": "verbose",
	"unparsed": "verbose"}

// A pattern part: a literal, a strict token (named or not), or free text up to the next literal.
type part struct {
	lit  string
	name string
	re   *regexp.Regexp // strict token, anchored at the start
	free bool
	b64  bool // the fact is kept as base64 of the raw bytes (user names, certificate ids)
	num  bool // the fact is an unsigned integer
}

func lit(s string) part { return part{lit: s} }

func tok(name, re string, num bool) part {
	return part{name: name, re: regexp.MustCompile(`^(?:` + re + `)`), num: num}
}

func free(name string) part { return part{name: name, free: true, b64: true} }

const (
	reAddr = `[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]*`
	reHost = `[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|` + reAddr
	rePort = `0|[1-9][0-9]{0,4}`
	reDec  = `0|[1-9][0-9]{0,19}`
	reFP   = `SHA256:[A-Za-z0-9+/]{43}`
	reType = `[A-Z0-9][A-Z0-9-]{0,31}`
)

type bastionPattern struct {
	event string
	parts []part
}

// opensshPatterns are the events of section 10.9, every optional form written out as its own alternative.
var opensshPatterns = func() []bastionPattern {
	src := []part{tok("src", reAddr, false), lit(" port "), tok("src_port", rePort, true)}
	cat := func(ps ...[]part) []part {
		var out []part
		for _, p := range ps {
			out = append(out, p...)
		}
		return out
	}
	login := cat([]part{lit("Accepted "), tok("method", `[a-z][a-z0-9-]{0,31}`, false), lit(" for "), free("user"),
		lit(" from ")}, src, []part{lit(" ssh2")})
	key := []part{lit(": "), tok("", reType, false), lit(" "), tok("key_fp", reFP, false)}
	cert := []part{lit(" ID "), free("cert_id"), lit(" (serial "), tok("serial", reDec, true), lit(") CA "),
		tok("", reType, false), lit(" "), tok("ca_fp", reFP, false)}
	target := []part{tok("target_host", reHost, false), lit(" port "), tok("target_port", rePort, true)}
	return []bastionPattern{
		{"login", login},
		{"login", cat(login, key)},
		{"login", cat(login, key, cert)},
		{"child", []part{lit("User child is on pid "), tok("child", reDec, true)}},
		{"forward_refused", cat([]part{lit("Received request from ")}, src, []part{lit(" to connect to host ")},
			target, []part{lit(", but the request was denied.")})},
		{"forward_request", cat([]part{lit("debug1: server_request_direct_tcpip: originator "),
			tok("", reAddr, false), lit(" port "), tok("", rePort, false), lit(", target ")}, target)},
		{"forward_ok", cat([]part{lit("debug1: channel "), tok("channel", reDec, true), lit(": connected to ")},
			target)},
		{"transferred", []part{lit("Transferred: sent "), tok("sent", reDec, true), lit(", received "),
			tok("received", reDec, true), lit(" bytes")}},
		{"close", cat([]part{lit("Connection closed by ")}, src)},
		{"close", cat([]part{lit("Disconnected from user "), free("user"), lit(" ")}, src)},
		{"close", cat([]part{lit("Closing connection to ")}, src)},
	}
}()

// ParseOpenSSH reads one sshd message. It returns the event and its facts when exactly one pattern reads the line
// in exactly one way; otherwise "unparsed" and no facts (section 10.9: ambiguous, unknown or cut lines).
func ParseOpenSSH(line string) (string, jcss.Obj) {
	if len(line) >= BastionLineCap || strings.ContainsFunc(line, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "unparsed", nil
	}
	var event string
	var facts jcss.Obj
	n := 0
	for _, p := range opensshPatterns {
		matchParts(line, p.parts, jcss.Obj{}, func(f jcss.Obj) {
			n++
			event, facts = p.event, f
		})
		if n > 1 {
			return "unparsed", nil
		}
	}
	if n != 1 {
		return "unparsed", nil
	}
	return event, facts
}

// matchParts calls found for every complete reading of s by ps: free text may end at any place where the next
// literal follows, so every reading is tried and counted.
func matchParts(s string, ps []part, got jcss.Obj, found func(jcss.Obj)) {
	if len(ps) == 0 {
		if s == "" {
			found(copyObj(got))
		}
		return
	}
	p := ps[0]
	switch {
	case p.lit != "":
		if rest, ok := strings.CutPrefix(s, p.lit); ok {
			matchParts(rest, ps[1:], got, found)
		}
	case p.free:
		if len(ps) < 2 || ps[1].lit == "" {
			return // free text is always followed by a literal
		}
		for i := 1; i <= len(s); i++ {
			if strings.HasPrefix(s[i:], ps[1].lit) {
				got[p.name] = b64s([]byte(s[:i]))
				matchParts(s[i:], ps[1:], got, found)
				delete(got, p.name)
			}
		}
	default:
		for _, m := range tokenMatches(p.re, s) {
			if p.name != "" {
				if p.num {
					u, err := strconv.ParseUint(m, 10, 64)
					if err != nil || u > jcss.MaxInt || (strings.HasSuffix(p.name, "port") && u > 65535) {
						continue
					}
					got[p.name] = int64(u)
				} else {
					got[p.name] = m
				}
			}
			matchParts(s[len(m):], ps[1:], got, found)
			if p.name != "" {
				delete(got, p.name)
			}
		}
	}
}

// tokenMatches lists every prefix of s the strict token accepts, longest first, so that a token followed by a
// literal it could also contain is still read every way.
func tokenMatches(re *regexp.Regexp, s string) []string {
	var out []string
	for i := len(s); i > 0; i-- {
		if loc := re.FindStringIndex(s[:i]); loc != nil && loc[1] == i {
			out = append(out, s[:i])
		}
	}
	return out
}

func copyObj(o jcss.Obj) jcss.Obj {
	c := make(jcss.Obj, len(o))
	for k, v := range o {
		c[k] = v
	}
	return c
}

// PreauthOpenSSH names the class of a pre-authentication line, which the adapter counts and never seals (O6, R11);
// "" for any other line. Only these exact forms count, so anything else is sealed.
func PreauthOpenSSH(line string) string {
	switch {
	case strings.HasSuffix(line, " [preauth]"):
		return "closed"
	case strings.HasPrefix(line, "Invalid user "):
		return "invalid_user"
	case strings.HasPrefix(line, "Failed "):
		return "failed"
	case strings.HasPrefix(line, "Postponed "), strings.HasPrefix(line, "Accepted certificate ID "),
		strings.HasPrefix(line, "Connection from "), strings.HasPrefix(line, "error: kex_exchange_identification: "),
		strings.HasPrefix(line, "kex_exchange_identification: "),
		// OpenSSH 9.8 and later: PerSourcePenalties refusing a flooding source (box run 2026-12-13)
		strings.HasPrefix(line, "drop connection #"), strings.HasPrefix(line, "srclimit_penalise: "):
		return "other"
	}
	return ""
}

// bastionLine is the verifier's reading of a bastion_line record (section 10.9): the line read again must give
// exactly the stored event and facts, the event must be written at the record's level, and (boot, seq) must rise.
func (st *LeafState) bastionLine(v *jcss.Value, log string) error {
	lg := st.log(log)
	if !lg.bastionConfig && !st.alone {
		return reason.New(reason.LeafInvalid) // a line before the first bastion_config of its log
	}
	line := string(b64(v, "line"))
	source, level := str(v, "source"), str(v, "level")
	if lg.bastionSource != "" && source != lg.bastionSource {
		return reason.New(reason.LeafInvalid) // a line of another bastion kind than its log's configuration
	}
	var event string
	var facts jcss.Obj
	switch source {
	case "warpgate": // Warpgate's JSON log: level info only; the OpenSSH level order does not apply (W15)
		if level != "info" {
			return reason.New(reason.LeafInvalid)
		}
		event, facts = ParseWarpgate(line)
	case "teleport": // Teleport's JSON process log: level info only (section 10.9, Teleport)
		if level != "info" {
			return reason.New(reason.LeafInvalid)
		}
		event, facts = ParseTeleport(line)
	default:
		if level == "info" || len(line) > 1024 {
			return reason.New(reason.LeafInvalid)
		}
		event, facts = ParseOpenSSH(line)
		if bastionLevels[bastionEventLevel[event]] > bastionLevels[level] {
			return reason.New(reason.LeafInvalid)
		}
	}
	if str(v, "event") != event {
		return reason.New(reason.LeafInvalid)
	}
	fv, _ := v.Get("facts")
	want, err := jcss.Encode(facts)
	if facts == nil {
		want, err = jcss.Encode(jcss.Obj{})
	}
	if err != nil {
		return reason.New(reason.LeafInvalid)
	}
	gotB, err := jcss.Encode(fv.Any())
	if err != nil || string(gotB) != string(want) {
		return reason.New(reason.LeafInvalid)
	}
	boot, seq := str(v, "boot"), num(v, "seq")
	if boot == lg.bastionBoot && seq <= lg.bastionSeq && !st.alone {
		return reason.New(reason.LeafInvalid)
	}
	lg.bastionBoot, lg.bastionSeq = boot, seq
	return nil
}
