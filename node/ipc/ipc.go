// Package ipc is the message layer between the node's monitor and its workers and filters (SPEC-node-split.md
// section 4): typed messages, a strict decoder and an encoder that agrees with it byte for byte. Every message is
// one JCS-S object with member `op`; the schema is closed (an unknown or missing member is refused) and every member
// has a limit. Anything Decode refuses is a violation in the sense of section 4.1: the monitor counts it and kills
// the worker. The transport (SEQPACKET, descriptor passing) and the state rules of section 4.6 are elsewhere: the
// state rules in guard.go, the transport in the node.
package ipc

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
)

// MaxMsg is the datagram cap of section 4.1.
const MaxMsg = 36864

// Role is who sends a message.
type Role uint8

// The three roles of section 1.
const (
	Monitor Role = iota + 1
	Worker
	Filter
)

func (r Role) String() string {
	switch r {
	case Monitor:
		return "monitor"
	case Worker:
		return "worker"
	case Filter:
		return "filter"
	}
	return "unknown"
}

// ErrViolation is wrapped by every refusal of Decode and of the guard's Recv.
var ErrViolation = errors.New("ipc_violation")

func violation(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrViolation, fmt.Sprintf(format, a...))
}

// Msg is one message. Op is its `op` member.
type Msg interface{ Op() string }

// Limits of section 4 and of the records the members end up in (SPEC-formats 10.3).
const (
	maxBuild      = 128
	maxHostKeys   = 4
	maxHostKey    = 4096 // public key blob: ML-DSA-44 is 1312 bytes, with room for a hybrid
	maxAlgs       = 8
	maxAlgName    = 64
	maxAuthTries  = 16
	maxHandshake  = 600000 // ms
	maxIdle       = 2592000
	hashLen       = 32
	maxSig        = 8192
	maxUserRaw    = 1024 // the monitor refuses a user name over 64 bytes (field_invalid), as one process does
	maxCert       = 16384
	maxUserSig    = 256
	maxClientVer  = 255 // RFC 4253 4.2; the record keeps it only when it is at most 64 bytes
	maxHop        = 1024
	maxReq        = 1024
	maxPre        = 256
	maxCh         = 1<<32 - 1
	maxOpenN      = 3
	timeMin       = 1700000000 // SPEC-formats 1.1: the range of `time`
	timeMax       = 4102444800
	maxOpensInFly = 4
)

// The messages of section 4. Byte members hold decoded bytes; the wire carries them as canonical padded base64.
type (
	Hello  struct{ Build string }
	Config struct {
		HostKeys      [][]byte
		Kex, AuthAlgs []string
		AuthTries     uint64
		HandshakeMS   uint64
		IdleS         uint64
		ExpectHop     bool // the monitor sent a hop nonce: the client's first bytes may be a hop frame (H16)
	}
	KexSign struct {
		Alg string
		H   []byte
	}
	Sig        struct{ Sig []byte }
	SigRefused struct{}
	Auth       struct {
		UserRaw, Cert, UserSig, ClientVersion []byte
		Alg, Kex                              string
		Hop                                   []byte // optional
	}
	AuthOK      struct{ Until uint64 }
	AuthRefused struct{}
	Open        struct {
		N   uint64
		Req []byte // the direct-tcpip request data as the client sent it (RFC 4254 7.2), parsed by the monitor
	}
	Opened struct {
		N, Ch uint64
		Pre   []byte // optional
	}
	OpenRefused struct{ N uint64 }
	Close       struct {
		Ch  uint64
		Why string
	}
	End       struct{ Ch uint64 }
	Violation struct{ Ch uint64 }
)

func (Hello) Op() string       { return "hello" }
func (Config) Op() string      { return "config" }
func (KexSign) Op() string     { return "kex_sign" }
func (Sig) Op() string         { return "sig" }
func (SigRefused) Op() string  { return "sig_refused" }
func (Auth) Op() string        { return "auth" }
func (AuthOK) Op() string      { return "auth_ok" }
func (AuthRefused) Op() string { return "auth_refused" }
func (Open) Op() string        { return "open" }
func (Opened) Op() string      { return "opened" }
func (OpenRefused) Op() string { return "open_refused" }
func (Close) Op() string       { return "close" }
func (End) Op() string         { return "end" }
func (Violation) Op() string   { return "violation" }

// senders says which role may send each op (section 4.1).
var senders = map[string]Role{
	"hello":  0, // worker or filter: checked in Decode
	"config": Monitor, "sig": Monitor, "sig_refused": Monitor, "auth_ok": Monitor, "auth_refused": Monitor,
	"opened": Monitor, "open_refused": Monitor, "end": Monitor,
	"kex_sign": Worker, "auth": Worker, "open": Worker, "close": Worker,
	"violation": Filter,
}

// IsRequest says whether an op is a request (answered exactly once) rather than a notice (section 4.1).
func IsRequest(op string) bool {
	switch op {
	case "hello", "kex_sign", "auth", "open":
		return true
	}
	return false
}

var closeWhy = map[string]bool{"client": true, "target": true, "idle": true}

// member kinds of the closed schema
type kind uint8

const (
	kStr kind = iota + 1
	kB64
	kUint
	kStrList
	kB64List
	kBool
)

type field struct {
	name     string
	k        kind
	min, max uint64 // kStr, kB64: byte length; kUint: value; lists: element limit in elem, count in max
	elem     uint64
	optional bool
}

var schema = map[string][]field{
	"hello": {{name: "build", k: kStr, min: 1, max: maxBuild}},
	"config": {
		{name: "auth_algs", k: kStrList, min: 0, max: maxAlgs, elem: maxAlgName},
		{name: "auth_tries", k: kUint, min: 0, max: maxAuthTries},
		{name: "expect_hop", k: kBool},
		{name: "handshake_ms", k: kUint, min: 0, max: maxHandshake},
		{name: "host_keys", k: kB64List, min: 0, max: maxHostKeys, elem: maxHostKey},
		{name: "idle_s", k: kUint, min: 0, max: maxIdle},
		{name: "kex", k: kStrList, min: 0, max: maxAlgs, elem: maxAlgName},
	},
	"kex_sign":     {{name: "alg", k: kStr, min: 1, max: maxAlgName}, {name: "h", k: kB64, min: hashLen, max: hashLen}},
	"sig":          {{name: "sig", k: kB64, min: 1, max: maxSig}},
	"sig_refused":  {},
	"auth_ok":      {{name: "until", k: kUint, min: timeMin, max: timeMax}},
	"auth_refused": {},
	"auth": {
		{name: "alg", k: kStr, min: 1, max: maxAlgName},
		{name: "cert", k: kB64, min: 1, max: maxCert},
		{name: "client_version", k: kB64, min: 0, max: maxClientVer},
		{name: "hop", k: kB64, min: 1, max: maxHop, optional: true},
		{name: "kex", k: kStr, min: 1, max: maxAlgName},
		{name: "user_raw", k: kB64, min: 0, max: maxUserRaw},
		{name: "user_sig", k: kB64, min: 1, max: maxUserSig},
	},
	"open": {
		{name: "n", k: kUint, min: 0, max: maxOpenN},
		{name: "req", k: kB64, min: 1, max: maxReq},
	},
	"opened": {
		{name: "ch", k: kUint, min: 0, max: maxCh},
		{name: "n", k: kUint, min: 0, max: maxOpenN},
		{name: "pre", k: kB64, min: 1, max: maxPre, optional: true},
	},
	"open_refused": {{name: "n", k: kUint, min: 0, max: maxOpenN}},
	"close":        {{name: "ch", k: kUint, min: 0, max: maxCh}, {name: "why", k: kStr, min: 1, max: 8}},
	"end":          {{name: "ch", k: kUint, min: 0, max: maxCh}},
	"violation":    {{name: "ch", k: kUint, min: 0, max: maxCh}},
}

// decoded member values, by name
type vals map[string]any

// Decode parses one datagram sent by from. It refuses (with an error wrapping ErrViolation) anything that is not
// canonical JCS-S, not an object with a known `op` that from may send, or has a member that is unknown, missing,
// of the wrong type or out of its limits.
func Decode(data []byte, from Role) (Msg, error) {
	if len(data) > MaxMsg {
		return nil, violation("message of %d bytes over %d", len(data), MaxMsg)
	}
	v, err := jcss.Parse(data, jcss.Options{MaxBytes: MaxMsg})
	if err != nil {
		return nil, violation("not canonical JCS-S: %v", err)
	}
	opv, ok := v.Get("op")
	if !ok || opv.Kind != jcss.String {
		return nil, violation("no op")
	}
	op := opv.Str
	fields, ok := schema[op]
	if !ok {
		return nil, violation("unknown op")
	}
	if want := senders[op]; want != 0 && want != from || want == 0 && from != Worker && from != Filter {
		return nil, violation("%s may not send %s", from, op)
	}
	byName := map[string]field{}
	for _, f := range fields {
		byName[f.name] = f
	}
	got := vals{}
	for i := range v.Obj {
		m := &v.Obj[i]
		if m.Name == "op" {
			continue
		}
		f, ok := byName[m.Name]
		if !ok {
			return nil, violation("%s: unknown member %q", op, m.Name)
		}
		x, err := decodeField(f, &m.Val)
		if err != nil {
			return nil, violation("%s.%s: %v", op, f.name, err)
		}
		got[f.name] = x
	}
	for _, f := range fields {
		if _, ok := got[f.name]; !ok && !f.optional {
			return nil, violation("%s: missing %s", op, f.name)
		}
	}
	return build(op, got)
}

func decodeField(f field, v *jcss.Value) (any, error) {
	switch f.k {
	case kStr:
		if v.Kind != jcss.String {
			return nil, errors.New("not a string")
		}
		if n := uint64(len(v.Str)); n < f.min || n > f.max {
			return nil, fmt.Errorf("length %d outside %d to %d", n, f.min, f.max)
		}
		return v.Str, nil
	case kB64:
		if v.Kind != jcss.String {
			return nil, errors.New("not a string")
		}
		b, err := jcss.DecodeB64(v.Str, int(f.max))
		if err != nil {
			return nil, err
		}
		if uint64(len(b)) < f.min {
			return nil, fmt.Errorf("%d bytes, at least %d", len(b), f.min)
		}
		return b, nil
	case kUint:
		if v.Kind != jcss.Number {
			return nil, errors.New("not a number")
		}
		if v.Num < f.min || v.Num > f.max {
			return nil, fmt.Errorf("%d outside %d to %d", v.Num, f.min, f.max)
		}
		return v.Num, nil
	case kBool:
		if v.Kind != jcss.Bool {
			return nil, errors.New("not a boolean")
		}
		return v.Bool, nil
	case kStrList, kB64List:
		if v.Kind != jcss.Array {
			return nil, errors.New("not an array")
		}
		if uint64(len(v.Arr)) > f.max {
			return nil, fmt.Errorf("%d elements, at most %d", len(v.Arr), f.max)
		}
		if f.k == kStrList {
			out := make([]string, 0, len(v.Arr))
			for i := range v.Arr {
				x, err := decodeField(field{k: kStr, min: 1, max: f.elem}, &v.Arr[i])
				if err != nil {
					return nil, fmt.Errorf("element %d: %v", i, err)
				}
				out = append(out, x.(string))
			}
			return out, nil
		}
		out := make([][]byte, 0, len(v.Arr))
		for i := range v.Arr {
			x, err := decodeField(field{k: kB64, min: 1, max: f.elem}, &v.Arr[i])
			if err != nil {
				return nil, fmt.Errorf("element %d: %v", i, err)
			}
			out = append(out, x.([]byte))
		}
		return out, nil
	}
	return nil, errors.New("unknown member kind")
}

func optBytes(g vals, name string) []byte {
	if b, ok := g[name]; ok {
		return b.([]byte)
	}
	return nil
}

// build turns checked member values into the typed message, with the rules that span members or are enums.
func build(op string, g vals) (Msg, error) {
	switch op {
	case "hello":
		return Hello{Build: g["build"].(string)}, nil
	case "config":
		return Config{HostKeys: g["host_keys"].([][]byte), Kex: g["kex"].([]string), AuthAlgs: g["auth_algs"].([]string),
			AuthTries: g["auth_tries"].(uint64), HandshakeMS: g["handshake_ms"].(uint64), IdleS: g["idle_s"].(uint64),
			ExpectHop: g["expect_hop"].(bool)}, nil
	case "kex_sign":
		return KexSign{Alg: g["alg"].(string), H: g["h"].([]byte)}, nil
	case "sig":
		return Sig{Sig: g["sig"].([]byte)}, nil
	case "sig_refused":
		return SigRefused{}, nil
	case "auth":
		return Auth{UserRaw: g["user_raw"].([]byte), Alg: g["alg"].(string), Cert: g["cert"].([]byte),
			UserSig: g["user_sig"].([]byte), ClientVersion: g["client_version"].([]byte), Kex: g["kex"].(string),
			Hop: optBytes(g, "hop")}, nil
	case "auth_ok":
		return AuthOK{Until: g["until"].(uint64)}, nil
	case "auth_refused":
		return AuthRefused{}, nil
	case "open":
		return Open{N: g["n"].(uint64), Req: g["req"].([]byte)}, nil
	case "opened":
		return Opened{N: g["n"].(uint64), Ch: g["ch"].(uint64), Pre: optBytes(g, "pre")}, nil
	case "open_refused":
		return OpenRefused{N: g["n"].(uint64)}, nil
	case "close":
		why := g["why"].(string)
		if !closeWhy[why] {
			return nil, violation("close.why: %q is not client, target or idle", why)
		}
		return Close{Ch: g["ch"].(uint64), Why: why}, nil
	case "end":
		return End{Ch: g["ch"].(uint64)}, nil
	case "violation":
		return Violation{Ch: g["ch"].(uint64)}, nil
	}
	return nil, violation("unknown op")
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func b64s(bs [][]byte) []string {
	out := make([]string, 0, len(bs))
	for _, b := range bs {
		out = append(out, b64(b))
	}
	return out
}

func strs(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Encode writes m as the datagram role from sends. The result is checked by decoding it again, so Encode never
// produces a message the other side would refuse: a value out of its limits is an error here.
func Encode(m Msg, from Role) ([]byte, error) {
	o := jcss.Obj{"op": m.Op()}
	switch t := m.(type) {
	case Hello:
		o["build"] = t.Build
	case Config:
		o["host_keys"], o["kex"], o["auth_algs"] = b64s(t.HostKeys), strs(t.Kex), strs(t.AuthAlgs)
		o["auth_tries"], o["handshake_ms"], o["idle_s"], o["expect_hop"] = t.AuthTries, t.HandshakeMS, t.IdleS, t.ExpectHop
	case KexSign:
		o["alg"], o["h"] = t.Alg, b64(t.H)
	case Sig:
		o["sig"] = b64(t.Sig)
	case SigRefused, AuthRefused:
	case Auth:
		o["user_raw"], o["alg"], o["cert"], o["user_sig"] = b64(t.UserRaw), t.Alg, b64(t.Cert), b64(t.UserSig)
		o["client_version"], o["kex"] = b64(t.ClientVersion), t.Kex
		if t.Hop != nil {
			o["hop"] = b64(t.Hop)
		}
	case AuthOK:
		o["until"] = t.Until
	case Open:
		o["n"], o["req"] = t.N, b64(t.Req)
	case Opened:
		o["n"], o["ch"] = t.N, t.Ch
		if t.Pre != nil {
			o["pre"] = b64(t.Pre)
		}
	case OpenRefused:
		o["n"] = t.N
	case Close:
		o["ch"], o["why"] = t.Ch, t.Why
	case End:
		o["ch"] = t.Ch
	case Violation:
		o["ch"] = t.Ch
	default:
		return nil, fmt.Errorf("ipc: cannot encode %T", m)
	}
	b, err := jcss.Encode(o)
	if err != nil {
		return nil, fmt.Errorf("ipc: %s: %w", m.Op(), err)
	}
	if _, err := Decode(b, from); err != nil {
		return nil, fmt.Errorf("ipc: %s would be refused: %w", m.Op(), err)
	}
	return b, nil
}
