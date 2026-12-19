// Package objects verifies the signed JCS-S objects of SPEC-formats.md (draft 4) in the fixed order of section 1.4.
// This file holds the member types of sections 1.5, 2 and 3.1; each checker returns one reason code, checking
// type first, then size limits, then grammar (step 7).
package objects

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/formats/sshsig"
)

// Time range of section 1.5.
const (
	TimeMin = 1700000000
	TimeMax = 4102444800
)

var (
	reFleetID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reID      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$`)
	reDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	rePrinc   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reLabel   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reHex8    = regexp.MustCompile(`^[0-9a-f]{8}$`)
	reserved  = map[string]bool{"ctl": true, "client": true, "target": true, "entry": true, "peer": true, "node": true,
		"front": true, "link": true} // front (HD5), link (RTp): draft 7
)

func invalid() error { return reason.New(reason.FieldInvalid) }
func tooBig() error  { return reason.New(reason.SizeExceeded) }

// checker validates one member value.
type checker func(v *jcss.Value) error

func uintIn(min, max uint64) checker {
	return func(v *jcss.Value) error {
		if v.Kind != jcss.Number || v.Num < min || v.Num > max {
			return invalid()
		}
		return nil
	}
}

func timeV() checker   { return uintIn(TimeMin, TimeMax) }
func serialV() checker { return uintIn(1, jcss.MaxInt) }

func boolV(v *jcss.Value) error {
	if v.Kind != jcss.Bool {
		return invalid()
	}
	return nil
}

// strV checks a string: type, then its character cap, then the grammar.
func strV(max int, ok func(string) bool) checker {
	return func(v *jcss.Value) error {
		if v.Kind != jcss.String {
			return invalid()
		}
		if len(v.Str) > max {
			return tooBig()
		}
		if ok != nil && !ok(v.Str) {
			return invalid()
		}
		return nil
	}
}

// Grammar-limited strings have the default cap of section 1.6; a longer value breaks the grammar (field_invalid).
func digestV() checker  { return strV(jcss.DefaultStr, reDigest.MatchString) }
func fleetIDV() checker { return strV(jcss.DefaultStr, reFleetID.MatchString) }
func idV() checker {
	return strV(jcss.DefaultStr, func(s string) bool { return reID.MatchString(s) && !reserved[s] && !OpenerID(s) && !BastionID(s) })
}

// OpenerID reports whether s is an opener's id, which is also its log id: `opn`, or `opn-` and the rest of an id
// (sections 2 and 4.1). No other id may take that form.
func OpenerID(s string) bool {
	return reID.MatchString(s) && (s == "opn" || strings.HasPrefix(s, "opn-"))
}

// logIDV is a log member: a node log, `ctl`, an opener's log or a bastion log.
func logIDV(v *jcss.Value) error {
	if v.Kind == jcss.String && (v.Str == "ctl" || OpenerID(v.Str) || BastionID(v.Str)) {
		return nil
	}
	return idV()(v)
}

// sealedLogV is a sealed log: a node log, `ctl`, or a bastion log (section 10.9).
func sealedLogV(v *jcss.Value) error {
	if v.Kind == jcss.String && (v.Str == "ctl" || BastionID(v.Str)) {
		return nil
	}
	return idV()(v)
}

func enumV(vals ...string) checker {
	return strV(jcss.DefaultStr, func(s string) bool {
		for _, x := range vals {
			if s == x {
				return true
			}
		}
		return false
	})
}

// hostName is section 2's host name: LDH labels, lower case, at most 253 characters, at least minLabels labels.
func hostName(s string, minLabels int) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < minLabels {
		return false
	}
	for _, l := range labels {
		if !reLabel.MatchString(l) {
			return false
		}
	}
	return true
}

// b64V checks a b64 member with a decoded cap (section 1.1.3); fixed > 0 also requires exactly that length (VQ9:
// one byte more is size_exceeded, fewer field_invalid).
func b64V(max, fixed int) checker {
	return func(v *jcss.Value) error {
		if v.Kind != jcss.String {
			return invalid()
		}
		b, err := jcss.DecodeB64(v.Str, max)
		if err != nil {
			return err
		}
		if fixed > 0 && len(b) != fixed {
			return invalid()
		}
		return nil
	}
}

// arrayV checks an array: type, element cap, minimum, then each element.
func arrayV(min, max int, elem checker) checker {
	return func(v *jcss.Value) error {
		if v.Kind != jcss.Array {
			return invalid()
		}
		if len(v.Arr) > max {
			return tooBig()
		}
		if len(v.Arr) < min {
			return invalid()
		}
		for i := range v.Arr {
			if err := elem(&v.Arr[i]); err != nil {
				return err
			}
		}
		return nil
	}
}

// setV is an array that must also be strictly ascending in byte order (section 1.1.3).
func setV(min, max int, elem checker) checker {
	arr := arrayV(min, max, elem)
	return func(v *jcss.Value) error {
		if err := arr(v); err != nil {
			return err
		}
		return jcss.CheckSet(v)
	}
}

// Key is a parsed public key line (section 2) that passed section 3.1.
type Key struct {
	Line string
	Pub  ssh.PublicKey
	Raw  []byte // the 32-byte Ed25519 point
	App  string // sk keys: the application string
}

// ParseKey parses `<type> <base64>`: an ssh-ed25519 or sk-ssh-ed25519 key, canonical base64, no trailing bytes,
// rule 1 of section 3.1, and for sk keys an application starting with `ssh:`.
func ParseKey(line string) (*Key, error) {
	if len(line) > 512 {
		return nil, tooBig()
	}
	typ, b64, ok := strings.Cut(line, " ")
	if !ok || strings.Contains(b64, " ") {
		return nil, invalid()
	}
	wire, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || base64.StdEncoding.EncodeToString(wire) != b64 {
		return nil, invalid()
	}
	pub, err := ssh.ParsePublicKey(wire)
	if err != nil || pub.Type() != typ || !bytes.Equal(pub.Marshal(), wire) {
		return nil, invalid()
	}
	raw, ok := sshsig.RawKey(pub)
	if !ok || !sshsig.KeyOK(raw) {
		return nil, invalid()
	}
	k := &Key{Line: line, Pub: pub, Raw: raw}
	if typ == sshsig.KeySKEd25519 {
		k.App = skApplication(wire)
		if !strings.HasPrefix(k.App, "ssh:") {
			return nil, invalid()
		}
	}
	return k, nil
}

// skApplication reads the third string of an sk-ssh-ed25519 wire blob.
func skApplication(w []byte) string {
	for i := 0; i < 2; i++ {
		if len(w) < 4 {
			return ""
		}
		n := binary.BigEndian.Uint32(w)
		if uint64(len(w)-4) < uint64(n) {
			return ""
		}
		w = w[4+n:]
	}
	if len(w) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(w)
	if uint64(len(w)-4) != uint64(n) {
		return ""
	}
	return string(w[4:])
}

func keyV(v *jcss.Value) error {
	if v.Kind != jcss.String {
		return invalid()
	}
	_, err := ParseKey(v.Str)
	return err
}

// Vkey kinds (section 11): a log key and a witness key.
const (
	VkeyLog          = 0x01
	VkeyWitness      = 0x04 // Ed25519 cosignature/v1 (C2SP tlog-cosignature)
	VkeyWitnessMLDSA = 0x06 // ML-DSA-44 checkpoint cosignature (C2SP tlog-cosignature, J8)
	// VkeyMLDSACap is the vkey cap for an ML-DSA-44 witness key: name, id and base64 of 1 + 1312 bytes (J8).
	VkeyMLDSACap = 2048
)

// Vkey is a parsed signed-note verifier key.
type Vkey struct {
	Name string
	Kind byte
	Raw  []byte
}

// ParseVkey parses `<name>+<8 hex key id>+<base64(kind || 32-byte key)>` (section 11), at most 512 characters
// (VQ10), with the key id derived from name and key and the key passing section 3.1 rule 1.
func ParseVkey(s string, kind byte) (*Vkey, error) {
	limit, keyLen := 512, 32
	if kind == VkeyWitnessMLDSA {
		limit, keyLen = VkeyMLDSACap, mldsaPubSize
	}
	if len(s) > limit {
		return nil, tooBig()
	}
	parts := strings.SplitN(s, "+", 3) // the name has no +, the base64 may
	if len(parts) != 3 || parts[0] == "" || strings.ContainsAny(parts[0], " ") || !reHex8.MatchString(parts[1]) {
		return nil, invalid()
	}
	b, err := base64.StdEncoding.Strict().DecodeString(parts[2])
	if err != nil || base64.StdEncoding.EncodeToString(b) != parts[2] || len(b) != 1+keyLen || b[0] != kind {
		return nil, invalid()
	}
	h := sha256.New()
	h.Write([]byte(parts[0]))
	h.Write([]byte{0x0A})
	h.Write(b)
	if hex.EncodeToString(h.Sum(nil)[:4]) != parts[1] {
		return nil, invalid()
	}
	if kind == VkeyWitnessMLDSA {
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), b[1:]); err != nil {
			return nil, invalid()
		}
	} else if !sshsig.KeyOK(b[1:]) {
		return nil, invalid()
	}
	return &Vkey{Name: parts[0], Kind: kind, Raw: b[1:]}, nil
}

// mldsaPubSize is the ML-DSA-44 public key size (FIPS 204).
const mldsaPubSize = 1312

// ParseWitnessVkey parses a witness key of either type (J8): Ed25519 (0x04) or ML-DSA-44 (0x06), read from
// the type byte of the key material.
func ParseWitnessVkey(s string) (*Vkey, error) {
	if parts := strings.SplitN(s, "+", 3); len(parts) == 3 {
		if b, err := base64.StdEncoding.Strict().DecodeString(parts[2]); err == nil && len(b) > 0 && b[0] == VkeyWitnessMLDSA {
			return ParseVkey(s, VkeyWitnessMLDSA)
		}
	}
	return ParseVkey(s, VkeyWitness)
}

func witnessVkeyV(v *jcss.Value) error {
	if v.Kind != jcss.String {
		return invalid()
	}
	_, err := ParseWitnessVkey(v.Str)
	return err
}

func vkeyV(kind byte) checker {
	return func(v *jcss.Value) error {
		if v.Kind != jcss.String {
			return invalid()
		}
		_, err := ParseVkey(v.Str, kind)
		return err
	}
}

// field is one member of an object table.
type field struct {
	name  string
	req   bool
	check checker
}

// schema is an object table (section 1.3: v, typ, fleet and crit are common and listed by the caller).
type schema []field

func (s schema) find(name string) *field {
	for i := range s {
		if s[i].name == name {
			return &s[i]
		}
	}
	return nil
}

// members runs the first two parts of step 7 on one object: every known member present, in order of appearance,
// then the absent required members in table order. Unknown members are ignored (section 1.3).
func (s schema) members(v *jcss.Value) error {
	if v.Kind != jcss.Object {
		return invalid()
	}
	for i := range v.Obj {
		if f := s.find(v.Obj[i].Name); f != nil {
			if err := f.check(&v.Obj[i].Val); err != nil {
				return err
			}
		}
	}
	for _, f := range s {
		if _, ok := v.Get(f.name); f.req && !ok {
			return reason.New(reason.FieldMissing)
		}
	}
	return nil
}

func objV(s schema) checker { return s.members }
