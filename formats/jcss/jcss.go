// Package jcss is a strict acceptor for JCS-S, the canonical JSON subset of SPEC-formats.md section 1.1.
//
// A JCS-S text is its own canonical form, so Parse checks canonicity while it reads and never serialises. It makes
// one pass over the bytes, stops at the first violation and returns the registry reason code (section 16) as a
// *reason.Error. Verify the signature over the bytes first (section 1.4 step 3), then call Parse on the same bytes.
package jcss

import (
	"encoding/base64"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// Limits fixed by section 1.1.
const (
	MaxDepth   = 6         // nesting levels; the top-level object is level 1
	MaxMembers = 64        // members per object
	MaxNameLen = 32        // member name: [a-z][a-z0-9_]{0,31}
	MaxInt     = 1<<53 - 1 // largest unsigned integer
	maxIntLen  = 16        // decimal digits of MaxInt
	DefaultMax = 2232320   // default outer size cap: the largest object cap of section 1.6 (bundle wrapper)
	DefaultStr = 128       // section 1.6: "a string without a stated limit is at most 128 characters" (schema step)
	DefaultArr = 1024      // section 1.1.3: an array cap where the field states none (schema step)
)

// Kind is the JSON type of a Value.
type Kind uint8

// The five kinds JCS-S allows (no null).
const (
	String Kind = iota + 1
	Number
	Bool
	Array
	Object
)

// Member is one name/value pair of an object, in the order read (which is sorted order for an accepted text).
type Member struct {
	Name string
	Val  Value
}

// Value is the typed tree returned by Parse.
type Value struct {
	Kind Kind
	Str  string
	Num  uint64
	Bool bool
	Arr  []Value
	Obj  []Member
}

// Get returns the member called name of an object value.
func (v *Value) Get(name string) (*Value, bool) {
	for i := range v.Obj {
		if v.Obj[i].Name == name {
			return &v.Obj[i].Val, true
		}
	}
	return nil, false
}

// Options: the outer blob cap of the object (section 1.6). String and array caps are field limits, checked at the
// schema step (sections 1.1.2 and 1.1.3) with CheckString and CheckArray after Parse, never while parsing, so that
// they cannot mask an encoding refusal later in the same value.
type Options struct {
	MaxBytes int // outer blob cap (section 1.6); zero means DefaultMax
}

type parser struct {
	b   []byte
	pos int
	o   Options
}

// Parse accepts data only if it is canonical JCS-S whose top level is an object.
func Parse(data []byte, o Options) (*Value, error) {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMax
	}
	if len(data) > o.MaxBytes { // step 1 of the verification order
		return nil, reason.At(reason.SizeExceeded, o.MaxBytes)
	}
	p := &parser{b: data, o: o}
	if len(data) == 0 || data[0] != '{' {
		return nil, p.badByte()
	}
	v, err := p.value(0, "")
	if err != nil {
		return nil, err
	}
	if p.pos != len(data) {
		return nil, p.badByte()
	}
	return v, nil
}

// badByte classifies the unexpected byte at pos (or the end of input). Whitespace between tokens is a canonicity
// failure (the spec's vectors: space, trailing newline); everything else that is not the expected token is invalid.
func (p *parser) badByte() error {
	if p.pos < len(p.b) {
		switch p.b[p.pos] {
		case ' ', '\t', '\n', '\r':
			return reason.At(reason.EncNotCanonical, p.pos)
		}
	}
	return reason.At(reason.EncInvalid, p.pos)
}

func (p *parser) fail(code string) error { return reason.At(code, p.pos) }

func (p *parser) value(depth int, name string) (*Value, error) {
	if p.pos >= len(p.b) {
		return nil, p.fail(reason.EncInvalid)
	}
	switch c := p.b[p.pos]; {
	case c == '{':
		return p.object(depth + 1)
	case c == '[':
		return p.array(depth + 1)
	case c == '"':
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		return &Value{Kind: String, Str: s}, nil
	case c >= '0' && c <= '9':
		return p.number()
	case c == '-':
		return nil, p.fail(reason.EncNotCanonical) // a sign: valid JSON, outside the subset
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	default: // null, other literals, stray bytes, whitespace
		return nil, p.badByte()
	}
}

// literal reads true or false byte by byte, so that a broken literal is reported at the first byte that does not
// continue it (section 1.1.2), or at the input length when the input ends inside it.
func (p *parser) literal(word string, val bool) (*Value, error) {
	for i := 0; i < len(word); i++ {
		if p.pos >= len(p.b) || p.b[p.pos] != word[i] {
			return nil, p.fail(reason.EncInvalid)
		}
		p.pos++
	}
	return &Value{Kind: Bool, Bool: val}, nil
}

// str reads a string: 0x20-0x7E only, no escapes. The caller sits on the opening quote.
func (p *parser) str() (string, error) {
	p.pos++
	start := p.pos
	for ; p.pos < len(p.b); p.pos++ {
		switch c := p.b[p.pos]; {
		case c == '"':
			s := string(p.b[start:p.pos])
			p.pos++
			return s, nil
		case c == '\\':
			return "", p.fail(reason.EncNotCanonical) // any escape, including \u0041
		case c < 0x20 || c > 0x7e:
			return "", p.fail(reason.EncInvalid) // control character or non-ASCII byte
		}
	}
	return "", p.fail(reason.EncInvalid) // unterminated
}

// number reads an unsigned decimal integer in canonical form, 0 to 2^53-1.
func (p *parser) number() (*Value, error) {
	start := p.pos
	for p.pos < len(p.b) && p.b[p.pos] >= '0' && p.b[p.pos] <= '9' {
		p.pos++
	}
	digits := p.b[start:p.pos]
	if len(digits) > 1 && digits[0] == '0' {
		return nil, reason.At(reason.EncNotCanonical, start+1) // the digit after a leading zero (section 1.1.2)
	}
	if p.pos < len(p.b) {
		switch p.b[p.pos] {
		case '.', 'e', 'E':
			return nil, p.fail(reason.EncNotCanonical) // fraction or exponent
		}
	}
	if len(digits) > maxIntLen {
		return nil, reason.At(reason.FieldInvalid, start)
	}
	var n uint64
	for _, d := range digits {
		n = n*10 + uint64(d-'0')
	}
	if n > MaxInt {
		return nil, reason.At(reason.FieldInvalid, start)
	}
	return &Value{Kind: Number, Num: n}, nil
}

func (p *parser) array(depth int) (*Value, error) {
	if depth > MaxDepth {
		return nil, p.fail(reason.EncTooDeep)
	}
	p.pos++
	v := &Value{Kind: Array}
	if p.pos < len(p.b) && p.b[p.pos] == ']' {
		p.pos++
		return v, nil
	}
	for {
		e, err := p.value(depth, "")
		if err != nil {
			return nil, err
		}
		v.Arr = append(v.Arr, *e)
		if p.pos >= len(p.b) {
			return nil, p.fail(reason.EncInvalid)
		}
		switch p.b[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return v, nil
		default:
			return nil, p.badByte()
		}
	}
}

func (p *parser) object(depth int) (*Value, error) {
	if depth > MaxDepth {
		return nil, p.fail(reason.EncTooDeep)
	}
	p.pos++
	v := &Value{Kind: Object}
	if p.pos < len(p.b) && p.b[p.pos] == '}' {
		p.pos++
		return v, nil
	}
	for {
		if p.pos >= len(p.b) || p.b[p.pos] != '"' {
			return nil, p.badByte()
		}
		keyPos := p.pos
		name, err := p.name()
		if err != nil {
			return nil, err
		}
		if len(v.Obj) >= MaxMembers { // after the grammar check, before duplicate and order (section 1.1.2)
			return nil, reason.At(reason.SizeExceeded, keyPos)
		}
		if err := p.order(v, name, keyPos); err != nil {
			return nil, err
		}
		if p.pos >= len(p.b) || p.b[p.pos] != ':' {
			return nil, p.badByte()
		}
		p.pos++
		m, err := p.value(depth, name)
		if err != nil {
			return nil, err
		}
		v.Obj = append(v.Obj, Member{name, *m})
		if p.pos >= len(p.b) {
			return nil, p.fail(reason.EncInvalid)
		}
		switch p.b[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return v, nil
		default:
			return nil, p.badByte()
		}
	}
}

// name reads a member name and reports the first byte that breaks the `name` rule (section 1.1.2): a backslash is
// non-canonical, a control or non-ASCII byte invalid, and any other break of [a-z][a-z0-9_]{0,31} invalid, at that
// byte (for an empty name: its closing quote). The caller sits on the opening quote.
func (p *parser) name() (string, error) {
	p.pos++
	start := p.pos
	for ; p.pos < len(p.b); p.pos++ {
		c := p.b[p.pos]
		i := p.pos - start
		switch {
		case c == '"' && i > 0:
			s := string(p.b[start:p.pos])
			p.pos++
			return s, nil
		case c == '\\':
			return "", p.fail(reason.EncNotCanonical)
		case c < 0x20 || c > 0x7e:
			return "", p.fail(reason.EncInvalid)
		case i >= MaxNameLen:
			return "", p.fail(reason.EncInvalid) // a 33rd character
		case c >= 'a' && c <= 'z':
		case i > 0 && (c >= '0' && c <= '9' || c == '_'):
		default:
			return "", p.fail(reason.EncInvalid)
		}
	}
	return "", p.fail(reason.EncInvalid) // end of input inside a name
}

// order enforces unique, byte-sorted names. A name equal to any earlier one is a duplicate (also when it is out of
// order as well); otherwise a name below its predecessor is unsorted.
func (p *parser) order(v *Value, name string, at int) error {
	for i := range v.Obj {
		if v.Obj[i].Name == name {
			return reason.At(reason.EncDuplicateKey, at)
		}
	}
	if n := len(v.Obj); n > 0 && v.Obj[n-1].Name > name {
		return reason.At(reason.EncNotCanonical, at)
	}
	return nil
}

// DecodeB64 decodes a `b64` member (RFC 4648 section 4, padded, canonical) into at most maxRaw bytes, with the
// checks of section 1.1.3 in their order: invalid text (alphabet, `=` placement, a data length of 1 modulo 4, too
// much padding), then non-canonical text (missing padding, non-zero stray bits), then the decoded-length cap.
func DecodeB64(s string, maxRaw int) ([]byte, error) {
	pad := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
			if pad > 0 { // a data character after `=`
				return nil, reason.At(reason.EncInvalid, i)
			}
		case c == '=' && i >= len(s)-2:
			pad++
		default:
			return nil, reason.At(reason.EncInvalid, i)
		}
	}
	data := len(s) - pad
	if data%4 == 1 {
		return nil, reason.New(reason.EncInvalid)
	}
	need := (4 - data%4) % 4
	if pad > need {
		return nil, reason.New(reason.EncInvalid)
	}
	if pad < need {
		return nil, reason.New(reason.EncNotCanonical) // unpadded
	}
	out, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, reason.New(reason.EncNotCanonical) // non-zero stray bits (the text checks above passed)
	}
	if len(out) > maxRaw {
		return nil, reason.New(reason.SizeExceeded)
	}
	return out, nil
}

// CheckString is the schema-level string limit (section 1.6: DefaultStr where the field states none). The caller
// reports the offset of the value.
func CheckString(v *Value, max int) error {
	if v.Kind != String {
		return reason.New(reason.FieldInvalid)
	}
	if len(v.Str) > max {
		return reason.New(reason.SizeExceeded)
	}
	return nil
}

// CheckArray is the schema-level array cap (section 1.1.3: DefaultArr where the field states none).
func CheckArray(v *Value, max int) error {
	if v.Kind != Array {
		return reason.New(reason.FieldInvalid)
	}
	if len(v.Arr) > max {
		return reason.New(reason.SizeExceeded)
	}
	return nil
}

// CheckSet verifies a set-valued string array is sorted ascending and unique (section 1.1, Arrays).
func CheckSet(v *Value) error {
	if v.Kind != Array {
		return reason.New(reason.FieldInvalid)
	}
	for i := range v.Arr {
		if v.Arr[i].Kind != String {
			return reason.New(reason.FieldInvalid)
		}
		if i > 0 && v.Arr[i-1].Str >= v.Arr[i].Str {
			return reason.New(reason.EncNotCanonical)
		}
	}
	return nil
}
