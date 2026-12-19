package jcss

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// marshal is a test helper: the canonical serialisation of a tree. The acceptor never uses it (section 1.1).
func marshal(v *Value) []byte {
	var b bytes.Buffer
	var w func(v *Value)
	w = func(v *Value) {
		switch v.Kind {
		case String:
			b.WriteString(`"` + v.Str + `"`)
		case Number:
			b.WriteString(strconv.FormatUint(v.Num, 10))
		case Bool:
			b.WriteString(strconv.FormatBool(v.Bool))
		case Array:
			b.WriteByte('[')
			for i := range v.Arr {
				if i > 0 {
					b.WriteByte(',')
				}
				w(&v.Arr[i])
			}
			b.WriteByte(']')
		case Object:
			b.WriteByte('{')
			for i := range v.Obj {
				if i > 0 {
					b.WriteByte(',')
				}
				b.WriteString(`"` + v.Obj[i].Name + `":`)
				w(&v.Obj[i].Val)
			}
			b.WriteByte('}')
		}
	}
	w(v)
	return b.Bytes()
}

func TestAccept(t *testing.T) {
	for _, in := range []string{
		`{}`,
		`{"a":0}`,
		`{"a":9007199254740991}`,
		`{"a":true,"b":false}`,
		`{"a":"","b_1":"x y~!"}`,
		`{"a":[],"b":[1,2,3],"c":{"d":[{"e":{}}]}}`,
		`{"a":[[[[[1]]]]]}`,                // object level 1, then 5 arrays: depth 6
		`{"a":{"b":{"c":{"d":{"e":{}}}}}}`, // depth 6
		`{"payload":"AAAA","sig":"QQ=="}`,
	} {
		v, err := Parse([]byte(in), Options{})
		if err != nil {
			t.Errorf("%s: unexpected %v", in, err)
			continue
		}
		if got := marshal(v); string(got) != in {
			t.Errorf("round trip: %s -> %s", in, got)
		}
	}
}

func TestRefuse(t *testing.T) {
	var many strings.Builder
	many.WriteString("{")
	for i := 0; i < 65; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"k` + string(rune('a'+i/26)) + string(rune('a'+i%26)) + `":1`)
	}
	many.WriteString("}")
	cases := []struct{ name, in, code string }{
		// not canonical (section 17.4)
		{"space after colon", `{"a": 1}`, reason.EncNotCanonical},
		{"space after comma", `{"a":1, "b":2}`, reason.EncNotCanonical},
		{"leading space", ` {"a":1}`, reason.EncNotCanonical},
		{"trailing newline", "{\"a\":1}\n", reason.EncNotCanonical},
		{"unsorted keys", `{"b":1,"a":2}`, reason.EncNotCanonical},
		{"escape A", `{"a":"\u0041"}`, reason.EncNotCanonical},
		{"escape quote", `{"a":"\""}`, reason.EncNotCanonical},
		{"escape in name", `{"\u0061":1}`, reason.EncNotCanonical},
		{"fraction", `{"a":1.0}`, reason.EncNotCanonical},
		{"leading zero", `{"a":01}`, reason.EncNotCanonical},
		{"exponent", `{"a":1e0}`, reason.EncNotCanonical},
		{"exponent upper", `{"a":1E5}`, reason.EncNotCanonical},
		{"negative", `{"a":-1}`, reason.EncNotCanonical},
		{"negative zero", `{"a":-0}`, reason.EncNotCanonical},
		// invalid
		{"empty", ``, reason.EncInvalid},
		{"not an object", `[1]`, reason.EncInvalid},
		{"bare string", `"a"`, reason.EncInvalid},
		{"null", `{"a":null}`, reason.EncInvalid},
		{"nonascii in string", "{\"a\":\"\xc3\xa9\"}", reason.EncInvalid},
		{"nonascii in name", "{\"\xc3\xa9\":1}", reason.EncInvalid},
		{"control in string", "{\"a\":\"x\x01y\"}", reason.EncInvalid},
		{"tab in string", "{\"a\":\"x\ty\"}", reason.EncInvalid},
		{"DEL in string", "{\"a\":\"\x7f\"}", reason.EncInvalid},
		{"nonascii outside string", "{\"a\":1}\xff", reason.EncInvalid},
		{"uppercase name", `{"A":1}`, reason.EncInvalid},
		{"name starts with digit", `{"1a":1}`, reason.EncInvalid},
		{"name with hyphen", `{"a-b":1}`, reason.EncInvalid},
		{"empty name", `{"":1}`, reason.EncInvalid},
		{"name 33 chars", `{"` + strings.Repeat("a", 33) + `":1}`, reason.EncInvalid},
		{"trailing comma", `{"a":1,}`, reason.EncInvalid},
		{"array trailing comma", `{"a":[1,]}`, reason.EncInvalid},
		{"truncated", `{"a":1`, reason.EncInvalid},
		{"unterminated string", `{"a":"x`, reason.EncInvalid},
		{"trailing garbage", `{"a":1}x`, reason.EncInvalid},
		{"two objects", `{"a":1}{"b":2}`, reason.EncInvalid},
		{"missing colon", `{"a" 1}`, reason.EncNotCanonical},
		{"literal typo", `{"a":tru}`, reason.EncInvalid},
		{"plus sign", `{"a":+1}`, reason.EncInvalid},
		{"single quotes", `{'a':1}`, reason.EncInvalid},
		// duplicates
		{"duplicate same value", `{"a":1,"a":1}`, reason.EncDuplicateKey},
		{"duplicate other value", `{"a":1,"a":2}`, reason.EncDuplicateKey},
		{"duplicate not adjacent", `{"a":1,"b":2,"a":3}`, reason.EncDuplicateKey},
		{"duplicate nested", `{"a":{"b":1,"b":2}}`, reason.EncDuplicateKey},
		// depth
		{"depth 7 objects", `{"a":{"b":{"c":{"d":{"e":{"f":{}}}}}}}`, reason.EncTooDeep},
		{"depth 7 arrays", `{"a":[[[[[[1]]]]]]}`, reason.EncTooDeep},
		// size
		{"integer 2^53", `{"a":9007199254740992}`, reason.FieldInvalid},
		{"integer 17 digits", `{"a":10000000000000000}`, reason.FieldInvalid},
		{"integer huge", `{"a":` + strings.Repeat("9", 400) + `}`, reason.FieldInvalid},
		{"65 members", many.String(), reason.SizeExceeded},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.in), Options{})
		if got := reason.Of(err); got != c.code {
			t.Errorf("%s: got %q (%v), want %q", c.name, got, err, c.code)
		}
	}
}

func TestCaps(t *testing.T) {
	if _, err := Parse([]byte(`{"a":"`+strings.Repeat("x", 128)+`"}`), Options{}); err != nil {
		t.Errorf("128 chars: %v", err)
	}
	o := Options{MaxBytes: 10}
	if _, err := Parse([]byte(`{"a":1,"b":2}`), o); reason.Of(err) != reason.SizeExceeded {
		t.Errorf("blob cap: %v", err)
	}
	if _, err := Parse([]byte(`{"a":1,"b":2}`), Options{MaxBytes: 13}); err != nil {
		t.Errorf("blob at cap: %v", err)
	}
	// String and array caps are schema checks after Parse (section 1.1.3), so a long string parses.
	long, err := Parse([]byte(`{"a":"`+strings.Repeat("x", 200)+`","b":[1,2,3]}`), Options{})
	if err != nil {
		t.Fatalf("long string must parse: %v", err)
	}
	if err := CheckString(&long.Obj[0].Val, DefaultStr); reason.Of(err) != reason.SizeExceeded {
		t.Errorf("string over cap: %v", err)
	}
	if err := CheckString(&long.Obj[0].Val, 200); err != nil {
		t.Errorf("string at cap: %v", err)
	}
	if err := CheckArray(&long.Obj[1].Val, 2); reason.Of(err) != reason.SizeExceeded {
		t.Errorf("array over cap: %v", err)
	}
	if err := CheckArray(&long.Obj[1].Val, 3); err != nil {
		t.Errorf("array at cap: %v", err)
	}
	// A cap never masks a later encoding refusal in the same value (red team 2026-12-06, J2/J3).
	if _, err := Parse([]byte(`{"a":"`+strings.Repeat("x", 200)+`" }`), Options{}); reason.Of(err) != reason.EncNotCanonical {
		t.Errorf("whitespace after a long string: %v", err)
	}
	// Name grammar before the member count (section 1.1.2).
	var m strings.Builder
	m.WriteString("{")
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&m, `"a%02d":0,`, i)
	}
	m.WriteString(`"A":0}`)
	if _, err := Parse([]byte(m.String()), Options{}); reason.Of(err) != reason.EncInvalid {
		t.Errorf("65th name upper case: %v", err)
	}
}

func TestDecodeB64(t *testing.T) {
	ok := map[string]string{"": "", "QQ==": "A", "QUI=": "AB", "QUJD": "ABC", "/+8=": "\xff\xef"}
	for in, want := range ok {
		got, err := DecodeB64(in, 16)
		if err != nil || string(got) != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	bad := map[string]string{
		"QQ":       reason.EncNotCanonical, // unpadded
		"QUI":      reason.EncNotCanonical,
		"QR==":     reason.EncNotCanonical, // stray bits
		"QUJ=":     reason.EncNotCanonical, // stray bits (J = 001001, low 2 bits set)
		"_-8=":     reason.EncInvalid,      // base64url
		"QU JD":    reason.EncInvalid,
		"Q=JD":     reason.EncInvalid, // padding in the middle
		"QUJD\n":   reason.EncInvalid,
		"QUJDQUJD": reason.SizeExceeded,
	}
	for in, code := range bad {
		max := 16
		if code == reason.SizeExceeded {
			max = 3
		}
		if _, err := DecodeB64(in, max); reason.Of(err) != code {
			t.Errorf("%q: got %v, want %s", in, err, code)
		}
	}
}

func TestCheckSet(t *testing.T) {
	p := func(s string) *Value {
		v, err := Parse([]byte(`{"a":`+s+`}`), Options{})
		if err != nil {
			t.Fatal(err)
		}
		a, _ := v.Get("a")
		return a
	}
	if err := CheckSet(p(`["a","b"]`)); err != nil {
		t.Error(err)
	}
	if reason.Of(CheckSet(p(`["b","a"]`))) != reason.EncNotCanonical || reason.Of(CheckSet(p(`["a","a"]`))) != reason.EncNotCanonical {
		t.Error("unsorted or duplicate set accepted")
	}
	if reason.Of(CheckSet(p(`[1]`))) != reason.FieldInvalid {
		t.Error("non-string set element accepted")
	}
}

// FuzzParse: never panic; whatever is accepted is its own canonical form (serialising the tree gives the input back);
// whatever is refused carries a registry code.
func FuzzParse(f *testing.F) {
	for _, s := range []string{`{}`, `{"a":[1,{"b":true}],"c":"x"}`, `{"a": 1}`, `{"a":"\u0041"}`, `{"b":1,"a":2}`, `{"a":1,"a":1}`,
		`{"a":9007199254740992}`, `{"a":[[[[[[1]]]]]]}`, "{\"a\":\"\xc3\xa9\"}", `{"a":null}`, `{"a":-0}`} {
		f.Add([]byte(s))
	}
	known := map[string]bool{}
	for _, c := range reason.All {
		known[c] = true
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Parse(data, Options{})
		if err != nil {
			if !known[reason.Of(err)] {
				t.Fatalf("refusal without registry code: %v", err)
			}
			return
		}
		if got := marshal(v); !bytes.Equal(got, data) {
			t.Fatalf("accepted non-canonical input:\n in  %q\n out %q", data, got)
		}
		for _, b := range data {
			if b < 0x20 || b > 0x7e {
				t.Fatalf("accepted byte %#x", b)
			}
		}
	})
}
