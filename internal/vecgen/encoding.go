package vecgen

import (
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/reason"
)

// encodingVectors covers JCS-S itself (sections 1.1, 1.1.2, 1.1.3): no signatures. Offsets are written as the length
// of the prefix before the offending byte, never counted by hand.
func (g *Gen) encodingVectors() {
	g.context("encoding", Obj{
		"schema": Obj{
			"arr": "array, no stated cap (default 1024 elements)",
			"b64": "b64, cap 8 decoded bytes, needs content",
			"set": "set of strings",
			"str": "string, no stated limit (default 128 characters)",
		},
	})
	g.question("Encoding vectors that need a field type (b64, set, string and array caps) use the member names of " +
		"context `encoding` (`arr`, `b64`, `set`, `str`); every other member is untyped; the spec fixes no schema for objectless JCS-S vectors.")
	g.question("For refusals decided at the schema step (section 1.1.3) the reported offset is the first byte of the " +
		"offending value (its opening quote or bracket); section 1.1.2 defines offsets for the parser only.")
	g.question("Encoding vectors use op `verify`; the op enum has no parse-only operation.")

	acc := func(slug, desc, text string) {
		g.add(&Vector{Object: "encoding", Class: "valid", Slug: slug, Desc: desc, Context: "encoding", Input: []byte(text), Cases: []string{"W1"}})
	}
	ref := func(slug, desc, prefix, bad, rest, code string) {
		g.add(&Vector{Object: "encoding", Class: "invalid", Slug: slug, Desc: desc, Context: "encoding",
			Input: []byte(prefix + bad + rest), Reason: code, Offset: len(prefix), Cases: []string{"W1"}})
	}

	// Positive rows of the JCS-S table.
	acc("empty-object", "the empty object", `{}`)
	acc("minimal-members", "string, number, true, false, array, object", `{"a":"x","b":1,"c":true,"d":false,"e":[],"f":{}}`)
	acc("space-in-string", "0x20 inside a string is a character, not whitespace", `{"a":"x y"}`)
	acc("empty-string-and-array", "empty string and empty array are valid JCS-S", `{"a":"","b":[]}`)
	acc("int-zero", "integer 0", `{"a":0}`)
	acc("int-max", "integer 2^53-1", `{"a":9007199254740991}`)
	acc("name-32", "a member name of 32 characters", `{"`+"a"+strings.Repeat("b", 31)+`":1}`)
	acc("name-digits-underscore", "a name with digits and underscore", `{"a_1":1}`)
	acc("members-64", "64 members in one object", membersObj(64))
	acc("depth-6", "six levels of nesting", `{"a":{"a":{"a":{"a":{"a":{}}}}}}`)
	acc("b64-qq", "b64 member QQ== decodes to one byte", `{"b64":"QQ=="}`)
	acc("set-sorted", "set member sorted and unique", `{"set":["a","b"]}`)
	acc("all-printable", "every printable byte allowed in a string", `{"a":"`+printable()+`"}`)

	// Section 1.1.2, row by row.
	ref("ws-space-after-colon", "a space after a colon", `{"a":`, " ", `1}`, reason.EncNotCanonical)
	ref("ws-tab-between-tokens", "a tab between tokens", `{"a":1,`, "\t", `"b":1}`, reason.EncNotCanonical)
	ref("ws-newline-after-end", "a trailing newline after the final brace", `{"a":1}`, "\n", ``, reason.EncNotCanonical)
	ref("ws-cr-before-end", "a carriage return before the final brace", `{"a":1`, "\r", `}`, reason.EncNotCanonical)
	ref("ctl-tab-in-string", "a tab inside a string", `{"a":"x`, "\t", `y"}`, reason.EncInvalid)
	ref("ctl-0x01-in-string", "a raw control character inside a string", `{"a":"x`, "\x01", `"}`, reason.EncInvalid)
	ref("ctl-del", "DEL 0x7F inside a string", `{"a":"x`, "\x7f", `"}`, reason.EncInvalid)
	ref("non-ascii", "a UTF-8 non-ASCII byte in a string", `{"a":"caf`, "\xc3", "\xa9\"}", reason.EncInvalid)
	ref("bom", "a byte order mark before the text", ``, "\xef", "\xbb\xbf{}", reason.EncInvalid)
	ref("escape-quote", "an escaped quote inside a string", `{"a":"x`, `\`, `"y"}`, reason.EncNotCanonical)
	ref("escape-u0041", "A written as a unicode escape", `{"a":"`, `\`, `u0041"}`, reason.EncNotCanonical)
	ref("escape-in-name", "a backslash inside a member name", `{"a`, `\`, `u0062":1}`, reason.EncNotCanonical)
	ref("empty-input", "empty input", ``, ``, ``, reason.EncInvalid)
	ref("top-array", "a top-level array", ``, `[`, `]`, reason.EncInvalid)
	ref("top-string", "a top-level string", ``, `"`, `a"`, reason.EncInvalid)
	ref("byte-after-end", "a byte after the final brace", `{}`, `x`, ``, reason.EncInvalid)
	ref("object-after-end", "a second object after the final brace", `{}`, `{`, `}`, reason.EncInvalid)
	ref("int-minus-zero", "-0", `{"a":`, `-`, `0}`, reason.EncNotCanonical)
	ref("int-minus-one", "-1", `{"a":`, `-`, `1}`, reason.EncNotCanonical)
	ref("int-plus-one", "+1", `{"a":`, `+`, `1}`, reason.EncInvalid)
	ref("null", "null as a value", `{"a":`, `n`, `ull}`, reason.EncInvalid)
	ref("bad-value-start", "a value starting with an unknown byte", `{"a":`, `x`, `}`, reason.EncInvalid)
	ref("literal-tru", "a literal that stops early", `{"a":tru`, `}`, ``, reason.EncInvalid)
	ref("literal-capital", "True with a capital", `{"a":`, `T`, `rue}`, reason.EncInvalid)
	ref("int-leading-zero", "01", `{"a":0`, `1`, `}`, reason.EncNotCanonical)
	ref("int-double-zero", "00", `{"a":0`, `0`, `}`, reason.EncNotCanonical)
	ref("int-fraction", "1.0", `{"a":1`, `.`, `0}`, reason.EncNotCanonical)
	ref("int-exponent", "1e0", `{"a":1`, `e`, `0}`, reason.EncNotCanonical)
	ref("int-exponent-upper", "1E0", `{"a":1`, `E`, `0}`, reason.EncNotCanonical)
	ref("int-2pow53", "9007199254740992 is out of range", `{"a":`, `9`, `007199254740992}`, reason.FieldInvalid)
	ref("int-2pow64", "18446744073709551616 is out of range", `{"a":`, `1`, `8446744073709551616}`, reason.FieldInvalid)
	ref("name-upper", "a member name in upper case", `{"`, `A`, `":1}`, reason.EncInvalid)
	ref("name-digit-first", "a member name starting with a digit", `{"`, `1`, `a":1}`, reason.EncInvalid)
	ref("name-hyphen", "a member name with a hyphen", `{"a`, `-`, `b":1}`, reason.EncInvalid)
	ref("name-empty", "an empty member name", `{"`, `"`, `:1}`, reason.EncInvalid)
	ref("name-33", "a member name of 33 characters", `{"a`+strings.Repeat("b", 31), `c`, `":1}`, reason.EncInvalid)
	ref("members-65", "65 members in one object", membersPrefix(64)+`,`, `"`, membersTail(65), reason.SizeExceeded)
	ref("dup-same-value", "a duplicate member name with the same value", `{"a":1,`, `"`, `a":1}`, reason.EncDuplicateKey)
	ref("dup-other-value", "a duplicate member name with another value", `{"a":1,`, `"`, `a":2}`, reason.EncDuplicateKey)
	ref("dup-and-unsorted", "names a, b, a: duplicate wins over order", `{"a":1,"b":1,`, `"`, `a":1}`, reason.EncDuplicateKey)
	ref("unsorted", "names out of byte order", `{"b64":1,`, `"`, `a":1}`, reason.EncNotCanonical)
	ref("unsorted-prefix", "a name after a longer name it prefixes", `{"ab":1,`, `"`, `a":1}`, reason.EncNotCanonical)
	ref("depth-7", "seven levels of nesting", `{"a":{"a":{"a":{"a":{"a":{"a":`, `{`, `}}}}}}}`, reason.EncTooDeep)
	ref("depth-7-array", "seven levels through arrays", `{"a":[[[[[`, `[`, `]]]]]]}`, reason.EncTooDeep)
	ref("missing-colon", "a member without a colon", `{"a"`, `1`, `}`, reason.EncInvalid)
	ref("missing-comma", "two members without a comma", `{"a":1`, `"`, `b":1}`, reason.EncInvalid)
	ref("trailing-comma", "a trailing comma in an object", `{"a":1,`, `}`, ``, reason.EncInvalid)
	ref("trailing-comma-array", "a trailing comma in an array", `{"a":[1,`, `]`, `}`, reason.EncInvalid)
	ref("eof-in-string", "end of input inside a string", `{"a":"x`, ``, ``, reason.EncInvalid)
	ref("eof-after-member", "end of input after a member", `{"a":1`, ``, ``, reason.EncInvalid)

	// Section 1.1.3, schema-level checks, through the typed members of context `encoding`.
	ref("b64-stray-bits", "b64 QR== has non-zero stray bits", `{"b64":`, `"`, `QR=="}`, reason.EncNotCanonical)
	ref("b64-unpadded", "b64 QQ is unpadded", `{"b64":`, `"`, `QQ"}`, reason.EncNotCanonical)
	ref("b64-extra-pad", "b64 Q=== has more padding than needed", `{"b64":`, `"`, `Q==="}`, reason.EncInvalid)
	ref("b64-url-alphabet", "b64 with a base64url character", `{"b64":`, `"`, `QQ-_"}`, reason.EncInvalid)
	ref("b64-space-inside", "b64 with a space inside", `{"b64":`, `"`, `QQ ="}`, reason.EncInvalid)
	ref("b64-pad-middle", "b64 with padding in the middle", `{"b64":`, `"`, `QQ==QQ=="}`, reason.EncInvalid)
	ref("b64-over-cap", "b64 of 9 decoded bytes where the cap is 8", `{"b64":`, `"`, B64([]byte("123456789"))+`"}`, reason.SizeExceeded)
	ref("b64-empty", "an empty b64 where the field needs content", `{"b64":`, `"`, `"}`, reason.FieldInvalid)
	ref("set-unsorted", "a set out of order", `{"set":`, `[`, `"b","a"]}`, reason.EncNotCanonical)
	ref("set-duplicate", "a set holding one element twice", `{"set":`, `[`, `"a","a"]}`, reason.EncNotCanonical)
	ref("string-129", "a string of 129 characters without a stated limit", `{"str":`, `"`, strings.Repeat("x", 129)+`"}`, reason.SizeExceeded)
	ref("array-1025", "an array of 1025 elements without a stated cap", `{"arr":`, `[`, strings.Repeat("1,", 1024)+`1]}`, reason.SizeExceeded)
	acc("string-128", "a string of exactly 128 characters", `{"str":"`+strings.Repeat("x", 128)+`"}`)
	acc("array-1024", "an array of exactly 1024 elements", `{"arr":[`+strings.Repeat("1,", 1023)+`1]}`)

	// Leading whitespace: the whitespace row wins over the start-of-text row (VQ4, decided 2026-12-06).
	ref("leading-space", "a space before the opening brace", ``, ` `, `{}`, reason.EncNotCanonical)
	ref("leading-newline", "a newline before the opening brace", ``, string(rune(10)), `{}`, reason.EncNotCanonical)
	ref("leading-tab", "a tab before the opening brace", ``, string(rune(9)), `{}`, reason.EncNotCanonical)
	ref("leading-x", "a letter before the opening brace", ``, `x`, `{}`, reason.EncInvalid)
	g.question("Decided 2026-12-06 (VQ4): a whitespace byte before the opening brace is enc_not_canonical at offset 0; " +
		"the start-of-text row means empty input or a first byte that is neither `{` nor whitespace.")
}

func membersObj(n int) string { return membersPrefix(n) + "}" }

// membersPrefix writes `{"m00":1,...` with n members and no closing brace; names sort in numeric order.
func membersPrefix(n int) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"m` + twoDigits(i) + `":1`)
	}
	return b.String()
}

// membersTail is the rest of member number n (1-based) after its opening quote.
func membersTail(n int) string { return "m" + twoDigits(n-1) + `":1}` }

func twoDigits(i int) string { return string([]byte{byte('0' + i/10), byte('0' + i%10)}) }

func printable() string {
	var b []byte
	for c := byte(0x20); c <= 0x7e; c++ {
		if c != '"' && c != '\\' {
			b = append(b, c)
		}
	}
	return string(b)
}
