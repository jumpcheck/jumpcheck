package jcss_test

import (
	"bytes"
	"math/rand/v2"
	"strconv"
	"testing"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

// randValue builds a random JCS-S-holdable value twice: once for Encode, once for the generator's encoder.
func randValue(r *rand.Rand, depth int) (any, any) {
	switch k := r.IntN(6); {
	case depth > 3 || k == 0:
		s := "s" + strconv.Itoa(r.IntN(1000)) + string(rune(' '+r.IntN(2)*('~'-' ')))
		return s, s
	case k == 1:
		n := r.Int64N(jcss.MaxInt + 1)
		return n, n
	case k == 2:
		b := r.IntN(2) == 1
		return b, b
	case k == 3:
		n := r.IntN(4)
		a, b := make([]any, n), make([]any, n)
		for i := range a {
			a[i], b[i] = randValue(r, depth+1)
		}
		return a, b
	default:
		n := r.IntN(5)
		a, b := jcss.Obj{}, vecgen.Obj{}
		for i := 0; i < n; i++ {
			name := "m" + strconv.Itoa(r.IntN(50))
			a[name], b[name] = randValue(r, depth+1)
		}
		return a, b
	}
}

// Encode agrees byte for byte with the generator that produced every vector, and its output parses as canonical.
func TestEncodeAgreesWithGenerator(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 5000; i++ {
		a, b := randValue(r, 0)
		obj := jcss.Obj{"v": 1, "x": a}
		got, err := jcss.Encode(obj)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		want := vecgen.Enc(vecgen.Obj{"v": 1, "x": b})
		if !bytes.Equal(got, want) {
			t.Fatalf("differs:\n got %s\nwant %s", got, want)
		}
		if _, err := jcss.Parse(got, jcss.Options{}); err != nil {
			t.Fatalf("output does not parse as JCS-S: %v: %s", err, got)
		}
	}
}

func TestEncodeRefuses(t *testing.T) {
	for _, v := range []any{"a\"b", "a\\b", "tab\t", "caf\xc3\xa9", -1, int64(jcss.MaxInt + 1), uint64(jcss.MaxInt + 1), 1.5, nil,
		[]any{"ok", "bad\n"}, jcss.Obj{"a": jcss.Obj{"b": -2}}} {
		if _, err := jcss.Encode(v); err == nil {
			t.Errorf("%#v encoded; want a refusal", v)
		}
	}
}
