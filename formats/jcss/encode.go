package jcss

import (
	"errors"
	"sort"
	"strconv"
)

// Obj is a JSON object for Encode; its members are written in byte order of their names, as JCS-S requires.
type Obj map[string]any

// ErrNotEncodable is returned for a value JCS-S cannot hold: a string with a byte outside printable ASCII or with a
// quote or backslash, a negative integer, or a type Encode does not know.
var ErrNotEncodable = errors.New("jcss: value not encodable as JCS-S")

// Encode writes v as JCS-S (SPEC-formats 1.1). It accepts Obj or map[string]any, []any, []string, string, bool,
// int, int64 and uint64. Set-valued arrays must already be in byte order; Encode does not reorder arrays.
func Encode(v any) ([]byte, error) { return enc(nil, v) }

func enc(w []byte, v any) ([]byte, error) {
	switch t := v.(type) {
	case string:
		for i := 0; i < len(t); i++ {
			if c := t[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
				return nil, ErrNotEncodable
			}
		}
		w = append(w, '"')
		w = append(w, t...)
		return append(w, '"'), nil
	case int:
		return encInt(w, int64(t))
	case int64:
		return encInt(w, t)
	case uint64:
		if t > MaxInt {
			return nil, ErrNotEncodable
		}
		return strconv.AppendUint(w, t, 10), nil
	case bool:
		return strconv.AppendBool(w, t), nil
	case []string:
		a := make([]any, len(t))
		for i := range t {
			a[i] = t[i]
		}
		return enc(w, a)
	case []any:
		w = append(w, '[')
		for i, e := range t {
			if i > 0 {
				w = append(w, ',')
			}
			var err error
			if w, err = enc(w, e); err != nil {
				return nil, err
			}
		}
		return append(w, ']'), nil
	case Obj:
		return encObj(w, t)
	case map[string]any:
		return encObj(w, t)
	}
	return nil, ErrNotEncodable
}

func encInt(w []byte, n int64) ([]byte, error) {
	if n < 0 || n > MaxInt {
		return nil, ErrNotEncodable
	}
	return strconv.AppendInt(w, n, 10), nil
}

func encObj(w []byte, m map[string]any) ([]byte, error) {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	w = append(w, '{')
	for i, n := range names {
		if i > 0 {
			w = append(w, ',')
		}
		var err error
		if w, err = enc(w, n); err != nil {
			return nil, err
		}
		w = append(w, ':')
		if w, err = enc(w, m[n]); err != nil {
			return nil, err
		}
	}
	return append(w, '}'), nil
}

// Any is the value as Encode takes it (Obj, []any, string, uint64, bool), so a parsed text can be re-encoded, for
// example with a member left out.
func (v *Value) Any() any {
	switch v.Kind {
	case String:
		return v.Str
	case Number:
		return v.Num
	case Bool:
		return v.Bool
	case Array:
		a := make([]any, len(v.Arr))
		for i := range v.Arr {
			a[i] = v.Arr[i].Any()
		}
		return a
	}
	o := Obj{}
	for i := range v.Obj {
		o[v.Obj[i].Name] = v.Obj[i].Val.Any()
	}
	return o
}
