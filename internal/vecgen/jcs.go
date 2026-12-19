package vecgen

import (
	"encoding/base64"
	"sort"
	"strconv"
)

// Obj is a JSON object; Enc writes its members sorted by byte order, which is what JCS-S requires.
type Obj map[string]any

// Raw is inserted verbatim: the only way to write a deliberately broken value.
type Raw string

// Enc writes v as JCS-S (section 1.1). It panics on a value JCS-S cannot hold, so that a generator bug cannot
// produce a "valid" vector that is not canonical. Broken inputs are built with Raw or by editing bytes.
func Enc(v any) []byte { return enc(nil, v) }

func enc(w []byte, v any) []byte {
	switch t := v.(type) {
	case Raw:
		return append(w, t...)
	case string:
		for i := 0; i < len(t); i++ {
			if c := t[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
				panic("vecgen: string not JCS-S: " + strconv.Quote(t))
			}
		}
		w = append(w, '"')
		w = append(w, t...)
		return append(w, '"')
	case int:
		if t < 0 {
			panic("vecgen: negative integer")
		}
		return strconv.AppendInt(w, int64(t), 10)
	case int64:
		if t < 0 {
			panic("vecgen: negative integer")
		}
		return strconv.AppendInt(w, t, 10)
	case uint64:
		return strconv.AppendUint(w, t, 10)
	case bool:
		return strconv.AppendBool(w, t)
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
			w = enc(w, e)
		}
		return append(w, ']')
	case Obj:
		names := make([]string, 0, len(t))
		for n := range t {
			names = append(names, n)
		}
		sort.Strings(names)
		w = append(w, '{')
		for i, n := range names {
			if i > 0 {
				w = append(w, ',')
			}
			w = enc(w, n)
			w = append(w, ':')
			w = enc(w, t[n])
		}
		return append(w, '}')
	}
	panic("vecgen: cannot encode value")
}

// B64 is the `b64` form: RFC 4648 section 4 with padding.
func B64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// set returns a sorted copy, for set-valued arrays.
func set(s ...string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

// clone copies an object one level deep, so a variant can change a member without touching the base.
func (o Obj) clone() Obj {
	c := Obj{}
	for k, v := range o {
		c[k] = v
	}
	return c
}

// with returns a copy with members set (a nil value deletes the member).
func (o Obj) with(kv ...any) Obj {
	c := o.clone()
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return c
}
