package objects

import (
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jumpcheck/jumpcheck/formats/jcss"
	"github.com/jumpcheck/jumpcheck/formats/reason"
)

func targetInvalid() error { return reason.New(reason.TargetInvalid) }

var refusedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "255.255.255.255/32",
		"2001:db8::/32", "3fff::/20", "::/96"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// ParseAddress checks section 2's address: IPv4 dotted quad or bracketed RFC 5952 IPv6, canonical by parse-render-
// compare, outside the refused classes.
func ParseAddress(s string) (netip.Addr, bool) {
	text, v6 := s, false
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return netip.Addr{}, false
		}
		text, v6 = s[1:len(s)-1], true
	}
	a, err := netip.ParseAddr(text)
	if err != nil || a.Zone() != "" || a.Is6() != v6 || a.String() != text {
		return netip.Addr{}, false
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() ||
		a.Is4In6() {
		return netip.Addr{}, false
	}
	for _, p := range refusedPrefixes {
		if p.Contains(a) {
			return netip.Addr{}, false
		}
	}
	return a, true
}

// ParseTarget checks `<address>:<port>`: port 1 to 65535, decimal, no leading zero.
func ParseTarget(s string) bool {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return false
	}
	addr, port := s[:i], s[i+1:]
	if !strings.HasPrefix(addr, "[") && strings.Contains(addr, ":") {
		return false
	}
	if _, ok := ParseAddress(addr); !ok {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == port
}

// ParsePrefix checks section 2's prefix: `<address>/<length>`, the address as ParseAddress, its host bits zero, the
// length decimal without a leading zero, 8 to 32 for IPv4 and 32 to 128 for IPv6 (no `0.0.0.0/0` or near it).
func ParsePrefix(s string) (netip.Prefix, bool) {
	i := strings.LastIndexByte(s, '/')
	if i < 0 {
		return netip.Prefix{}, false
	}
	a, ok := ParseAddress(s[:i])
	n, err := strconv.Atoi(s[i+1:])
	if !ok || err != nil || strconv.Itoa(n) != s[i+1:] {
		return netip.Prefix{}, false
	}
	lo, hi := 8, 32
	if a.Is6() {
		lo, hi = 32, 128
	}
	if n < lo || n > hi {
		return netip.Prefix{}, false
	}
	if netip.PrefixFrom(a, n).Masked().Addr() != a {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, n), true
}

func prefixV(v *jcss.Value) error {
	if v.Kind != jcss.String {
		return invalid()
	}
	if len(v.Str) > jcss.DefaultStr {
		return tooBig()
	}
	if _, ok := ParsePrefix(v.Str); !ok {
		return invalid()
	}
	return nil
}

// inPrefixes: address s lies in one of the set's prefixes.
func inPrefixes(set *jcss.Value, s string) bool {
	a, ok := ParseAddress(s)
	if !ok {
		return false
	}
	for _, e := range set.Arr {
		if p, ok := ParsePrefix(e.Str); ok && p.Contains(a) {
			return true
		}
	}
	return false
}

func addressV(v *jcss.Value) error {
	if v.Kind != jcss.String {
		return invalid()
	}
	if len(v.Str) > jcss.DefaultStr {
		return tooBig()
	}
	if _, ok := ParseAddress(v.Str); !ok {
		return targetInvalid()
	}
	return nil
}

func targetV(v *jcss.Value) error {
	if v.Kind != jcss.String {
		return invalid()
	}
	if len(v.Str) > jcss.DefaultStr {
		return tooBig()
	}
	if !ParseTarget(v.Str) {
		return targetInvalid()
	}
	return nil
}

// Fingerprint is section 2's key fingerprint of an SSH wire blob.
func Fingerprint(wire []byte) string {
	s := sha256.Sum256(wire)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

func fpV() checker {
	return strV(jcss.DefaultStr, func(s string) bool {
		b, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimPrefix(s, "SHA256:"))
		return strings.HasPrefix(s, "SHA256:") && len(s) == 50 && err == nil && len(b) == 32
	})
}

// sortedBy checks that an array of objects is strictly ascending by a string member (the "sorted by" arrays of the
// object tables). Out of order is field_invalid: a schema rule, not an encoding rule (generator reading 38;
// bundle rules-unsorted had it first).
func sortedBy(v *jcss.Value, member string) error {
	for i := 1; i < len(v.Arr); i++ {
		if str(&v.Arr[i-1], member) >= str(&v.Arr[i], member) {
			return invalid()
		}
	}
	return nil
}
