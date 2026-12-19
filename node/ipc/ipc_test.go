package ipc

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func rep(n int, c byte) []byte { return bytes.Repeat([]byte{c}, n) }

// samples is one valid message of every op, with its sender, at or near the limits where it matters.
func samples() []struct {
	m    Msg
	from Role
} {
	return []struct {
		m    Msg
		from Role
	}{
		{Hello{Build: "v0.1.0 1aaa917"}, Worker},
		{Hello{Build: "v0.1.0"}, Filter},
		{Config{HostKeys: [][]byte{rep(51, 1), rep(1312, 2)}, Kex: []string{"mlkem768x25519-sha256", "curve25519-sha256"},
			AuthAlgs: []string{"ssh-ed25519-cert-v01@openssh.com"}, AuthTries: 3, HandshakeMS: 20000, IdleS: 900, ExpectHop: true}, Monitor},
		{Config{IdleS: 60}, Monitor}, // a filter's config: empty lists
		{KexSign{Alg: "ssh-ed25519", H: rep(32, 7)}, Worker},
		{Sig{Sig: rep(83, 3)}, Monitor},
		{SigRefused{}, Monitor},
		{Auth{UserRaw: []byte("alice"), Alg: "ssh-ed25519-cert-v01@openssh.com", Cert: rep(maxCert, 9),
			UserSig: rep(maxUserSig, 4), ClientVersion: rep(maxClientVer, 'a'), Kex: "mlkem768x25519-sha256"}, Worker},
		{Auth{UserRaw: []byte{}, Alg: "a", Cert: []byte{1}, UserSig: []byte{2}, ClientVersion: []byte{}, Kex: "k",
			Hop: rep(maxHop, 5)}, Worker},
		{AuthOK{Until: 1765600000}, Monitor},
		{AuthRefused{}, Monitor},
		{Open{N: 3, Req: rep(maxReq, 'r')}, Worker},
		{Opened{N: 3, Ch: 0}, Monitor},
		{Opened{N: 0, Ch: maxCh, Pre: []byte("SSH-2.0-OpenSSH_9.9\r\n")}, Monitor},
		{OpenRefused{N: 1}, Monitor},
		{Close{Ch: 4, Why: "idle"}, Worker},
		{End{Ch: 4}, Monitor},
		{Violation{Ch: 2}, Filter},
	}
}

func same(a, b Msg) bool {
	// nil and empty byte slices are the same on the wire
	return reflect.DeepEqual(normalize(a), normalize(b))
}

func normalize(m Msg) Msg {
	switch t := m.(type) {
	case Auth:
		if len(t.UserRaw) == 0 {
			t.UserRaw = nil
		}
		if len(t.ClientVersion) == 0 {
			t.ClientVersion = nil
		}
		return t
	case Config:
		if len(t.HostKeys) == 0 {
			t.HostKeys = nil
		}
		if len(t.Kex) == 0 {
			t.Kex = nil
		}
		if len(t.AuthAlgs) == 0 {
			t.AuthAlgs = nil
		}
		return t
	}
	return m
}

func TestRoundTrip(t *testing.T) {
	ops := map[string]bool{}
	for _, s := range samples() {
		b, err := Encode(s.m, s.from)
		if err != nil {
			t.Fatalf("%s: %v", s.m.Op(), err)
		}
		if len(b) > MaxMsg {
			t.Fatalf("%s: %d bytes", s.m.Op(), len(b))
		}
		got, err := Decode(b, s.from)
		if err != nil {
			t.Fatalf("%s: decode: %v (%s)", s.m.Op(), err, b[:min(len(b), 120)])
		}
		if !same(got, s.m) {
			t.Fatalf("%s: round trip\n got %#v\nwant %#v", s.m.Op(), got, s.m)
		}
		again, _ := Encode(got, s.from)
		if !bytes.Equal(again, b) {
			t.Fatalf("%s: re-encoding differs", s.m.Op())
		}
		ops[s.m.Op()] = true
	}
	for op := range schema {
		if !ops[op] {
			t.Errorf("no sample for %s", op)
		}
	}
}

// The largest auth fits the datagram with room (SPEC-node-split 4.1: about 23 KB).
func TestLargestAuthFits(t *testing.T) {
	b, err := Encode(Auth{UserRaw: rep(maxUserRaw, 'u'), Alg: strings.Repeat("a", maxAlgName), Cert: rep(maxCert, 1),
		UserSig: rep(maxUserSig, 2), ClientVersion: rep(maxClientVer, 3), Kex: strings.Repeat("k", maxAlgName),
		Hop: rep(maxHop, 4)}, Worker)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 26000 { // with a 1024-byte user name and a 255-byte version: about 25.5 KB, under 36864
		t.Fatalf("largest auth is %d bytes", len(b))
	}
}

func TestRefusals(t *testing.T) {
	cases := []struct {
		name, msg string
		from      Role
	}{
		{"not JCS-S", `{"op": "hello","build":"x"}`, Worker},
		{"not canonical order", `{"op":"hello","build":"x"}`, Worker},
		{"no op", `{"build":"x"}`, Worker},
		{"unknown op", `{"op":"shell"}`, Worker},
		{"unknown member", `{"build":"x","op":"hello","pid":1}`, Worker},
		{"missing member", `{"op":"kex_sign"}`, Worker},
		{"wrong sender: worker sends sig", `{"op":"sig","sig":"AA=="}`, Worker},
		{"wrong sender: monitor sends hello", `{"build":"x","op":"hello"}`, Monitor},
		{"wrong sender: worker sends violation", `{"ch":1,"op":"violation"}`, Worker},
		{"wrong sender: filter sends open", `{"n":0,"op":"open","req":"eA=="}`, Filter},
		{"33-byte hash", `{"alg":"ssh-ed25519","h":"` + b64(rep(33, 1)) + `","op":"kex_sign"}`, Worker},
		{"31-byte hash", `{"alg":"ssh-ed25519","h":"` + b64(rep(31, 1)) + `","op":"kex_sign"}`, Worker},
		{"unpadded base64", `{"alg":"a","h":"` + strings.TrimRight(b64(rep(32, 1)), "=") + `","op":"kex_sign"}`, Worker},
		{"n out of range", `{"n":4,"op":"open","req":"eA=="}`, Worker},
		{"request over 1024", `{"n":0,"op":"open","req":"` + b64(rep(maxReq+1, 1)) + `"}`, Worker},
		{"empty request", `{"n":0,"op":"open","req":""}`, Worker},
		{"number for boolean", `{"auth_algs":[],"auth_tries":3,"expect_hop":1,"handshake_ms":1,"host_keys":[],"idle_s":1,"kex":[],"op":"config"}`, Monitor},
		{"string for number", `{"n":"0","op":"open","req":"eA=="}`, Worker},
		{"close why", `{"ch":1,"op":"close","why":"shell"}`, Worker},
		{"time out of range", `{"op":"auth_ok","until":1}`, Monitor},
		{"client_version over 255", `{"alg":"a","cert":"AQ==","client_version":"` + b64(rep(256, 1)) +
			`","kex":"k","op":"auth","user_raw":"","user_sig":"Ag=="}`, Worker},
		{"empty hop", `{"alg":"a","cert":"AQ==","client_version":"","hop":"","kex":"k","op":"auth","user_raw":"","user_sig":"Ag=="}`, Worker},
		{"too many host keys", `{"auth_algs":[],"auth_tries":3,"expect_hop":false,"handshake_ms":1,"host_keys":["AQ==","AQ==","AQ==","AQ==","AQ=="],"idle_s":1,"kex":[],"op":"config"}`, Monitor},
		{"over the datagram", `{"build":"` + strings.Repeat("x", MaxMsg) + `","op":"hello"}`, Worker},
	}
	for _, c := range cases {
		if _, err := Decode([]byte(c.msg), c.from); !errors.Is(err, ErrViolation) {
			t.Errorf("%s: got %v, want a violation", c.name, err)
		}
	}
}

func TestEncodeRefusesOutOfLimits(t *testing.T) {
	for _, m := range []Msg{
		KexSign{Alg: "a", H: rep(33, 1)},
		Open{N: 4, Req: []byte("x")},
		Close{Ch: 1, Why: "nope"},
		Auth{Alg: "a", Cert: []byte{1}, UserSig: []byte{1}, Kex: "k", Hop: []byte{}},
	} {
		if _, err := Encode(m, Worker); err == nil {
			t.Errorf("%s %#v encoded", m.Op(), m)
		}
	}
}
