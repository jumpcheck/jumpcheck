package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// L4: control characters, newlines, text shaped like a record and oversized values, in the places a client
// chooses freely (its version string, its SSH user name, the target of an open), cannot forge a leaf or break a
// reader of the log. They reach the log only as base64 of bounded length inside a sealed leaf: the log still has
// one leaf per line, verifies against its checkpoint, every leaf passes the format's verifier, and no record
// exists that the node did not write. The certificate's principal is not free text: the format refuses a
// principal outside its grammar (formats/objects, vectors of section 6).
func TestHostileTextCannotForgeARecord(t *testing.T) {
	s := newSealedLab(t)
	forged := `","kind":"open_ok","t":1}` + "\x7f\xff\xfe"
	version := "SSH-2.0-x" + forged // 8-bit and quote characters; the SSH layer itself refuses bytes below 32
	login := func(version, user string) (*ssh.Client, error) {
		sg := s.signer("ok")
		c1, err := ssh.Dial("tcp", s.addr["node-1"], clientConfig(sg))
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { c1.Close() })
		hop, err := c1.Dial("tcp", "10.0.2.10:22")
		if err != nil {
			return nil, err
		}
		cfg := clientConfig(sg)
		cfg.ClientVersion, cfg.User = version, user
		cc, chans, reqs, err := ssh.NewClientConn(hop, "10.0.2.10:22", cfg)
		if err != nil {
			return nil, err
		}
		return ssh.NewClient(cc, chans, reqs), nil
	}
	c3, err := login(version, "alice\n{\"kind\":\"auth_ok\"}\x00\x1b[2J")
	if err != nil {
		t.Fatal(err)
	}
	hosts := []string{
		"10.0.3.10\n{\"v\":1,\"kind\":\"open_ok\"}",
		"plc\x00\r\n\x1b[31m ",
		`"}]},"ct":"AAAA","idx":0`,
		strings.Repeat("A", 60000),
		string(bytes.Repeat([]byte{0xff, 0x00, '\n'}, 300)),
	}
	type direct struct {
		Host  string
		Port  uint32
		OHost string
		OPort uint32
	}
	sent := [][]byte{}
	for _, h := range hosts {
		raw := ssh.Marshal(direct{h, 22, "127.0.0.1\n", 1})
		sent = append(sent, raw)
		if ch, _, err := c3.OpenChannel("direct-tcpip", raw); err == nil {
			ch.Close()
			t.Fatalf("a hostile target opened: %q", h[:20])
		}
	}
	junk := bytes.Repeat([]byte{'\n', '{', 0}, 40) // not a direct-tcpip payload at all
	sent = append(sent, junk)
	if ch, _, err := c3.OpenChannel("direct-tcpip", junk); err == nil {
		ch.Close()
		t.Fatal("a malformed open was accepted")
	}
	c3.Close()
	if c, err := login("SSH-2.0-"+strings.Repeat("v", 200), "alice"); err != nil { // oversized: left out, not cut
		t.Fatal(err)
	} else {
		c.Close()
	}
	time.Sleep(300 * time.Millisecond)

	if rep := s.verified(); !rep.OK() || rep.Covered != rep.Leaves {
		t.Fatalf("verify: %+v", rep)
	}
	b, err := os.ReadFile(filepath.Join(s.dir, "leaves.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if lines := uint64(bytes.Count(b, []byte("\n"))); lines != s.log.Load().Size() {
		t.Fatalf("%d lines for %d leaves", lines, s.log.Load().Size())
	}
	for _, c := range b {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			t.Fatalf("byte %#x in the stored log", c)
		}
	}
	recs := s.opened() // every leaf through the format's verifier
	if len(recs["open_ok"]) != 0 || len(recs["auth_ok"]) != 2 || len(recs["open_refused"]) != len(sent) {
		t.Fatalf("auth_ok %d, open_ok %d, open_refused %d (sent %d)", len(recs["auth_ok"]), len(recs["open_ok"]),
			len(recs["open_refused"]), len(sent))
	}
	dec := func(s string) []byte {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("not base64: %q", s)
		}
		return raw
	}
	for i, r := range recs["open_refused"] {
		v, _ := r.Get("target_raw")
		raw := dec(v.Str)
		want := sent[i]
		if len(want) > 128 {
			want = want[:128]
		}
		if !bytes.Equal(raw, want) {
			t.Fatalf("refusal %d: target_raw is not the first 128 bytes of what was sent", i)
		}
	}
	if v, _ := recs["auth_ok"][0].Get("client_version"); string(dec(v.Str)) != version {
		t.Fatalf("client_version %q", dec(v.Str))
	}
	if _, ok := recs["auth_ok"][1].Get("client_version"); ok {
		t.Fatal("an oversized client version was recorded")
	}
	// the clear form of the same records (the node binary's -records file, the lab's copy): one JSON line each
	for _, r := range s.records["node-3"] {
		line, err := json.Marshal(r)
		if err != nil || bytes.ContainsAny(line, "\n\r\x00") {
			t.Fatalf("record does not encode as one line: %v", err)
		}
		var back map[string]any
		if json.Unmarshal(line, &back) != nil || back["kind"] != r["kind"] {
			t.Fatalf("record does not read back: %s", line)
		}
		if _, ok := r["user"]; ok {
			t.Fatal("the SSH user name, which the client chooses, is recorded")
		}
	}
}
