package node

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/formats/objects"
	"github.com/jumpcheck/jumpcheck/formats/reason"
	"github.com/jumpcheck/jumpcheck/internal/vecgen"
)

func knownCodes() map[string]bool {
	known := map[string]bool{}
	for _, c := range reason.All {
		known[c] = true
	}
	return known
}

// ticketOf is the ticket a lab kit certificate carries (the extension's data without its length prefix).
func ticketOf(t testing.TB, kit map[string][]byte, name string) []byte {
	c, err := objects.ParseCert(labCert(t, kit, name), false)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := c.Extension(objects.ExtTicket)
	if len(d) < 4 || int(binary.BigEndian.Uint32(d)) != len(d)-4 {
		t.Fatalf("certificate %s carries no ticket", name)
	}
	return d[4:]
}

// labCert is a lab kit certificate as wire bytes.
func labCert(t testing.TB, kit map[string][]byte, name string) []byte {
	f := strings.Fields(string(kit["client/"+name+"-cert.pub"]))
	if len(f) < 2 {
		t.Fatalf("no certificate %s in the kit", name)
	}
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signedContent is what a ticket's approvers sign: its fleets, its route and each segment's payload, without the
// signature entries. An entry that does not verify is ignored when enough others do (SPEC-formats SF-7), so two
// tickets that differ only in such an entry are the same ticket. "" when the bytes are not a ticket's shape.
func signedContent(ticket []byte) string {
	var tk struct {
		Fleets   json.RawMessage `json:"fleets"`
		Route    json.RawMessage `json:"route"`
		Segments []string        `json:"segments"`
	}
	if json.Unmarshal(ticket, &tk) != nil {
		return ""
	}
	out := string(tk.Fleets) + "\n" + string(tk.Route)
	for _, sg := range tk.Segments {
		raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(sg, "="))
		if err != nil {
			return ""
		}
		var seg struct {
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(raw, &seg) != nil {
			return ""
		}
		out += "\n" + string(seg.Payload)
	}
	return out
}

// FuzzTicket (X3): arbitrary bytes as the ticket of a certificate whose CA and user signatures hold, so the ticket
// checks are reached. Never a panic, every refusal carries a registry code, and only a ticket the kit's approvers
// signed is ever admitted: its signed content is one of theirs, byte for byte (signature entries that do not verify
// may differ, SF-7).
func FuzzTicket(f *testing.F) {
	// A fixed instant: the kit's keys are fixed, so with the wall clock every run would sign new tickets and a
	// cached input from an earlier run would be a signed ticket this run does not know.
	const now = int64(1797000000)
	kit := vecgen.LabKit(now, 3600)
	probe := vecgen.LabTicketProbe(now)
	good := ticketOf(f, kit, "ok")
	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add(append(append([]byte{}, good...), good...))
	f.Add([]byte{})
	f.Add([]byte(`{"v":1}`))
	signed := map[string]bool{signedContent(good): true} // the signed content of every ticket the kit's approvers signed
	for _, n := range []string{"one-approval", "reordered", "short-ticket", "modbus", "rdp", "https", "vnc"} {
		tk := ticketOf(f, kit, n)
		signed[signedContent(tk)] = true
		f.Add(tk)
	}
	// Seven contents for eight tickets: one-approval is ok's ticket with one of its two approver signatures.
	if signed[""] || len(signed) != 7 {
		f.Fatalf("signedContent finds %d contents in the kit's tickets, want 7: it does not read the ticket format",
			len(signed))
	}
	known := knownCodes()
	sid := bytes.Repeat([]byte{7}, 32)
	// The state is loaded once (Load is about 20 ms, ten times an Auth call): Auth changes it only on success, by
	// recording the session id and the session, and both are undone after each call so every input meets the same
	// state (a recorded session id would make the next admission a replay).
	st, err := Load(kit["nodes/node-1/node.json"], now)
	if err != nil {
		f.Fatal(err)
	}
	session := st.Node.Session
	auth := func(ticket []byte) error {
		cert, sig := probe(sid, ticket)
		err := objects.Auth(st, objects.AuthRequest{Cert: cert, SID: sid, UserSig: sig, Source: "10.30.0.5", User: "alice"})
		delete(st.Node.SIDs, string(sid))
		st.Node.Session = session
		return err
	}
	if err := auth(good); err != nil { // the probe really reaches past the ticket checks
		f.Fatalf("the kit's own ticket is refused through the probe: %v", err)
	}
	f.Fuzz(func(t *testing.T, ticket []byte) {
		err := auth(ticket)
		if err == nil {
			if c := signedContent(ticket); c == "" || !signed[c] {
				t.Fatalf("a ticket the approvers did not sign was admitted (%d bytes)", len(ticket))
			}
			return
		}
		if !known[reason.Of(err)] {
			t.Fatalf("refusal without a registry code: %v", err)
		}
	})
}

// pipeListener hands in-memory connections to a node: a fuzz run over TCP uses up the machine's local ports.
type pipeListener struct{ ch chan net.Conn }

func (p *pipeListener) Accept() (net.Conn, error) {
	c, ok := <-p.ch
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (p *pipeListener) Close() error   { return nil }
func (p *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22} }

// pipeConn is the node's end: it reports a TCP source and tells when the node closed it.
type pipeConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (p *pipeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}
func (p *pipeConn) Close() error {
	p.once.Do(func() { close(p.done) })
	return p.Conn.Close()
}

// FuzzPackets (X3): arbitrary bytes on a node's listener before any login: banner, hop frame, key exchange and
// authentication packets as the SSH library and the node's own banner reader parse them. The node never panics
// (its handler would count one), it closes the connection when the client goes away, and it still serves after.
func FuzzPackets(f *testing.F) {
	l := newLab(f, time.Now().Unix(), func(_ string, c *Config) { c.Limits.Handshake = 2 * time.Second })
	n := l.nodes["node-1"]
	ln := &pipeListener{ch: make(chan net.Conn)}
	go func() { _ = n.Serve(ln) }()
	f.Add([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x0c\x0a\x14" + strings.Repeat("\x00", 10)))
	f.Add([]byte("SSH-2.0-x\r\n\xff\xff\xff\xff"))
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x00\x01\x00"))
	f.Add([]byte("SSH-1.99-x\r\n"))
	f.Add([]byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\nSSH-2.0-x\r\n"))
	f.Add([]byte("JCH1\x00\x02{}SSH-2.0-x\r\n"))
	f.Add([]byte{})
	panics := func() int64 {
		var k int64
		n.Counters.Range(func(key, _ any) bool {
			if strings.HasPrefix(key.(string), "panic:") {
				k++
			}
			return true
		})
		return k
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		client, server := net.Pipe()
		pc := &pipeConn{Conn: server, done: make(chan struct{})}
		ln.ch <- pc
		go func() { _, _ = io.Copy(io.Discard, client) }()
		_ = client.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, _ = client.Write(data)
		client.Close()
		select {
		case <-pc.done:
		case <-time.After(10 * time.Second):
			t.Fatal("the node kept a connection its client had closed")
		}
		if k := panics(); k != 0 {
			t.Fatalf("the node's handler panicked (%d)", k)
		}
	})
	if c, err := l.reach("ok"); err != nil { // still serving after the seeds
		f.Fatalf("the node no longer serves: %v", err)
	} else {
		c.Close()
	}
}
