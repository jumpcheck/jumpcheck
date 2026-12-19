package ipc

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzDecode: any datagram from any role either is refused as a violation or decodes to a message whose encoding is
// the same bytes (the wire form is canonical, so the decoder accepts exactly one text per message).
func FuzzDecode(f *testing.F) {
	for _, s := range samples() {
		b, err := Encode(s.m, s.from)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b, uint8(s.from))
	}
	f.Add([]byte(`{"op":"hello"}`), uint8(Worker))
	f.Fuzz(func(t *testing.T, data []byte, r uint8) {
		from := Role(r%3 + 1)
		m, err := Decode(data, from)
		if err != nil {
			if !errors.Is(err, ErrViolation) {
				t.Fatalf("refusal is not a violation: %v", err)
			}
			return
		}
		b, err := Encode(m, from)
		if err != nil {
			t.Fatalf("accepted %q but cannot encode it: %v", data, err)
		}
		if !bytes.Equal(b, data) {
			t.Fatalf("accepted a non-canonical text:\n in %q\nout %q", data, b)
		}
	})
}

// FuzzGuard: a sequence of datagrams (split at 0x00, which JCS-S text never holds) from a worker or filter, with the
// monitor answering every request it may. The guard never panics, a refused message leaves it Dead, and it never
// holds more than 4 opens or a channel it did not open.
func FuzzGuard(f *testing.F) {
	var seq []byte
	for _, s := range login {
		if !s.send {
			b, _ := Encode(s.m, Worker)
			seq = append(append(seq, b...), 0)
		}
	}
	f.Add(seq, true)
	f.Fuzz(func(t *testing.T, data []byte, worker bool) {
		peer := Filter
		if worker {
			peer = Worker
		}
		g := NewGuard(peer)
		for _, part := range bytes.Split(data, []byte{0}) {
			m, err := Decode(part, peer)
			if err != nil {
				continue // the transport kills on this; the guard never sees it
			}
			if err := g.Recv(m); err != nil {
				if g.State() != StDead {
					t.Fatalf("refused %s but state is %s", m.Op(), g.State())
				}
				return
			}
			answer(g, m)
			if g.Outstanding() > maxOpensInFly {
				t.Fatalf("%d opens outstanding", g.Outstanding())
			}
		}
	})
}

// answer is a monitor that grants what it may.
func answer(g *Guard, m Msg) {
	switch t := m.(type) {
	case Hello:
		_ = g.Send(Config{AuthTries: 3, IdleS: 60})
	case KexSign:
		_ = g.Send(Sig{Sig: []byte{1}})
	case Auth:
		_ = g.Send(AuthOK{Until: 1765600000})
	case Open:
		if t.N%2 == 0 {
			_ = g.Send(Opened{N: t.N, Ch: g.NextCh()})
		} else {
			_ = g.Send(OpenRefused{N: t.N})
		}
	}
}
