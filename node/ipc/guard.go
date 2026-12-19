package ipc

import "fmt"

// State is a worker's or filter's state of SPEC-node-split section 4.6.
type State uint8

// Worker states, then the filter's; Dead means the monitor kills the process.
const (
	StNew State = iota + 1
	StHandshake
	StAuth
	StSession
	StRun // filter
	StDead
)

func (s State) String() string {
	return [...]string{"", "new", "handshake", "auth", "session", "run", "dead"}[s]
}

// Guard is the monitor's view of one worker's or filter's IPC: which messages it may send in its state, which
// requests are outstanding, which channels are open (section 4.1 and 4.6). Recv checks what the peer sent; an error
// wraps ErrViolation and leaves the guard Dead. Send checks what the monitor is about to answer; an error there is
// a bug in the monitor, never the peer's fault. A Guard is not safe for concurrent use.
type Guard struct {
	peer      Role
	st        State
	authTries uint64 // from the config sent
	authUsed  uint64
	kexSigned bool            // the handshake signature was asked for
	pending   string          // the outstanding request other than open ("" for none)
	opens     map[uint64]bool // outstanding open requests by n
	chans     map[uint64]bool // open channels
	ended     map[uint64]bool // channels the monitor ended: a crossing close from the worker is not a violation
	nextCh    uint64          // the next channel number the monitor assigns (MW-8)
	violated  bool            // a filter's violation notice was seen
}

// NewGuard starts the guard for a peer, Worker or Filter.
func NewGuard(peer Role) *Guard {
	return &Guard{peer: peer, st: StNew, opens: map[uint64]bool{}, chans: map[uint64]bool{}, ended: map[uint64]bool{}}
}

// State is the current state.
func (g *Guard) State() State { return g.st }

// Open reports whether channel ch is open.
func (g *Guard) Open(ch uint64) bool { return g.chans[ch] }

// Channels is the number of open channels.
func (g *Guard) Channels() int { return len(g.chans) }

// Outstanding is the number of open requests not yet answered.
func (g *Guard) Outstanding() int { return len(g.opens) }

// NextCh is the channel number the monitor gives the next `opened`.
func (g *Guard) NextCh() uint64 { return g.nextCh }

func (g *Guard) kill(format string, a ...any) error {
	g.st = StDead
	return violation(format, a...)
}

// Recv checks a message the peer sent.
func (g *Guard) Recv(m Msg) error {
	if g.st == StDead {
		return violation("message after the peer was killed")
	}
	op := m.Op()
	if want := senders[op]; want != 0 && want != g.peer || want == 0 && g.peer == Monitor {
		return g.kill("%s may not send %s", g.peer, op)
	}
	if IsRequest(op) && op != "open" && g.pending != "" {
		return g.kill("%s while %s is outstanding", op, g.pending)
	}
	switch g.peer {
	case Filter:
		switch {
		case g.st == StNew && op == "hello":
			g.pending = op
			return nil
		case g.st == StRun && op == "violation" && !g.violated:
			g.violated = true
			return nil
		}
		return g.kill("filter sent %s in state %s", op, g.st)
	}
	switch g.st {
	case StNew:
		if op == "hello" {
			g.pending = op
			return nil
		}
	case StHandshake:
		if op == "kex_sign" && !g.kexSigned {
			g.kexSigned, g.pending = true, op
			return nil
		}
	case StAuth:
		if op == "auth" {
			if g.authUsed >= g.authTries {
				return g.kill("auth beyond %d tries", g.authTries)
			}
			g.authUsed++
			g.pending = op
			return nil
		}
	case StSession:
		switch t := m.(type) {
		case Open:
			if len(g.opens) >= maxOpensInFly {
				return g.kill("a fifth open in flight")
			}
			if g.opens[t.N] {
				return g.kill("open n=%d is already outstanding", t.N)
			}
			g.opens[t.N] = true
			return nil
		case Close:
			if g.ended[t.Ch] { // it crossed the monitor's end (section 4.5): accepted once, ignored
				delete(g.ended, t.Ch)
				return nil
			}
			if !g.chans[t.Ch] {
				return g.kill("close of channel %d, which is not open", t.Ch)
			}
			delete(g.chans, t.Ch)
			return nil
		case KexSign: // a rekey; the monitor's cap decides between sig and sig_refused
			g.pending = op
			return nil
		}
	}
	return g.kill("%s in state %s", op, g.st)
}

// Send checks an answer or notice the monitor is about to send, and moves the state on.
func (g *Guard) Send(m Msg) error {
	if g.st == StDead {
		return fmt.Errorf("ipc: send to a killed peer")
	}
	op := m.Op()
	if senders[op] != Monitor {
		return fmt.Errorf("ipc: the monitor does not send %s", op)
	}
	answers := func(req string) error {
		if g.pending != req {
			return fmt.Errorf("ipc: %s without an outstanding %s (outstanding: %q)", op, req, g.pending)
		}
		g.pending = ""
		return nil
	}
	switch t := m.(type) {
	case Config:
		if err := answers("hello"); err != nil {
			return err
		}
		if g.peer == Filter {
			g.st = StRun
			return nil
		}
		if t.AuthTries == 0 {
			return fmt.Errorf("ipc: config with auth_tries 0")
		}
		g.authTries, g.st = t.AuthTries, StHandshake
		return nil
	case Sig:
		if err := answers("kex_sign"); err != nil {
			return err
		}
		if g.st == StHandshake {
			g.st = StAuth
		}
		return nil
	case SigRefused:
		if g.st != StSession {
			return fmt.Errorf("ipc: sig_refused outside a session (the handshake signature is answered or the worker killed)")
		}
		return answers("kex_sign")
	case AuthOK:
		if err := answers("auth"); err != nil {
			return err
		}
		g.st = StSession
		return nil
	case AuthRefused:
		if err := answers("auth"); err != nil {
			return err
		}
		if g.authUsed >= g.authTries {
			g.st = StDead // the last refusal ends the worker (section 4.6)
		}
		return nil
	case Opened:
		if err := g.answerOpen(t.N); err != nil {
			return err
		}
		if t.Ch != g.nextCh {
			return fmt.Errorf("ipc: opened ch %d, the next channel is %d", t.Ch, g.nextCh)
		}
		g.chans[t.Ch] = true
		g.nextCh++
		return nil
	case OpenRefused:
		return g.answerOpen(t.N)
	case End:
		if !g.chans[t.Ch] {
			return fmt.Errorf("ipc: end of channel %d, which is not open", t.Ch)
		}
		delete(g.chans, t.Ch)
		g.ended[t.Ch] = true
		return nil
	}
	return fmt.Errorf("ipc: %s in state %s", op, g.st)
}

// answerOpen: an open answer needs its request, and waits for any other outstanding request (section 4.1).
func (g *Guard) answerOpen(n uint64) error {
	if g.st != StSession {
		return fmt.Errorf("ipc: open answer in state %s", g.st)
	}
	if !g.opens[n] {
		return fmt.Errorf("ipc: open answer for n=%d, which is not outstanding", n)
	}
	if g.pending != "" {
		return fmt.Errorf("ipc: open answer while %s is outstanding; answer that first", g.pending)
	}
	delete(g.opens, n)
	return nil
}
