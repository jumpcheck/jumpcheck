package ipc

import (
	"errors"
	"testing"
)

type step struct {
	send bool // the monitor sends m; otherwise the peer does
	m    Msg
}

func run(t *testing.T, g *Guard, steps []step) error {
	t.Helper()
	for i, s := range steps {
		var err error
		if s.send {
			err = g.Send(s.m)
		} else {
			err = g.Recv(s.m)
		}
		if err != nil {
			return &stepErr{i, s.m.Op(), err}
		}
	}
	return nil
}

type stepErr struct {
	i   int
	op  string
	err error
}

func (e *stepErr) Error() string { return e.op + ": " + e.err.Error() }
func (e *stepErr) Unwrap() error { return e.err }

var (
	hs    = Hello{Build: "b"}
	cfg   = Config{AuthTries: 2, HandshakeMS: 20000, IdleS: 60}
	ks    = KexSign{Alg: "ssh-ed25519", H: rep(32, 1)}
	login = []step{{false, hs}, {true, cfg}, {false, ks}, {true, Sig{Sig: []byte{1}}},
		{false, Auth{}}, {true, AuthOK{Until: 1765600000}}}
)

func TestGuardSession(t *testing.T) {
	g := NewGuard(Worker)
	steps := append(append([]step{}, login...),
		step{false, Open{N: 0}}, step{false, Open{N: 1}},
		step{true, Opened{N: 1, Ch: 0}}, step{true, OpenRefused{N: 0}},
		step{false, Open{N: 0}}, step{true, Opened{N: 0, Ch: 1}},
		step{false, KexSign{}}, step{true, Sig{}}, // a rekey
		step{false, KexSign{}}, step{true, SigRefused{}}, // over the cap: refused, not a violation (SR-14)
		step{false, Close{Ch: 0, Why: "client"}}, step{true, End{Ch: 1}},
		step{false, Close{Ch: 1, Why: "target"}}) // crossed the end: ignored
	if err := run(t, g, steps); err != nil {
		t.Fatal(err)
	}
	if g.State() != StSession || g.Channels() != 0 || g.NextCh() != 2 {
		t.Fatalf("state %s, %d channels, next %d", g.State(), g.Channels(), g.NextCh())
	}
}

func TestGuardRetryThenRefuse(t *testing.T) {
	g := NewGuard(Worker)
	steps := []step{{false, hs}, {true, cfg}, {false, ks}, {true, Sig{}},
		{false, Auth{}}, {true, AuthRefused{}}, {false, Auth{}}, {true, AuthRefused{}}}
	if err := run(t, g, steps); err != nil {
		t.Fatal(err)
	}
	if g.State() != StDead {
		t.Fatalf("after the last refusal: %s", g.State())
	}
}

// Each sequence ends in a peer message that is a violation.
func TestGuardViolations(t *testing.T) {
	afterLogin := func(extra ...step) []step { return append(append([]step{}, login...), extra...) }
	cases := map[string][]step{
		"kex_sign before hello":        {{false, ks}},
		"auth before the signature":    {{false, hs}, {true, cfg}, {false, Auth{}}},
		"second handshake signature":   {{false, hs}, {true, cfg}, {false, ks}, {true, Sig{}}, {false, ks}},
		"request while one is pending": {{false, hs}, {true, cfg}, {false, ks}, {false, Auth{}}},
		"auth beyond the tries": {{false, hs}, {true, cfg}, {false, ks}, {true, Sig{}},
			{false, Auth{}}, {true, AuthRefused{}}, {false, Auth{}}, {false, Auth{}}},
		"open before auth":             {{false, hs}, {true, cfg}, {false, ks}, {true, Sig{}}, {false, Open{}}},
		"duplicate n":                  afterLogin(step{false, Open{N: 2}}, step{false, Open{N: 2}}),
		"five opens":                   afterLogin(step{false, Open{N: 0}}, step{false, Open{N: 1}}, step{false, Open{N: 2}}, step{false, Open{N: 3}}, step{false, Open{N: 0}}),
		"close of an unopened channel": afterLogin(step{false, Close{Ch: 0, Why: "client"}}),
		"close twice": afterLogin(step{false, Open{}}, step{true, Opened{}}, step{false, Close{Ch: 0, Why: "client"}},
			step{false, Close{Ch: 0, Why: "client"}}),
		"hello again": afterLogin(step{false, hs}),
		"close after end twice": afterLogin(step{false, Open{}}, step{true, Opened{}}, step{true, End{Ch: 0}},
			step{false, Close{Ch: 0, Why: "client"}}, step{false, Close{Ch: 0, Why: "client"}}),
		"worker sends violation": {{false, Violation{}}},
	}
	for name, steps := range cases {
		g := NewGuard(Worker)
		err := run(t, g, steps)
		var se *stepErr
		if !errors.As(err, &se) || !errors.Is(err, ErrViolation) || se.i != len(steps)-1 {
			t.Errorf("%s: got %v, want a violation at the last step", name, err)
			continue
		}
		if g.State() != StDead {
			t.Errorf("%s: state %s after a violation", name, g.State())
		}
		if g.Recv(hs) == nil {
			t.Errorf("%s: a killed peer's next message was accepted", name)
		}
	}
}

// Monitor-side mistakes are errors, not violations: the guard keeps the monitor to the protocol too.
func TestGuardMonitorDiscipline(t *testing.T) {
	cases := map[string][]step{
		"config without hello":           {{true, cfg}},
		"auth_ok before auth":            {{false, hs}, {true, cfg}, {false, ks}, {true, Sig{}}, {true, AuthOK{}}},
		"sig_refused in the handshake":   {{false, hs}, {true, cfg}, {false, ks}, {true, SigRefused{}}},
		"open answer behind a rekey":     append(append([]step{}, login...), step{false, Open{}}, step{false, KexSign{}}, step{true, Opened{}}),
		"opened with the wrong channel":  append(append([]step{}, login...), step{false, Open{}}, step{true, Opened{Ch: 5}}),
		"end of a closed channel":        append(append([]step{}, login...), step{true, End{Ch: 0}}),
		"config with zero tries":         {{false, hs}, {true, Config{}}},
		"monitor sends a worker message": {{false, hs}, {true, Open{}}},
	}
	for name, steps := range cases {
		g := NewGuard(Worker)
		err := run(t, g, steps)
		var se *stepErr
		if !errors.As(err, &se) || errors.Is(err, ErrViolation) || se.i != len(steps)-1 {
			t.Errorf("%s: got %v, want a monitor error at the last step", name, err)
		}
	}
}

func TestGuardFilter(t *testing.T) {
	g := NewGuard(Filter)
	if err := run(t, g, []step{{false, hs}, {true, Config{IdleS: 60}}, {false, Violation{Ch: 3}}}); err != nil {
		t.Fatal(err)
	}
	if err := g.Recv(Violation{Ch: 3}); !errors.Is(err, ErrViolation) {
		t.Fatalf("second violation notice: %v", err)
	}
	g = NewGuard(Filter)
	if err := run(t, g, []step{{false, hs}, {true, Config{}}, {false, Open{}}}); !errors.Is(err, ErrViolation) {
		t.Fatalf("filter sending open: %v", err)
	}
}
