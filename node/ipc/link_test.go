package ipc

import (
	"errors"
	"io"
	"net"
	"testing"
)

func TestPipePort(t *testing.T) {
	a, b := Pipe()
	mon, wrk := NewPort(a, Monitor, Worker), NewPort(b, Worker, Monitor)
	if err := wrk.Send(Hello{Build: "x"}, nil); err != nil {
		t.Fatal(err)
	}
	m, c, err := mon.Recv()
	if err != nil || c != nil || m.(Hello).Build != "x" {
		t.Fatalf("%v %v %v", m, c, err)
	}
	x, y := net.Pipe()
	defer y.Close()
	if err := mon.Send(Opened{N: 1, Ch: 0}, x); err != nil {
		t.Fatal(err)
	}
	m, c, err = wrk.Recv()
	if err != nil || c != x || m.(Opened).N != 1 {
		t.Fatalf("%v %v %v", m, c, err)
	}
	// a misdirected message is a violation, and its attached socket is closed
	p, q := net.Pipe()
	_ = a.Send([]byte(`{"build":"x","op":"hello"}`), p)
	if _, _, err := wrk.Recv(); !errors.Is(err, ErrViolation) {
		t.Fatalf("monitor-sent hello: %v", err)
	}
	if _, err := q.Write([]byte{1}); err == nil {
		t.Fatal("the attached socket of a refused message is still open")
	}
	// sent before the close, then EOF
	_ = wrk.Send(Close{Ch: 0, Why: "client"}, nil)
	_ = wrk.Close()
	if m, _, err := mon.Recv(); err != nil || m.Op() != "close" {
		t.Fatalf("queued message lost: %v %v", m, err)
	}
	if _, _, err := mon.Recv(); err != io.EOF {
		t.Fatalf("after close: %v", err)
	}
	if err := mon.Send(End{Ch: 0}, nil); err == nil {
		t.Fatal("send on a closed link")
	}
}
