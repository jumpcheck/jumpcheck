package main

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// Z5: a named listen address that cannot be bound at start is retried with a growing wait and reported each time;
// when it becomes free the node listens on exactly that address. An address the host does not have is retried
// until the context ends and is never replaced by a wildcard or another address.
func TestListenRetry(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := held.Addr().String()
	var mu sync.Mutex
	var waits []time.Duration
	go func() { time.Sleep(120 * time.Millisecond); held.Close() }()
	l := listenRetry(context.Background(), addr, 20*time.Millisecond, 50*time.Millisecond,
		func(attempt int64, wait time.Duration, err error) {
			mu.Lock()
			defer mu.Unlock()
			if attempt != int64(len(waits)+1) || err == nil {
				t.Errorf("attempt %d after %d reports, err %v", attempt, len(waits), err)
			}
			waits = append(waits, wait)
		})
	if l == nil {
		t.Fatal("no listener after the address became free")
	}
	defer l.Close()
	if got := l.Addr().String(); got != addr {
		t.Fatalf("listening on %s, want exactly %s", got, addr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(waits) < 2 || waits[0] != 20*time.Millisecond || waits[1] != 40*time.Millisecond {
		t.Fatalf("waits %v: want 20ms, 40ms, then at most 50ms", waits)
	}
	for _, w := range waits[2:] {
		if w != 50*time.Millisecond {
			t.Fatalf("waits %v: the wait passed its cap", waits)
		}
	}

	// 192.0.2.1 (TEST-NET-1) is on no interface: the bind fails every time and nothing else is bound instead
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	n := 0
	if l := listenRetry(ctx, "192.0.2.1:2222", 20*time.Millisecond, 40*time.Millisecond,
		func(int64, time.Duration, error) { n++ }); l != nil {
		l.Close()
		t.Fatalf("bound %s for an address the host does not have", l.Addr())
	}
	if n < 2 {
		t.Fatalf("%d retries reported, want several", n)
	}
}
