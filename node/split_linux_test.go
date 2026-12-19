//go:build linux

package node

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jumpcheck/jumpcheck/node/ipc"
)

// MW-5, P4: once the monitor closes a child's link, a child still up after the grace is killed.
func TestKillAfterGrace(t *testing.T) {
	old := killGrace
	killGrace = 200 * time.Millisecond
	defer func() { killGrace = old }()
	cmd := exec.Command(os.Args[0], "sleeper")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	a, _ := ipc.Pipe()
	r := reaped(cmd, a)
	done := make(chan error, 1)
	go func() { done <- r.wait() }()
	start := time.Now()
	r.link.Close()
	select {
	case err := <-done:
		ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("child ended with %v, want SIGKILL", err)
		}
		if d := time.Since(start); d < killGrace {
			t.Fatalf("killed after %v, before the grace", d)
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the child outlived its link")
	}
}

// monitorHarness is a monitor process for TestMonitorDeathTakesEveryChild: it starts two children through the
// process split (the spawner thread, separation and Pdeathsig of a real node) whose role ignores end of file, says
// "ready", and waits to be killed.
func monitorHarness() int {
	sp, _, err := ProcessSplit(SplitOptions{trap: true, noNS: os.Getenv("JC_TEST_SPLIT") == "procuid",
		WorkerUID: 65534, WorkerGID: 65534, role: "sleeper"})
	if err != nil {
		fmt.Println("harness:", err)
		return 1
	}
	for range 2 {
		a, b, err := connPair()
		if err != nil {
			return 1
		}
		defer b.Close()
		if _, _, err := sp.Start(a); err != nil {
			fmt.Println("harness:", err)
			return 1
		}
	}
	fmt.Println("ready")
	select {}
}

// P4, SR-7: the monitor killed while its children ignore end of file; every child is gone within 5 s (Pdeathsig).
// The restart that follows writes unclosed (TestUnclosedAfterRestart).
func TestMonitorDeathTakesEveryChild(t *testing.T) {
	switch os.Getenv("JC_TEST_SPLIT") {
	case "proc", "procuid":
	default:
		t.Skip("needs worker processes: JC_TEST_SPLIT=proc or procuid")
	}
	h := exec.Command(os.Args[0], "monitor")
	out, err := h.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Start(); err != nil {
		t.Fatal(err)
	}
	defer h.Process.Kill()
	if line, _ := bufio.NewReader(out).ReadString('\n'); strings.TrimSpace(line) != "ready" {
		t.Fatalf("harness: %q", line)
	}
	kids := children(h.Process.Pid)
	if len(kids) != 2 {
		t.Fatalf("children of the monitor: %v, want 2", kids)
	}
	_ = h.Process.Kill()
	_ = h.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for _, k := range kids {
		for alive(k) {
			if time.Now().After(deadline) {
				t.Fatalf("child %d outlived its monitor by 5 s", k)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// children lists the processes whose parent is pid.
func children(pid int) []int {
	var out []int
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		k, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if ppid, _ := stat(k); ppid == pid {
			out = append(out, k)
		}
	}
	return out
}

// alive is false once pid is gone or a zombie nobody reaped.
func alive(pid int) bool {
	_, state := stat(pid)
	return state != "" && state != "Z"
}

// stat reads the parent and the state of pid from /proc/<pid>/stat; zero and "" when it is gone.
func stat(pid int) (int, string) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, ""
	}
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+2:])
	if len(f) < 2 {
		return 0, ""
	}
	ppid, _ := strconv.Atoi(f[1])
	return ppid, f[0]
}
