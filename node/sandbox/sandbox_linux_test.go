//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// never lists calls of SPEC-node-split 6.2 that must kill, with arguments that would otherwise succeed or at
// least reach the kernel.
var never = map[string]func() (uintptr, uintptr, unix.Errno){
	"socket": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM, 0)
	},
	"connect":    func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_CONNECT, 0, 0, 0) },
	"bind":       func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_BIND, 0, 0, 0) },
	"listen":     func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_LISTEN, 0, 0, 0) },
	"accept4":    func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_ACCEPT4, 0, 0, 0, 0, 0, 0) },
	"socketpair": func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_SOCKETPAIR, 1, 1, 0, 0, 0, 0) },
	"openat": func() (uintptr, uintptr, unix.Errno) {
		p, _ := unix.BytePtrFromString("/")
		return unix.Syscall6(unix.SYS_OPENAT, uintptr(int64(cwd)), uintptrOf(p), unix.O_RDONLY, 0, 0, 0)
	},
	"execve":   func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_EXECVE, 0, 0, 0) },
	"execveat": func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_EXECVEAT, 0, 0, 0, 0, 0, 0) },
	"ptrace":   func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_PTRACE, 0, 0, 0, 0, 0, 0) },
	"process_vm_readv": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall6(unix.SYS_PROCESS_VM_READV, 1, 0, 0, 0, 0, 0)
	},
	"process_vm_writev": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall6(unix.SYS_PROCESS_VM_WRITEV, 1, 0, 0, 0, 0, 0)
	},
	"unshare": func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_UNSHARE, unix.CLONE_NEWUSER, 0, 0) },
	"setns":   func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_SETNS, 0, 0, 0) },
	"mount":   func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_MOUNT, 0, 0, 0, 0, 0, 0) },
	"bpf":     func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_BPF, 0, 0, 0) },
	"perf_event_open": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall6(unix.SYS_PERF_EVENT_OPEN, 0, 0, 0, 0, 0, 0)
	},
	"userfaultfd":    func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_USERFAULTFD, 0, 0, 0) },
	"io_uring_setup": func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0) },
	"keyctl":         func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_KEYCTL, 0, 0, 0, 0, 0, 0) },
	"add_key":        func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_ADD_KEY, 0, 0, 0, 0, 0, 0) },
	"request_key":    func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_REQUEST_KEY, 0, 0, 0, 0, 0, 0) },
	"kcmp":           func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_KCMP, 0, 0, 0, 0, 0, 0) },
	"memfd_create":   func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_MEMFD_CREATE, 0, 0, 0) },
	"personality":    func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_PERSONALITY, 0xffffffff, 0, 0) },
	"pidfd_open":     func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_PIDFD_OPEN, 1, 0, 0) },
	"pidfd_getfd":    func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_PIDFD_GETFD, 0, 0, 0) },
	"pidfd_send_signal": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall6(unix.SYS_PIDFD_SEND_SIGNAL, 0, 0, 0, 0, 0, 0)
	},
	"name_to_handle_at": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall6(unix.SYS_NAME_TO_HANDLE_AT, 0, 0, 0, 0, 0, 0)
	},
	"open_by_handle_at": func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_OPEN_BY_HANDLE_AT, 0, 0, 0) },
	"setrlimit":         func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_SETRLIMIT, 0, 0, 0) },
	"prlimit64":         func() (uintptr, uintptr, unix.Errno) { return unix.Syscall6(unix.SYS_PRLIMIT64, 0, 0, 0, 0, 0, 0) },
	"kill":              func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_KILL, 1, 0, 0) },
	"tkill":             func() (uintptr, uintptr, unix.Errno) { return unix.Syscall(unix.SYS_TKILL, 1, 0, 0) },
	// argument checks
	"clone CLONE_NEWUSER": func() (uintptr, uintptr, unix.Errno) {
		return unix.RawSyscall6(unix.SYS_CLONE, goCloneFlags|unix.CLONE_NEWUSER, 0, 0, 0, 0, 0)
	},
	"clone of a process": func() (uintptr, uintptr, unix.Errno) {
		return unix.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
	},
	"tgkill another group": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall(unix.SYS_TGKILL, uintptr(unix.Getpid()+1), 1, 0)
	},
	"prctl PR_SET_DUMPABLE": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall6(unix.SYS_PRCTL, unix.PR_SET_DUMPABLE, 1, 0, 0, 0, 0)
	},
	"setsockopt SO_BINDTODEVICE": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall6(unix.SYS_SETSOCKOPT, 1, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, 0, 0, 0)
	},
	"getsockopt with a high word": func() (uintptr, uintptr, unix.Errno) {
		return unix.Syscall6(unix.SYS_GETSOCKOPT, 1, 1<<32|unix.SOL_SOCKET, unix.SO_TYPE, 0, 0, 0)
	},
}

func uintptrOf(p *byte) uintptr { return uintptr(unsafe.Pointer(p)) }

const childEnv = "JC_SANDBOX_CHILD"

var cwd = unix.AT_FDCWD // a variable: the constant is negative

// TestMain runs the child side: confine, then do what the parent asked.
func TestMain(m *testing.M) {
	what := os.Getenv(childEnv)
	if what == "" {
		os.Exit(m.Run())
	}
	os.Exit(child(what))
}

func child(what string) int {
	if what == "which" { // diagnostic: a denied call fails with errno 1000+nr (4000: an argument check)
		if err := Prepare(32); err != nil {
			return 2
		}
		if _, err := Landlock(); err != nil {
			return 2
		}
		prog := Program(unix.SECCOMP_RET_KILL_PROCESS)
		for i := range prog {
			if prog[i].Code == retK && prog[i].K == unix.SECCOMP_RET_KILL_PROCESS {
				prog[i].K = unix.SECCOMP_RET_ERRNO | 4000
			}
		}
		prog = append(prog[:len(prog)-1],
			unix.SockFilter{Code: unix.BPF_ALU | unix.BPF_ADD | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | 1000},
			unix.SockFilter{Code: unix.BPF_RET | unix.BPF_A})
		fp := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
		if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
			uintptr(unsafe.Pointer(&fp))); e != 0 {
			return 2
		}
		what = "runtime-body"
	}
	if what == "caps" { // Prepare, then every thread's capability sets
		if err := Prepare(32); err != nil {
			return 2
		}
		tasks, _ := filepath.Glob("/proc/self/task/*/status")
		for _, f := range tasks {
			b, _ := os.ReadFile(f)
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "CapEff:") || strings.HasPrefix(l, "CapPrm:") || strings.HasPrefix(l, "CapAmb:") {
					fmt.Println(l)
				}
			}
		}
		return 0
	}
	if what == "landlock" {
		if err := Prepare(32); err != nil {
			fmt.Println("prepare:", err)
			return 2
		}
		abi, err := Landlock()
		if err != nil {
			fmt.Println("landlock:", err)
			return 2
		}
		_, err = os.Open("/")
		fmt.Printf("abi=%d open=%v\n", abi, err)
		if !errors.Is(err, unix.EACCES) {
			return 3
		}
		return 0
	}
	if what != "runtime-body" {
		if _, err := Apply(32, what == "runtime"); err != nil {
			fmt.Println("apply:", err)
			return 2
		}
	}
	if what == "runtime" || what == "runtime-body" { // what the Go runtime does in a worker: threads, timers, GC, preemption, randomness
		var wg sync.WaitGroup
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				x := make([]byte, 1<<20)
				for j := range x {
					x[j] = byte(j)
				}
				time.Sleep(10 * time.Millisecond)
			}()
		}
		for i := 0; i < 16; i++ { // new OS threads after the filter: each locked goroutine needs its own
			wg.Add(1)
			go func() {
				defer wg.Done()
				runtime.LockOSThread()
				time.Sleep(20 * time.Millisecond)
			}()
		}
		go func() { // a spinning goroutine, preempted by signal (tgkill to the own group)
			for {
			}
		}()
		wg.Wait()
		runtime.GC()
		debug.FreeOSMemory()
		time.Sleep(50 * time.Millisecond)
		fmt.Println("runtime ok")
		return 0
	}
	f, ok := never[what]
	if !ok {
		return 4
	}
	r, _, e := f()
	fmt.Printf("survived: %d %v\n", r, e)
	return 5
}

func run(t *testing.T, what string) (*os.ProcessState, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), childEnv+"="+what, "GODEBUG=updatemaxprocs=0")
	out, _ := cmd.CombinedOutput()
	return cmd.ProcessState, string(out)
}

func needLandlock(t *testing.T) {
	if LandlockABI() < 1 {
		t.Skip("Landlock is not available on this kernel")
	}
}

func TestRuntimeLivesUnderTheFilter(t *testing.T) {
	needLandlock(t)
	st, out := run(t, "runtime")
	if !st.Success() || !strings.Contains(out, "runtime ok") {
		// again with every denied call failing as errno 1000+nr (4000: an argument check), so the runtime's own
		// message names the call
		_, which := run(t, "which")
		t.Fatalf("the Go runtime did not live under the filter (%v):\n%s\nnaming run:\n%s", st, out, which)
	}
}

func TestEveryNeverAllowedCallKills(t *testing.T) {
	needLandlock(t)
	names := make([]string, 0, len(never))
	for k := range never {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			st, out := run(t, name)
			ws, _ := st.Sys().(syscall.WaitStatus)
			if !ws.Signaled() || ws.Signal() != syscall.SIGSYS {
				t.Fatalf("%s: %v, want death by SIGSYS:\n%s", name, st, out)
			}
		})
	}
}

func TestLandlockRefusesTheFilesystem(t *testing.T) {
	needLandlock(t)
	st, out := run(t, "landlock")
	if !st.Success() {
		t.Fatalf("landlock (%v):\n%s", st, out)
	}
	t.Log(strings.TrimSpace(out))
}

// TestAllowlist lists the allowlist (SPEC-node-split 6.2: a test that lists it) and checks that no call of the
// never list is in it.
func TestAllowlist(t *testing.T) {
	var names []string
	seen := map[uint32]string{}
	for _, r := range Rules() {
		if o, dup := seen[r.nr]; dup {
			t.Fatalf("%s and %s share number %d", o, r.name, r.nr)
		}
		seen[r.nr] = r.name
		names = append(names, r.name)
		if _, bad := never[r.name]; bad {
			t.Fatalf("%s is never allowed", r.name)
		}
	}
	t.Logf("%d calls on %s: %s", len(names), runtime.GOARCH, strings.Join(names, " "))
	if n := len(Program(unix.SECCOMP_RET_KILL_PROCESS)); n > 4096 {
		t.Fatalf("program of %d instructions over the kernel's limit", n)
	}
}

// TestPrepareDropsCapabilities: a worker keeps no capability, so the ambient CAP_NET_BIND_SERVICE the unit grants the
// monitor (port 22) never reaches it. Meaningful only where the test runs with a capability (root, the lab box).
func TestPrepareDropsCapabilities(t *testing.T) {
	if b, _ := os.ReadFile("/proc/self/status"); !strings.Contains(string(b), "CapEff:\t") ||
		strings.Contains(string(b), "CapEff:\t0000000000000000") {
		t.Skip("this process holds no capability to drop")
	}
	st, out := run(t, "caps")
	if !st.Success() || !strings.Contains(out, "CapEff") {
		t.Fatalf("child: %v\n%s", st, out)
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasSuffix(l, "0000000000000000") {
			t.Errorf("a capability is left after Prepare: %s", l)
		}
	}
}
