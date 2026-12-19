//go:build linux

package node

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/jumpcheck/jumpcheck/node/ipc"
	"github.com/jumpcheck/jumpcheck/node/sandbox"
	"golang.org/x/sys/unix"
)

// Exit statuses of a worker process, read by the monitor.
const (
	exitOK       = 0
	exitFault    = 1
	exitSandbox  = 2
	exitBanner   = 3
	workerGODEBG = "GODEBUG=updatemaxprocs=0" // no periodic cgroup reads: the worker opens no file (6.1)
)

type separation int

const (
	sepNone separation = iota
	sepNS
	sepUID
)

type spawner struct {
	exe    *os.File
	sep    separation
	uid    int
	gid    int
	nofile int
	mode   string // the worker's confinement argument: sandbox, trap, none
	role   string // the child's role: worker, or in tests another (TestMonitorDeathTakesEveryChild)
}

// ProcessSplit runs each worker as a process of this same binary (SPEC-node-split 2, 3 and 6): started from the
// executable opened once at start, with three descriptors (client, IPC, stderr pipe), the role and its limits as
// arguments, a fixed environment, SIGKILL when the monitor dies, separated from every other worker, and confined
// before it reads anything. The isolation probe runs first; without seccomp, Landlock or separation the split is
// refused (sandbox_unavailable), unless Unsandboxed.
func ProcessSplit(o SplitOptions) (*Split, Isolation, error) {
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, Isolation{}, fmt.Errorf("process split: %w", err)
	}
	if o.Channels <= 0 {
		o.Channels = 16
	}
	sp := &spawner{exe: exe, nofile: o.Channels + 8, mode: "sandbox", role: "worker"}
	if o.role != "" {
		sp.role = o.role
	}
	if o.trap {
		sp.mode = "trap"
	}
	iso := Isolation{Mode: "dev_unsandboxed"}
	if o.Unsandboxed {
		sp.mode = "none"
	} else if iso, sp.sep, err = probe(sp, o); err != nil {
		exe.Close()
		return nil, iso, err
	}
	if sp.sep == sepUID {
		sp.uid, sp.gid = o.WorkerUID, o.WorkerGID
	}
	reqs := make(chan spawnReq)
	go sp.loop(reqs) // one locked thread starts every child, so Pdeathsig follows the monitor (SR-7)
	do := func(r spawnReq) (ipc.Link, func() error, error) {
		r.done = make(chan spawnRes, 1)
		reqs <- r
		res := <-r.done
		return res.link, res.wait, res.err
	}
	return &Split{procs: true,
		Start: func(client net.Conn) (ipc.Link, func() error, error) { return do(spawnReq{client: client}) },
		filterStart: func(target, peer net.Conn, ch uint64) (ipc.Link, func() error, error) {
			return do(spawnReq{filter: &filterReq{target: target, peer: peer, ch: ch}})
		}}, iso, nil
}

type spawnReq struct {
	client net.Conn
	filter *filterReq
	done   chan spawnRes
}

// filterReq starts a filter (SPEC-node-split 5): descriptor 0 the target, 3 its end of the pipe to the worker.
type filterReq struct {
	target, peer net.Conn
	ch           uint64
}

type spawnRes struct {
	link ipc.Link
	wait func() error
	err  error
}

func (sp *spawner) loop(reqs chan spawnReq) {
	runtime.LockOSThread() // never unlocked: the thread lives as long as the monitor
	for r := range reqs {
		if r.filter != nil {
			r.done <- sp.spawnFilter(r.filter)
		} else {
			r.done <- sp.spawnWorker(r.client)
		}
	}
	runtime.KeepAlive(sp.exe)
}

// path is the executable opened at start; exe is used on every spawn, so the file (and its descriptor) stays live:
// a collected *os.File closes its descriptor, and the number would then name whatever the process opens next.
func (sp *spawner) path() string { return fmt.Sprintf("/proc/self/fd/%d", sp.exe.Fd()) }

func (sp *spawner) attr(sep separation) *syscall.SysProcAttr {
	a := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	switch sep {
	case sepNS:
		a.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC
	case sepUID:
		a.Credential = &syscall.Credential{Uid: uint32(sp.uid), Gid: uint32(sp.gid), Groups: []uint32{}}
	}
	return a
}

func (sp *spawner) spawnWorker(client net.Conn) spawnRes {
	cf, err := fileOfConn(client)
	if err != nil {
		return spawnRes{err: err}
	}
	defer cf.Close()
	link, child, err := ipc.SeqPair()
	if err != nil {
		return spawnRes{err: err}
	}
	defer child.Close()
	er, ew, err := os.Pipe()
	if err != nil {
		link.Close()
		return spawnRes{err: err}
	}
	cmd := &exec.Cmd{Path: sp.path(), Args: []string{"jumpcheck-node", sp.role, strconv.Itoa(sp.nofile), sp.mode},
		Env: []string{"TZ=UTC", workerGODEBG}, Stdin: cf, Stdout: child, Stderr: ew, SysProcAttr: sp.attr(sp.sep)}
	err = cmd.Start()
	ew.Close()
	if err != nil {
		er.Close()
		link.Close()
		return spawnRes{err: err}
	}
	go workerStderr(cmd.Process.Pid, er)
	return reaped(cmd, link)
}

// spawnFilter starts a filter process for one channel: the same sandbox and separation as a worker.
func (sp *spawner) spawnFilter(f *filterReq) spawnRes {
	tf, err := fileOfConn(f.target)
	if err != nil {
		return spawnRes{err: err}
	}
	defer tf.Close()
	pf, err := fileOfConn(f.peer)
	if err != nil {
		return spawnRes{err: err}
	}
	defer pf.Close()
	link, child, err := ipc.SeqPair()
	if err != nil {
		return spawnRes{err: err}
	}
	defer child.Close()
	er, ew, err := os.Pipe()
	if err != nil {
		link.Close()
		return spawnRes{err: err}
	}
	cmd := &exec.Cmd{Path: sp.path(), Args: []string{"jumpcheck-node", "filter", strconv.FormatUint(f.ch, 10), sp.mode},
		Env: []string{"TZ=UTC", workerGODEBG}, Stdin: tf, Stdout: child, Stderr: ew, ExtraFiles: []*os.File{pf},
		SysProcAttr: sp.attr(sp.sep)}
	err = cmd.Start()
	ew.Close()
	if err != nil {
		er.Close()
		link.Close()
		return spawnRes{err: err}
	}
	go workerStderr(cmd.Process.Pid, er)
	return reaped(cmd, link)
}

// reaped wraps a started child: its wait maps the banner exit, and closing its link (the monitor is done with it)
// kills it 2 s later if it has not exited, so a child that ignores end of file does not live on (MW-5, P4).
func reaped(cmd *exec.Cmd, link ipc.Link) spawnRes {
	exited := make(chan struct{})
	return spawnRes{link: &killLink{Link: link, p: cmd.Process, exited: exited}, wait: func() error {
		err := cmd.Wait()
		close(exited)
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == exitBanner {
			return errBannerExit
		}
		return err
	}}
}

// killGrace is how long a child may outlive its link before SIGKILL.
var killGrace = 2 * time.Second

type killLink struct {
	ipc.Link
	p      *os.Process
	exited chan struct{}
	once   sync.Once
}

func (k *killLink) Close() error {
	err := k.Link.Close()
	k.once.Do(func() {
		time.AfterFunc(killGrace, func() {
			select {
			case <-k.exited:
			default:
				_ = k.p.Kill()
			}
		})
	})
	return err
}

// workerStderr copies a worker's stderr to the monitor's, line by line, cut at 4096 bytes and prefixed (MW-16).
func workerStderr(pid int, r io.ReadCloser) {
	defer r.Close()
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), 4096)
	for s.Scan() {
		fmt.Fprintf(os.Stderr, "worker %d: %s\n", pid, s.Bytes())
	}
}

func fileOfConn(c net.Conn) (*os.File, error) {
	for {
		u, ok := c.(ipc.Unwrapper)
		if !ok {
			break
		}
		c = u.Unwrap()
	}
	fc, ok := c.(interface{ File() (*os.File, error) })
	if !ok {
		return nil, fmt.Errorf("process split: %T has no descriptor", c)
	}
	return fc.File()
}

// FilterMain is a filter process (SPEC-node-split 5): descriptor 0 the target, 1 the IPC socket, 3 its end of the
// pipe to the worker; os.Args is "filter", the channel and the confinement. It passes the worker's requests through
// the read-only Modbus filter and everything from the target back unchanged; a request outside the view is reported
// once as violation, and nothing of it reaches the target.
func FilterMain() int {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "filter: want: filter <ch> <sandbox|trap|none>")
		return exitSandbox
	}
	ch, err := strconv.ParseUint(os.Args[2], 10, 63)
	if err != nil {
		return exitSandbox
	}
	switch os.Args[3] {
	case "sandbox", "trap":
		if _, err := sandbox.Apply(16, os.Args[3] == "trap"); err != nil {
			fmt.Fprintln(os.Stderr, "sandbox_unavailable:", err)
			return exitSandbox
		}
	case "none":
	default:
		return exitSandbox
	}
	target, err := net.FileConn(os.Stdin)
	if err != nil {
		return exitFault
	}
	os.Stdin.Close()
	pf := os.NewFile(3, "peer")
	peer, err := net.FileConn(pf)
	if err != nil {
		return exitFault
	}
	pf.Close()
	link, err := ipc.NewSeqLinkFD(1)
	if err != nil {
		return exitFault
	}
	port := ipc.NewPort(link, ipc.Filter, ipc.Monitor)
	if err := port.Send(ipc.Hello{Build: buildID()}, nil); err != nil {
		return exitFault
	}
	if m, c, err := port.Recv(); err != nil || c != nil {
		return exitFault
	} else if _, ok := m.(ipc.Config); !ok {
		return exitFault
	}
	back := make(chan struct{})
	go func() { // target to worker: unchanged, copied plainly (splice would need pipe2, outside the allowlist)
		_, _ = io.Copy(struct{ io.Writer }{peer}, struct{ io.Reader }{target})
		if cw, ok := peer.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		close(back)
	}()
	if _, err := modbusReadOnly(target, peer); errors.Is(err, errViewViolation) {
		_ = port.Send(ipc.Violation{Ch: ch}, nil)
		return exitOK
	}
	if cw, ok := target.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	<-back
	return exitOK
}

// WorkerMain is the worker process: descriptor 0 the client, 1 the IPC socket; os.Args is "worker", RLIMIT_NOFILE
// and the confinement (sandbox, trap, none). Confinement comes first, before an inherited descriptor is read
// (6.1). It returns the exit status.
func WorkerMain() int {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "worker: want: worker <nofile> <sandbox|trap|none>")
		return exitSandbox
	}
	nofile, err := strconv.ParseUint(os.Args[2], 10, 16)
	if err != nil || nofile < 8 {
		fmt.Fprintln(os.Stderr, "worker: bad nofile")
		return exitSandbox
	}
	switch os.Args[3] {
	case "sandbox", "trap":
		if _, err := sandbox.Apply(nofile, os.Args[3] == "trap"); err != nil {
			fmt.Fprintln(os.Stderr, "sandbox_unavailable:", err)
			return exitSandbox
		}
	case "none":
	default:
		fmt.Fprintln(os.Stderr, "worker: bad confinement")
		return exitSandbox
	}
	client, err := net.FileConn(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "no client socket:", err)
		return exitFault
	}
	os.Stdin.Close()
	link, err := ipc.NewSeqLinkFD(1)
	if err != nil {
		fmt.Fprintln(os.Stderr, "no IPC socket:", err)
		return exitFault
	}
	err = RunWorker(client, ipc.NewPort(link, ipc.Worker, ipc.Monitor))
	switch {
	case errors.Is(err, errBannerExit):
		return exitBanner
	case err != nil:
		return exitFault
	}
	return exitOK
}

// connPair is a connected pair of stream sockets that can be passed to another process.
func connPair() (net.Conn, net.Conn, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	conn := func(fd int) (net.Conn, error) {
		f := os.NewFile(uintptr(fd), "pair")
		defer f.Close()
		return net.FileConn(f)
	}
	a, err := conn(fds[0])
	if err != nil {
		unix.Close(fds[1])
		return nil, nil, err
	}
	b, err := conn(fds[1])
	if err != nil {
		a.Close()
		return nil, nil, err
	}
	return a, b, nil
}

// tcpBytes reads a TCP socket's byte counts from the kernel: what it received and what the peer acknowledged
// (TCP_INFO, Linux 4.1). The monitor counts this way once a worker holds the socket (MW-8).
func tcpBytes(c net.Conn) (rd, wr int64, ok bool) {
	for {
		u, isU := c.(ipc.Unwrapper)
		if !isU {
			break
		}
		c = u.Unwrap()
	}
	tc, isTCP := c.(*net.TCPConn)
	if !isTCP {
		return 0, 0, false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	var info *unix.TCPInfo
	var gerr error
	if err := raw.Control(func(fd uintptr) { info, gerr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }); err != nil || gerr != nil {
		return 0, 0, false
	}
	return int64(info.Bytes_received), int64(info.Bytes_acked), true
}
