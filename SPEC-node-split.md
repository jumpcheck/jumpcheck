# Node process split: monitor, workers and filters (draft 2, 2026-12-13; draft 1 the same day)

How one node is divided into processes, what each holds, what they say to each other, and how each is confined.
Decided in `docs/decisions/2026-12-13-monitor-and-worker-split.md` (D1 to D5 and the review answers); the internal
reviews' findings (MW-1 to MW-18, and SR-0 to SR-24 for draft 1) are cited per rule. Cases: P3 to P7, and H6 (the Modbus
view, red team P2 of 2026-12-07) for content-restricted kinds. The objects and records named here are in
`SPEC-formats.md`; where this file and `SPEC-formats.md` disagree, `SPEC-formats.md` wins. Section 9 lists the
changes to `SPEC-formats.md` that land with the build, each with its vectors (SPEC-formats 16: no code without a
vector). The reading guide with the drawings is `docs/node-split-model.md`.

Words: **monitor** is the node's long-lived process; **worker** is the process that serves one accepted connection;
**filter** is the process that holds the target socket of one channel of a content-restricted kind; **IPC** is the
socket between the monitor and one worker or filter. Linux 5.13 or newer (Landlock; `close_range` with
`CLOSE_RANGE_CLOEXEC` is 5.11, `TCP_INFO` byte counts 4.1) is the minimum for a sandboxed node (SR-17).

## 1. Processes and what each holds

| Holds | Monitor | Worker | Filter |
|---|---|---|---|
| host key, log key, state file, bundle, sync and upload | yes | no | no |
| listening sockets | yes | no (MW-7) | no |
| client socket | a duplicate, to shut it down (MW-5) | yes | no |
| the pre-SSH hop exchange with a predecessor (H16) | yes: writes the nonce, keeps it (SR-3) | passes the statement on | no |
| target socket, plain kinds | the dialled socket, and a duplicate after handing it over (MW-5, MW-8) | yes, after `opened` | no |
| target socket, content-restricted kinds (`modbus` view) | the dialled socket, and a duplicate | no: one end of a socket pair to the filter (MW-4) | yes |
| SSH transport keys of the connection | no | yes | no |
| certificate and ticket parsing, the decision, every record | yes (MW-12) | no | no |
| dialling, the outgoing hop statement | yes (MW-10) | no | no |
| host-key signatures | yes, its own; for a worker only section 4.2 | no | no |
| the configuration of one connection (algorithms, limits) | yes | a copy, from `config` (SR-9b) | no |

A worker serves exactly one connection and exits when it ends. A filter serves exactly one channel. Neither reads a
file, opens a socket or starts a process after its sandbox is applied (section 6).

## 2. Start of the monitor
In this order; a failed step refuses start with the reason on stderr and exit status 2 (no silent best effort, P3):
1. `close_range(3, ~0, CLOSE_RANGE_CLOEXEC)`, before anything is opened (MW-7). `PR_SET_DUMPABLE 0`. Its own
   `oom_score_adj` lowered to -500 (MW-15); this one step only warns when it fails, because lowering needs
   `CAP_SYS_RESOURCE` and the unit's `OOMScoreAdjust=-500` does the same.
2. The isolation probe (section 6.4). The result is the node's **isolation**, reported at start and in every
   heartbeat (section 9).
3. Refusals (SR-0). The node refuses start with `sandbox_unavailable` when any of these is missing: seccomp with
   TSYNC; Landlock at any ABI; worker separation (namespaces per 6.3, or the fallback's distinct uid, which needs
   `CAP_SETUID` and `CAP_SETGID`). It refuses with `isolation_below_policy` when the isolation is below the bundle's
   `isolation_min` (section 9). Only `-unsandboxed-dev` skips both, and warns at start and in every heartbeat (`mode`
   `dev_unsandboxed`; D3).
4. The executable is opened once (`/proc/self/exe`) and kept as descriptor N; workers and filters are started from
   the path `/proc/self/fd/N` (SR-10), so a binary replaced during an upgrade is never started as a worker (MW-14).
5. Spawning runs on one goroutine locked to its OS thread (`runtime.LockOSThread`) that never exits, so the children's
   `Pdeathsig` (SIGKILL) fires only when the monitor dies (SR-7; Go issue 27505).
6. Before its `start` record, the monitor writes `node_event` `unclosed` when the state file's live-channel set (kept
   at every `open_ok` and `close`) is not empty, then empties it (section 7, SR-13).

## 3. A connection
1. The monitor accepts. It takes the source address from the accepted socket and, behind a front, from its own
   PROXY v2 parse; no worker ever states a source (MW-8). It counts the connection against the handshake limit
   before it starts a worker (MW-15); the slot is released at `auth_ok` or at the worker's end (SR-15).
2. For a source that is a topology peer while the bundle's `pred_auth` is `key` (H16), the monitor writes the nonce
   line on the client socket before it starts the worker, and keeps the nonce (SR-3).
3. It creates the worker's cgroup leaf (`pids.max`, `memory.max`, `cpu.max`; values in `data/budgets.toml`) and starts
   the worker in it (`SysProcAttr.UseCgroupFD`), with exactly three descriptors: 0 the client socket, 1 the IPC
   socket, 2 a pipe the monitor reads (stderr: lines over 4096 bytes are cut there, each prefixed with the worker's
   IPC id in the node's operational log; MW-16), the role (`worker` or `filter`) as the only argument, the namespaces
   or uid of 6.3, and `Pdeathsig` SIGKILL. The environment is exactly `TZ=UTC` and `GOMEMLIMIT` (MW-14). It removes
   the leaf after reaping (SR-11).
4. The worker applies its sandbox (section 6) as the first statement of `main`, then checks its descriptors by role
   (SR-5): worker 0 a stream socket (TCP, or unix behind a unix front, SR-6), 1 a unix SEQPACKET socket, 2 a pipe;
   filter 0 a TCP socket, 1 a unix SEQPACKET socket, 2 a pipe, 3 a unix stream socket. Everything above is closed. It
   sends `hello` and builds its SSH server configuration only from the `config` answer (SR-9b).
5. The handshake deadline (the node's `Handshake` limit, default 20 s) runs from the monitor's accept and covers the
   `handshake` and `auth` states (SR-15). The worker runs the SSH transport; its host-key signer is a proxy whose
   `PublicKey()` is from `config` and whose `Sign` sends `kex_sign` (section 4.2).
6. User authentication: the worker sends `auth` (section 4.3). The monitor verifies against the exchange hash it
   signed first for this worker (the bound session id, MW-1), verifies a predecessor's hop statement against its own
   nonce, runs the decision, writes `auth_ok` or counts the refusal, then answers.
7. A channel open: the worker sends `open`. The monitor decides, dials from its egress, runs the outgoing hop
   exchange on the dialled socket for a hop rule (MW-10), writes `open_ok` or `open_refused`, then answers `opened`
   with the target socket (plain kinds) or one end of a socket pair to a new filter (content-restricted kinds).
8. Deadlines and revocation are the monitor's: at the session deadline, a certificate or ticket end, or a bundle
   change that ends a channel, it calls `shutdown(SHUT_RDWR)` on its duplicate, sends `end`, writes `close`, and
   kills the worker 2 s later if the connection is still up (MW-5).
9. When the worker ends a channel it sends `close` (section 4.5). When the worker exits or its IPC reaches end of
   file, the monitor writes `close` with reason `worker_exit` for each channel still open, shuts down the duplicates,
   and releases the session id, session keys and per-source counts (MW-11).
10. Records come first (SR-22): every record is written before the answer that depends on it. A failed write (the
    log is full) answers `auth_refused` or `open_refused`, and live channels close with `audit_full`. A worker gone
    before its `opened` was sent: the monitor closes the dialled socket and writes `close` `worker_exit` after the
    `open_ok` it already wrote.

## 4. IPC
### 4.1 Framing and message classes
A `socketpair(AF_UNIX, SOCK_SEQPACKET)` per worker and per filter. One message is one datagram of at most 36864 bytes
(the largest, `auth`, is about 23 KB), a JCS-S object (the canonical form of `SPEC-formats.md` section 2, parsed by
the same fuzzed parser) with member `op`. The monitor reads with `recvmsg`; any control message a worker sends
(descriptors included) is closed unread, and `MSG_TRUNC` or `MSG_CTRUNC` is a violation (MW-16). A worker is
identified only by its IPC socket: no message carries a worker, session or process id the monitor would trust
(MW-1, MW-16).

Messages are **requests** (answered exactly once) or **notices** (never answered) (SR-12). Requests: `hello`,
`kex_sign`, `auth`, `open`. Notices from the worker: `close`; from a filter: `violation`; from the monitor: `end`. At
most one request other than `open` is outstanding per worker, plus at most 4 `open`. Each `open` carries `n` (uint,
0 to 3, chosen by the worker and unique among its outstanding opens), echoed in its answer, so answers to opens may
come out of order; every other request is answered before any later open answer (a rekey signature never waits
behind a dial).

A message that does not parse, has an unknown `op`, a member out of its limits, a `ch` that is not open, or arrives
in a state where it is not allowed (section 4.6) is a **violation**: the monitor counts `ipc_violation`, writes
`close` with `worker_exit` for its open channels, and kills the worker. A violation is never a record of its own (O6).

### 4.2 `hello` and `config`
`{"op":"hello","build":<string, at most 128 bytes>}`, where `build` is the main module's version and `vcs.revision`
from `runtime/debug.ReadBuildInfo`, answered by
`{"op":"config","host_keys":[<b64 public key>...],"kex":[...],"auth_algs":[...],"auth_tries":<uint>,
"handshake_ms":<uint>,"idle_s":<uint>,"expect_hop":<bool>}`. `expect_hop` is true when the monitor sent a hop nonce (section 3
step 2): the worker then accepts one hop frame before the client's banner. A `build` other than the monitor's own is a violation; starting from the held
descriptor already gives the same binary, so this is defence in depth (SR-8). `kex` and `auth_algs` are what the
monitor computes for this connection today (`kexFor`, `authAlgos`; node/node.go).

### 4.3 Host-key signatures for a worker: `kex_sign`
`{"op":"kex_sign","alg":<host key algorithm>,"h":<b64, exactly 32 bytes>}`, answered by
`{"op":"sig","sig":<b64 SSH signature blob>}` or `{"op":"sig_refused"}`.
- In state `handshake`: exactly one, within the handshake deadline. Its `h` becomes the worker's bound session id
  (MW-1).
- In state `session` (rekeys, MW-3): at most one per 600 seconds or per GiB moved on the client socket since the last,
  whichever comes first. The monitor reads the bytes from its duplicate (`TCP_INFO` `tcpi_bytes_acked` plus
  `tcpi_bytes_received`); behind a unix front, where there is no `TCP_INFO`, only the 600 s clause applies (SR-6).
  Each is counted (`kex_rekey_signed`). Beyond the cap the answer is `sig_refused` and `kex_rekey_refused` is counted;
  the worker then disconnects (SR-14). A client that rekeys in state `auth` is disconnected by the worker.
- Never otherwise. Every other host-key signature (heartbeat, hop statement, records) is SSHSIG over a namespaced
  input, which is never 32 bytes (P5).
Residual (MW-2, decided): a worker can submit the exchange hash of another connection. Bounded by one signature in
the handshake window, by the binding of section 4.4, and by `auth_ok.src` naming the real source.

### 4.4 User authentication: `auth`
`{"op":"auth","user_raw":<b64, at most 1024 bytes>,"alg":<the certificate type>,"cert":<b64, at most 16384 bytes>,
"user_sig":<b64, at most 256 bytes>,"client_version":<b64, at most 255 bytes>,"kex":<the negotiated exchange>,
"hop":<b64, at most 1024 bytes, optional>}`, answered by `{"op":"auth_ok","until":<time>}` or `{"op":"auth_refused"}`.
The monitor rebuilds the signed data of the SSH publickey method (RFC 4252 section 7) from the bound session id,
`user_raw`, the service `ssh-connection`, the method `publickey`, `alg` and `cert` as the key blob; it applies the
same algorithm-compatibility and security-key presence checks as the SSH library does today, and parses the
certificate itself (SR-23). `hop` is the predecessor's statement as the worker read it after the nonce (section 3
step 2); the monitor verifies it against its own nonce. At most `AuthTries` (default 3) requests per worker (MW-9);
refusals feed the O2 limiter in the monitor. A user name over 64 bytes is refused by the monitor
(`field_invalid`, as in one process); a client version over 64 bytes is left out of the record. Signature checks run outside the node's lock; only the state change takes
it (MW-9). The answer never carries the reason (SF-19). `client_version` and `kex` are what the worker reports; the
record marks them so (section 9, MW-8).

### 4.5 Channels: `open`, `opened`, `open_refused`, `close`, `end`
`{"op":"open","n":<uint 0-3>,"req":<b64, at most 1024 bytes>}`, where `req` is the direct-tcpip request data as the
client sent it (RFC 4254 7.2), parsed by the monitor (MW-12), answered by
`{"op":"opened","n":..,"ch":<uint>,"pre":<b64, at most 256 bytes, optional>}` with exactly one descriptor attached, or
`{"op":"open_refused","n":..}`. The monitor assigns `ch` (MW-8), enforces the channel limits (the node's `Channels`
and `HopChannels`, within the bundle's `channels_max`) and at most 4 dials in flight (MW-9). For a hop rule the
monitor reads the next node's first line byte by byte, with no read-ahead; `pre` carries a first line that is not a
nonce line, which the worker sends to the client before relaying (SR-4). An `opened` received with `MSG_CTRUNC` or
without exactly one descriptor: the worker rejects the SSH channel and sends `close` with `why` `target` (SR-1).

`{"op":"close","ch":<uint>,"why":"client"|"target"|"idle"}` (notice). The monitor calls `shutdown(SHUT_RDWR)` on its
duplicate of that channel's target socket (or the filter's), reads `TCP_INFO`, and writes the `close` record with the
reason marked as worker-reported (SR-2, MW-8). `bytes_out` is the target socket's `tcpi_bytes_acked` and `bytes_in`
its `tcpi_bytes_received`, each less the bytes of the hop exchange and `pre` (SR-17).

`{"op":"end","ch":<uint>}` (notice from the monitor) after it ended a channel (section 3 step 8). A `close` that
crossed an `end` for the same channel is accepted once and ignored: the monitor has written the record.

Every refused open reaches the client as channel open failure code 1 with no reason text (SF-19), in both process
models; the code is in the record and the counters.

### 4.6 States
| Worker state | Allowed | Moves on |
|---|---|---|
| `new` | `hello` | `config` sent: `handshake` |
| `handshake` | one `kex_sign` | its `sig`: `auth` |
| `auth` | `auth` (up to `AuthTries`) | `auth_ok`: `session`. The handshake deadline or the last refusal kills the worker |
| `session` | `open`, `close`, `kex_sign` (rekey, capped) | only the worker's exit or the session deadline end it (SR-21) |

| Filter state | Allowed | Moves on |
|---|---|---|
| `new` | `hello` | `config` (empty but for `idle_s`): `run` |
| `run` | `violation` (once) | the filter's exit |

## 5. Filters (content-restricted kinds)
A filter is started like a worker (section 3 step 3) with role `filter` and the descriptors of section 3 step 4. It
applies the same sandbox (section 6) and runs the kind's filter (for `modbus`: the read-only function codes of
SPEC-formats, H6). On a violation it sends `{"op":"violation","ch":<uint>}` and exits; the monitor writes `close`
with `view_violation`. A compromised worker reaches the PLC only through the filter (MW-4). Byte counts come from the
monitor's duplicate of the target socket.

## 6. Confinement (Linux)
### 6.1 Order, in the worker and the filter
As the first statements of `main`, before an inherited descriptor is read (MW-14):
1. `PR_SET_NO_NEW_PRIVS` on all threads (`AllThreadsSyscall`; the build has no cgo).
2. `PR_SET_DUMPABLE 0` (it resets on exec).
3. rlimits, soft and hard: `RLIMIT_CORE 0`, `RLIMIT_FSIZE 0`, `RLIMIT_NOFILE` = `Channels` + 8 (from the argument
   the monitor passes; SR-1). No `RLIMIT_NPROC` or `RLIMIT_AS` (MW-15). Before seccomp, so `setrlimit` is not
   allowed after (SR-9).
4. Landlock: a ruleset handling every filesystem right of the kernel's ABI (and, from ABI 4, TCP bind and connect;
   from ABI 6, signal and abstract unix socket scoping), with no rule added, applied on all threads.
5. seccomp: the filter of section 6.2 with `SECCOMP_FILTER_FLAG_TSYNC`; any return other than 0 refuses (MW-13).

### 6.2 The seccomp filter
- The architecture is checked first (`AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64`); on x86-64 a number with bit
  `0x40000000` (x32) kills. The default action is `SECCOMP_RET_KILL_PROCESS` (MW-13).
- An allowlist, kept in `node/sandbox` for the Go version pinned in `go.mod`, with a test that lists it. It holds the
  Go runtime's calls (memory: `mmap`, `munmap`, `madvise`, `mprotect`; threads and signals: `futex`, `clone` as below,
  `sigaltstack`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `gettid`, `getpid`, `tgkill` as below,
  `sched_yield`, `nanosleep`, `clock_nanosleep`, `clock_gettime`; the poller: `epoll_create1`, `epoll_ctl`,
  `epoll_pwait`, `eventfd2`; `getrandom`; `exit`, `exit_group`; and `prctl` as below), and the net package's calls on
  sockets it already holds: `read`, `write`, `readv`, `writev`, `recvmsg`, `sendmsg`, `shutdown`, `close`, `fcntl`,
  `dup3`, `getsockname`, `getpeername`, `getsockopt` and `setsockopt` for listed options (SR-9). Seccomp cannot tell
  which descriptor a call uses; the descriptors a worker holds are bounded by 3 step 4 and `RLIMIT_NOFILE`.
- Argument checks: `clone` only with the thread flags of the Go runtime and no `CLONE_NEW*`; `clone3` answers
  `ENOSYS`; `prctl` only the options the runtime uses; `tgkill` only for the worker's own tgid, written into the filter
  when it is built (MW-6). `kill` and `tkill` are not allowed (SR-19).
- Never allowed, among others: `socket`, `connect`, `bind`, `listen`, `accept`, `accept4`, `socketpair`, every `open`
  form, `execve`, `execveat`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `unshare`, `setns`, `mount` and the
  mount API, `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_setup`, `keyctl`, `add_key`, `request_key`, `kcmp`,
  `memfd_create`, `personality`, `pidfd_open`, `pidfd_getfd`, `pidfd_send_signal`, `name_to_handle_at`,
  `open_by_handle_at`, `setrlimit`, `prlimit64`.
- Beyond the calls named above, the build found that the runtime and the net package also need
  `sched_getaffinity`, `pread64`, `recvfrom`, `sendto`, `restart_syscall` and, on x86-64, `epoll_wait` and
  `arch_prctl` with `ARCH_SET_FS` only. `clone` is allowed with exactly the runtime's thread flags, alone or with
  `CLONE_SETTLS` (the x86-64 runtime adds it in assembly). `getsockopt` and `setsockopt` are allowed for
  `TCP_NODELAY`, `SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`, `SO_TYPE`, `SO_ERROR` and
  `SO_DOMAIN`, compared on the whole 64-bit argument. Workers start with `GODEBUG=updatemaxprocs=0`, so the runtime
  never reopens cgroup files.
- The whole node suite runs on Linux with every worker under the filter, the deny action replaced by
  `SECCOMP_RET_TRAP` so that a denied call crashes the worker with its traceback and fails the test (MW-14). This
  covers more than one session, and an unprivileged CI container cannot read `SECCOMP_RET_LOG` entries. When the
  runtime itself is refused before it can print, the sandbox test reruns with every denied call failing as errno
  1000 plus its number, so the runtime's own message names the call.
- The sandbox needs a binary without cgo (`AllThreadsSyscall`); the release build and CI set `CGO_ENABLED=0`, and a
  cgo build refuses with that reason.

### 6.3 Separation between workers (D4 C, fallback A, MW-6)
- Preferred: each worker and filter in new user, network, pid and IPC namespaces (`CLONE_NEWUSER`, `CLONE_NEWNET`,
  `CLONE_NEWPID`, `CLONE_NEWIPC`). It has no network to dial from (P6 by the kernel) and sees no other process.
  Passed sockets keep working: a socket belongs to the namespace it was created in.
- Fallback where the host refuses unprivileged user namespaces: workers and filters run under a distinct uid and gid
  from the deployment (the monitor keeps only `CAP_SETUID` and `CAP_SETGID`, dropped for the child before exec), with
  the seccomp and Landlock rules above. The monitor's files are not readable by that uid.
- Neither possible: refuse start (section 2 step 3).
- Either way the monitor is non-dumpable and a worker's signals reach only itself.

### 6.4 The isolation probe
At start the monitor starts one canary worker and tests properties layer by layer, each before the next layer is
applied, so that each result shows its own layer (SR-18; MW-17):
1. Namespaces (before Landlock and seccomp): only a loopback interface, and `connect` to a listener the monitor holds
   on its own loopback fails; `kill(<monitor pid>, 0)` fails (the pid is outside the namespace).
2. Landlock (before seccomp): `open("/")` fails with `EACCES`; the ABI is read from the kernel.
3. seccomp: a denied call (`socket`) kills the canary with `SIGSYS`.
In the fallback, step 1 instead checks that the canary's uid is the separate one and that the monitor's state file
does not open. Each layer is reported only when its own step passed.

### 6.5 Other systems
Windows and macOS are for development: the node starts only with `-unsandboxed-dev`, and the split runs without
confinement so that the IPC is tested everywhere.

## 7. Death and restart (P4, MW-11)
- A worker or filter that dies: section 3 step 9. Its siblings are unaffected.
- The monitor that dies: every worker and filter gets SIGKILL through `Pdeathsig` (section 2 step 5); the unit runs
  with `KillMode=control-group` and `TimeoutStopSec=5s` as a second stop (SR-7), and restarts. At start the monitor
  writes `node_event` `unclosed` with `count` (section 2 step 6) before `start`; `jumpcheck-verify` takes it as the
  close of every `open_ok` of the log that has no `close` before it.
- The audit chain is the monitor's alone, so a worker's death cannot leave it torn.

## 8. Counters
Added to `data/counters.toml` with the build: `ipc_violation`, `worker_exit` (abnormal exits), `kex_rekey_signed`,
`kex_rekey_refused`, `worker_spawn_refused` (limit or cgroup), `filter_violation`. They are counters, never leaves (O6).

## 9. Changes to SPEC-formats.md (land with the build, each with vectors)
- Heartbeat (8): new optional member `isolation`: `mode` (`split`, `dev_unsandboxed`), `ns` (set of `user`, `net`,
  `pid`, `ipc`), `uid_separated` (bool), `landlock_abi` (uint), `seccomp` (bool). Optional so heartbeats of older
  nodes stay valid; a fleet requires it through `isolation_min`.
- Bundle policy: new optional `isolation_min` (SR-24): `ns` a set the node's `ns` must contain, `landlock_abi` a
  minimum, `seccomp` and `uid_separated` true when present; `mode` must be `split` whenever `isolation_min` is present.
  A node below it refuses start.
- Records (10.3): `close` gains the reason `worker_exit` and an optional `worker_reported` (bool: the reason came from
  the worker); `auth_ok` gains an optional `worker_reported` (set of member names: `client_version`, `kex`);
  `node_event` gains the event `unclosed` (`detail`: `count`).
- Reason codes (16): `sandbox_unavailable`, `isolation_below_policy`, `ipc_violation`.

## 10. Tests and probes
A probe build (`-tags probe`) lets the logged-in client name an action that the worker runs inside its sandbox,
mid-session: the SSH global request `probe@jumpcheck`, whose payload is the action. Release builds do not contain
it (they refuse every global request, as before), and the gate checks that a release binary holds no probe code
(P2 of the acceptance criteria, SR-20). The IPC cases (P5) need no probe build: a test plays a compromised worker
over the IPC link of a real monitor. Each probe expects a kill, an error or a refusal:

| Case | Probe |
|---|---|
| P3 | open the host key file; connect to an unlisted port; a host without seccomp, Landlock or separation refuses start |
| P4 | kill one worker mid-session (its close is `worker_exit`, others live on); a worker that ignores the deadline loses its target at the deadline (MW-5); kill the monitor with a worker that ignores end of file (all gone within 5 s, restart, `unclosed`) |
| P5 | replay a recorded (session id, user signature, certificate) over IPC (MW-1); `kex_sign` with 33 bytes, a second one before auth, a rekey beyond the cap; ask for a heartbeat or hop statement signature |
| P6 | `socket` and `connect` to any address |
| P7 | read another worker's memory (`process_vm_readv`, `/proc/<pid>/mem`), signal it, accept on a listening socket |
| H6 | write a Modbus function code 6 through a view channel (the filter ends it with `view_violation`) |
| MW-13 | every never-allowed call of 6.2, one by one: each kills |
| SR-2 | a worker `close`s a channel and keeps writing: its target is already shut down (SR-2) |

The messages, their limits and the states of section 4 are `node/ipc` (`Decode`, `Encode`, `Guard`), with fuzz
targets `FuzzDecode` (every accepted text re-encodes to the same bytes) and `FuzzGuard`. Fuzzing: the JCS-S parser
is already a target; the build adds one for the monitor's IPC dispatcher end to end, seeded
with the certificate and ticket corpus (MW-12). The split itself (sections 3 to 5, 7) is tested on every system in
CI; P3 to P7 run on Linux, in CI where the runner allows each layer (the isolation probe says which) and on a Linux test
host for the evidence.

## 11. Not in this draft
A TPM-held host key (D5 B); deployment-guide text (uid, cgroup delegation, the stop timeout) beside the unit; the
measured memory and `pids.max` per worker (`data/budgets.toml`).

## References

### Normative
- RFC 4252, The Secure Shell (SSH) Authentication Protocol: <https://www.rfc-editor.org/rfc/rfc4252>
- RFC 4254, The Secure Shell (SSH) Connection Protocol: <https://www.rfc-editor.org/rfc/rfc4254>
- `SPEC-formats.md` (this repository): the heartbeat, bundle policy, reason codes and counters this document extends.

### Informative
- Landlock, unprivileged access control: <https://docs.kernel.org/userspace-api/landlock.html>
- Seccomp BPF: <https://docs.kernel.org/userspace-api/seccomp_filter.html>
- Control Group v2: <https://docs.kernel.org/admin-guide/cgroup-v2.html>
- user_namespaces(7): <https://man7.org/linux/man-pages/man7/user_namespaces.7.html>

## Changelog
- 2026-12-14 draft 2, P4 unit: `deploy/systemd/jumpcheck-node.service` carries section 7's stop rules
  (`KillMode=control-group`, `TimeoutStopSec=5s`, restart) and section 2's `OOMScoreAdjust=-500`, allows the
  workers' namespaces (6.3) and leaves out `ProtectClock`, whose filter refuses `adjtimex` (M5); a test pins these
  lines. Its hardening is checked on a test host; cgroup delegation waits for the worker cgroup leaf.
- 2026-12-13 draft 2, build step 5a: the probe build. A global request from the client, not a debug IPC op,
  starts a probe, so the monitor gains no op and a lab run probes from an ordinary client. Inside a worker under the
  sandbox, P3 (open the host key, connect to a port), P4 (the worker exits), P6 (socket, connect) and P7
  (`process_vm_readv`, `/proc/<pid>/mem`, a signal to the monitor, listen and accept) each kill the worker, and the
  monitor counts `worker_exit`; unconfined, the same actions reach the system (the control). P5 runs against a real
  monitor with the test as the worker: `kex_sign` of 33 bytes, a second one before auth, and requests for any other
  signature end the worker as `ipc_violation`; a rekey right after login is refused and counted; a recorded
  (signature, certificate) replayed by another worker is refused, under its own exchange hash and under the
  original's. MW-13 (every never-allowed call) stays the sandbox package's test. P4's other two cases: a monitor
  process killed while its two children ignore end of file loses both within 5 s (Pdeathsig; without it the test
  fails), and a worker that ignores every message after opening a channel still loses its target at the
  certificate's expiry, with the close written by the monitor (MW-5, in one process).
- 2026-12-13 draft 2, build step 5 evidence: one stock Ubuntu 24.04 box (kernel 6.8, Landlock ABI 4, AppArmor
  restricting unprivileged user namespaces), as root and as an unprivileged user: no failure, and the worker keeps
  all four namespaces as the unprivileged user too, because it needs no capability inside them
  (`evidence/2026-12-13-cloud-cx23-split-probes.txt`). Still open beyond this draft: the systemd unit with cgroup
  delegation, arm64, other kernels.
- 2026-12-13 draft 2, build step 4b: where workers are processes, a Modbus view channel gets a filter process
  (`filter <ch> <confinement>`; descriptors 0 the target, 1 IPC, 2 stderr, 3 its end of the pipe to the worker) under
  the same sandbox and separation. It says `hello`, gets an empty `config`, and reports at most one `violation`; the
  monitor ends the channel with `view_violation`, and counts a filter that breaks the protocol as `filter_violation`.
  The filter copies without `splice` (which would need `pipe2`). Once the monitor is done with a worker or filter,
  closing its link, a child still up 2 s later is killed (section 3 step 8, MW-5); a channel's end closes its
  filter's link too. In one process and on other systems the filter stays in the monitor.
- 2026-12-13 draft 2, build step 4a: section 9 is in SPEC-formats as J12, with vectors (leaf `close` `worker_exit`
  and `worker_reported`, `auth_ok` `worker_reported`, `node_event` `unclosed`; heartbeat `isolation`; policy
  `isolation_min`), and the counters of section 8 are registered. The monitor closes a departed worker's channels
  with `worker_exit` (the interim `shutdown` is gone), counts the departure once, marks reasons and members the worker
  gave, keeps the live-channel count in the state file and writes `unclosed` first after a start, reports the
  isolation in every heartbeat, and refuses start below `isolation_min`. The node writes no `start` record yet, so
  `unclosed` is simply the first record after a restart. `jumpcheck-verify` takes `unclosed` as the close of every
  earlier access of that log without a `close`. A bundle that raises `isolation_min` while the node runs takes
  effect at the next start.
- 2026-12-13 draft 2, build step 3: the sandbox (`node/sandbox`), the separation (namespaces, then the uid fallback
  with `-worker-uid uid:gid`), the isolation probe and the start refusal are built; `-unsandboxed-dev` replaces the
  development flag. A worker's arguments are `worker <nofile> <sandbox|trap|none>`; `trap` and `none` are for tests
  and `-unsandboxed-dev`. The canary proves the pid namespace by being pid 1, and the other namespaces by their ids
  against the monitor's. The canary's loopback listener is added to the reviewed listeners (O5). Not yet built: the
  worker cgroup leaf of section 3 step 3 (it needs the unit's cgroup delegation), the heartbeat's `isolation`,
  `isolation_min`, the new reason codes and counters of sections 8 and 9 (with the format changes and vectors of
  step 4); until then the isolation is reported on stderr at start.
- 2026-12-13 draft 2, build step 2: `config.expect_hop`; `open` carries the raw request; `user_raw` up to 1024 and
  `client_version` up to 255 bytes (the monitor applies the record limits); a close crossing an end is ignored;
  refused opens carry no code in either process model (SF-19). Until filters are processes, the Modbus filter runs
  in the monitor; until `worker_exit` has its vectors, a channel cut short by a worker's end closes as `shutdown`.
- 2026-12-13 draft 2: the review of draft 1 (SR-0 to SR-24): refusal conditions as decided; hello and config; request
  and notice classes with out-of-order open answers; inbound and outgoing hop exchange placed; `pre`; filter
  descriptors and states; shutdown on a worker's close; Pdeathsig and the stop timeout; the live-channel set for
  `unclosed`; rekey refusal instead of a violation; NOFILE from the channel limit; the runtime and net calls in the
  allowlist; layered isolation probe; minimum kernel; more probes.
- 2026-12-13 draft 1.
