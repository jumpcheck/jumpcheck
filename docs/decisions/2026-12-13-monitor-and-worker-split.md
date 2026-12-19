# Decision: the node's monitor and worker split, and its sandbox (P3 to P7)
Status: decided (operator, 2026-12-13): D1 A, D2 A, D3 A, D4 C with A as a declared fallback (below); D5 A
as amended by the red team answers (operator, 2026-12-13, below). Cases: P3, P4 (phase 2), P5, P6, P7 (phase 4, on the v0.1.0 gate by
ADR-0020). Settled before this record: ADR-0002 (Go, "self re-exec privilege separation, per-connection workers"),
ADR-0005 (dialling is done by the monitor process) and the design principle that the network process is unprivileged (seccomp and
Landlock, key operations in a small helper or a TPM).

What exists: `cmd/jumpcheck-node` is one process. The pre-authentication parser, x/crypto/ssh, ticket and
certificate verification (`node.decide`), the egress dial (`node/egress.go`), the relay (`node/hop.go`), the node log
writer with the log key, the host key and the state file share one address space (threat model). What the cases ask:

- P3: inside the network process, opening the host key and connecting to an unlisted port both fail (debug probe
  build); a sandbox that cannot be applied refuses start.
- P4: killing the network process mid-session leaves the key process and the audit chain intact; service restarts.
- P5: a worker cannot obtain a heartbeat signature or any signature over more than a 32-byte KEX hash.
- P6: a worker probe cannot open a connection to an unlisted target (dialling is the monitor's).
- P7: worker A cannot read worker B's memory, streams or metadata.

Prior art read for this record: OpenSSH privilege separation (a privileged monitor, an unprivileged pre-authentication
child that asks the monitor to sign, and since 9.8 the separate `sshd-session` binary, with 10.0 splitting out
`sshd-auth`), Chromium's sandbox (broker holds every capability, renderers get file descriptors), and the Go
constraints that shape it: seccomp needs `SECCOMP_FILTER_FLAG_TSYNC` because the runtime has threads already, and
Landlock must be applied on every thread (`AllThreadsSyscall` or a re-exec before any goroutine runs). Both are
reachable through `golang.org/x/sys/unix`, which the node already links: no new module.

## D1: the process shape
- A. A monitor and one worker per TCP connection (recommended). The monitor holds the host key, the log key, the
  state file, the bundle and the egress sockets; it accepts, re-executes itself as a worker for each connection and
  hands it the client socket. The worker runs the SSH transport and the channels for that one connection. The
  monitor decides authentication (`decide` moves there: the worker forwards the certificate, the user's signature
  and the session id), writes every record, dials the target and passes the connected socket to the worker. A
  compromised worker holds one connection's traffic and nothing else (P5 to P7 by construction). Cost: one process
  per connection (about the idle RSS of a Go process each), and an IPC protocol to specify and fuzz.
- B. A monitor and one network process for all connections. Meets P3 and P4 as written, not P7: sessions share the
  network process's memory. Cheaper in memory.
- C. Per-connection workers that decide authentication themselves; the monitor only signs and dials. Less IPC, but a
  compromised worker writes its own `auth_ok` and asks for any listed target.

## D2: how the worker is confined (Linux)
- A. Raw syscalls through x/sys/unix (recommended): `no_new_privs`, a seccomp allowlist installed with TSYNC
  before the worker reads a byte (no `socket`, `connect`, `open`, `ptrace`, `process_vm_readv`, `execve`), Landlock
  with no filesystem rights, `PR_SET_DUMPABLE 0`, and resource limits. The worker receives its two sockets and its
  IPC socket as inherited descriptors and never opens anything. No new module; the filter is ours to test.
- B. libseccomp through cgo and go-landlock: well-trodden filters, but cgo breaks the static reproducible build and
  adds modules over the budget (8).
- C. systemd hardening only (`SystemCallFilter`, `PrivateNetwork` per unit): applies to the whole node, so the
  monitor would lose its own network; no per-worker boundary.

## D3: when the sandbox cannot be applied
- A. Refuse to start, and run unsandboxed only behind an explicit development flag that warns at start, like
  `-clear-records` (recommended). P3 says no silent best effort. On Windows and macOS (development only) the node runs
  as today with that flag; production is Linux.
- B. Refuse to start everywhere except Linux, no development mode: every Windows test and the in-process test lab
  would need a Linux machine.

## D4: what separates one worker from another (P7)
- A. One unprivileged user for all workers, with `PR_SET_DUMPABLE 0`, seccomp denying `ptrace` and
  `process_vm_readv`, and Landlock denying `/proc` (recommended for v0.1.0). The monitor needs no root.
- B. A distinct user per worker from a pool (the monitor starts as root or with `CAP_SETUID` and drops): a second
  wall if the seccomp filter has a hole, at the cost of a privileged start and a uid pool to manage.
- C. A user namespace per worker: the same separation without root, but user namespaces are often disabled on
  hardened hosts, and then the node would refuse to start (D3).

## D5: what the monitor signs for a worker (P5)
- A. Only the SSH exchange hash: 32 bytes for every key exchange the node offers (`mlkem768x25519-sha256`,
  `curve25519-sha256`), with the host key, once per connection and only during the handshake (recommended; the only
  signature a worker legitimately needs). Heartbeats, checkpoints and records are signed by the monitor on its own.
- B. A TPM-held host key: the signature leaves the host only through the TPM. Later, where a TPM exists.

## Outcome of D4 (operator, 2026-12-13)
C first, A as a declared fallback. At start the node tries a user namespace and an empty network namespace per worker
(so P6 also holds by the kernel: a worker has no network to dial from). Where the host refuses unprivileged user
namespaces (Ubuntu 24.04 restricts them by default through AppArmor; hardened hosts disable them), the node runs the
workers as in A and says so: at start and in every heartbeat, so the controller sees each node's isolation. A fleet
policy setting can require namespaces; a node that cannot provide them then refuses to start (D3: no silent best
effort). Inside its namespace a worker holds capabilities over it, which reach kernel code an ordinary user cannot;
the seccomp filter (D2) denies `unshare`, `setns`, `mount` and the netlink and keyring calls for that reason.

## Red team and its outcome (operator, 2026-12-13)
The red team (an internal review, MW-1 to MW-18) changes the design as follows.
Its guards without an operator choice (MW-1, MW-5, MW-7 to MW-9, MW-11 to MW-18) are adopted as written there.
- MW-2, the exchange-hash oracle: a stated residual, bounded: one exchange signature per worker within the handshake
  deadline counted from the monitor's accept; authentication is bound to the first value the monitor signed for that
  worker (MW-1); `auth_ok.src` comes from the monitor's socket.
- MW-3, rekeys (amends D5): after authentication the monitor signs rekey exchange hashes, counted and capped (at most
  one per 10 minutes or per GiB of traffic since the last, whichever comes first; "later" in the first
  version of this line would have ended sessions whose client rekeys by volume); the first value stays the bound session id.
- MW-4, content-restricted kinds (Modbus view): a separate sandboxed filter process per channel holds the target
  socket; the worker gets only one end of a socket pair to it. The monitor parses no protocol.
- MW-6: a pid namespace per worker where available, `kill` and `tgkill` only to the worker's own process; in
  fallback A the workers run under a distinct uid and the monitor keeps only `CAP_SETUID` and `CAP_SETGID`.
- MW-10: hop statements are made by the monitor on the socket it dialled, before it passes the socket on.
- P4 reworded for a worker per connection, and P5 extended (hop statements, the rekey count): acceptance criteria
  amended the same day.
- Landlock: required (refuse to start without it, development flag aside) at any ABI; the node uses what the kernel
  offers and reports the ABI and the namespace set in its heartbeat; a fleet policy in the signed bundle can raise
  the minimum.

## Not decided here
The IPC message format (it gets a section in SPEC.md, length-prefixed and capped like the rest, and a fuzz target),
the uid and unit file of the deployment guide, and the measurements (idle RSS per worker joins `data/budgets.toml`).
Testing: the split itself is tested on any Linux, CI included; P3 to P7 run as probe builds on a Linux test host.

## Changelog
- 2026-12-13: proposed; D1 to D4 decided the same day (D4 amended by the operator: C first, A as the declared fallback); red team MW-1 to MW-18 and its answers recorded, D5 amended.
