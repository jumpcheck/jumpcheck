# Node split model: monitor, workers and filters

A reading guide to `SPEC-node-split.md` (draft 2). The spec is normative; this page is not. It answers four questions:
what each process holds, what happens on one connection, what a worker may ask in each state, and which guard stops
each attack the red team found.

## 1. Who holds what

Everything the fleet trusts stays in the monitor. A worker holds one connection's traffic and nothing else; a filter
holds one PLC socket and nothing else.

```mermaid
flowchart LR
  subgraph M["Monitor (one, long-lived)"]
    K["host key, log key"]
    S["state file, bundle,<br/>sync, upload"]
    D["decision: certificate,<br/>ticket, policy"]
    R["every record"]
    E["egress: dialling,<br/>hop statement"]
    L["listening sockets"]
  end
  subgraph W["Worker (one per TCP connection)"]
    T["SSH transport of<br/>this connection"]
  end
  subgraph F["Filter (one per view channel)"]
    P["kind filter<br/>(Modbus read-only)"]
  end
  C(("client")) -->|"client socket"| W
  W -->|"IPC: kex_sign, auth,<br/>open, close"| M
  M -->|"target socket (plain kinds)"| W
  M -->|"socket pair end (view kinds)"| W
  W -->|"socket pair"| F
  F -->|"target socket"| PLC(("PLC"))
  M -.->|"duplicates of both sockets:<br/>shutdown at a deadline,<br/>byte counts"| W
```

## 2. One connection

```mermaid
sequenceDiagram
  participant C as Client
  participant W as Worker
  participant M as Monitor
  participant T as Target
  C->>M: TCP connect (monitor accepts, takes the source)
  M->>W: start, sandboxed first (fd 0 client, 1 IPC, 2 stderr)
  W->>M: hello (build)
  M->>W: config (host public keys, algorithms, limits)
  C->>W: SSH key exchange
  W->>M: kex_sign(32-byte exchange hash), once
  M->>W: sig (this hash is now the bound session id)
  C->>W: publickey auth with certificate
  W->>M: auth(user, cert, user signature)
  M->>M: rebuild signed data from the bound id, parse, decide, write auth_ok
  M->>W: auth_ok(until)
  C->>W: channel open (direct-tcpip)
  W->>M: open(target, port)
  M->>T: dial from egress (hop statement for a hop rule)
  M->>M: write open_ok
  M->>W: opened(ch) + target socket
  W-->>T: relay
  Note over M: at the deadline: shutdown on its duplicate, end, close record, kill after 2 s
```

## 3. What a worker may ask, by state

```mermaid
stateDiagram-v2
  [*] --> new
  new --> handshake: hello (same build), answered by config
  handshake --> auth: one kex_sign answered (within the handshake deadline)
  auth --> session: auth_ok
  auth --> killed: AuthTries refusals or deadline
  session --> session: open (at most 4 in flight), close, kex_sign (rekey, capped; beyond the cap refused)
  session --> ended: the worker's exit or the session deadline
  new --> killed: any other message
  handshake --> killed: any other message
  session --> killed: violation (bad frame, unknown op, over a cap)
  killed --> [*]: close worker_exit for open channels
  ended --> [*]
```

Anything not on an arrow is a violation: counted (`ipc_violation`), never a record, and the worker is killed.

## 4. Attack to guard

The red team's findings (an internal review), where the spec stops each, and the
probe that shows it.

| Attack by a compromised worker | Stopped by | Spec | Probe |
|---|---|---|---|
| replay a recorded login (MW-1) | authentication bound to the first exchange hash the monitor signed; no session id in a message | 4.2, 4.3 | P5 |
| borrow the host key for another connection's exchange (MW-2) | residual by decision: one signature in the handshake window, real source in `auth_ok` | 4.2 | P5 |
| get more signatures through rekeys (MW-3) | at most one per 10 minutes or per GiB, counted | 4.2 | P5 |
| write to a PLC on a view session (MW-4) | the PLC socket is in a filter process, never the worker | 5 | H6 |
| keep relaying past a deadline, a revocation or its own close (MW-5, SR-2) | the monitor shuts down its duplicate and kills the worker | 3 step 8, 4.5 | P4 |
| freeze or kill the monitor or a sibling (MW-6) | pid namespace or distinct uid; `kill` only to itself | 6.2, 6.3 | P7 |
| accept other users' connections (MW-7) | no listening socket reaches a worker; descriptors checked at start | 2, 3 | P7 |
| lie in records (MW-8) | monitor counts bytes, assigns channels, takes the source; worker-reported fields marked | 3, 4.5, 9 | vectors |
| flood signatures, dials or records (MW-9) | caps per IPC connection; overrun kills | 4.1, 4.3, 4.4 | P5 |
| get a hop statement, or fake the predecessor's (MW-10, SR-3) | the monitor makes the outgoing one on the socket it dialled and writes the incoming nonce itself | 3 steps 2 and 7 | P5 |
| leave records torn by dying, or outlive the monitor (MW-11) | `worker_exit` closes; Pdeathsig and a 5 s stop timeout; `unclosed` from the state file's live set | 2, 3 step 9, 7 | P4 |
| escape the sandbox through an odd syscall (MW-13) | arch check, allowlist, kill-process default, TSYNC result checked | 6.1, 6.2 | each denied call |
| hit a runtime surprise or a stale binary (MW-14) | sandbox first in main, fixed environment, started from the held descriptor, build check | 2, 3, 6.1 | CI session under SECCOMP_RET_LOG |
| claim isolation the host does not give (MW-17) | layered probe: each layer reported only when its own step passed | 6.4 | start |
| take the monitor's memory or threads (MW-15) | cgroup leaf per worker; no per-uid rlimits | 3, 6.1 | budget |
| pass descriptors or forge log lines (MW-16) | control messages closed unread; stderr prefixed and capped | 3, 4.1 | fuzz |

Accepted residuals: MW-2 (above), MW-12 (hostile parsing runs in the monitor, as in OpenSSH; fuzzed end to end
through the IPC dispatcher, section 10) and MW-18 (timing between sessions).

## 5. What changes for an operator
One more line in the heartbeat (`isolation`), an optional `isolation_min` in the bundle policy, and these
requirements: cgroup delegation, `KillMode=control-group` with `TimeoutStopSec=5s`, Linux 5.13 or newer, and
with the fallback a second uid and `CAP_SETUID` plus `CAP_SETGID` for the monitor. Nothing changes for users: plain OpenSSH, the same
certificates and tickets.
