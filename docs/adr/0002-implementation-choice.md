# ADR-0002: Implementation choice per component (node: Go, OpenSSH + helper, or Rust)
Status: accepted for the node (Go, 2026-12-07, below); the rest by the per-component rule. Date: 2026-12-05,
per-component rule added 2026-12-06, node decided 2026-12-07.

## Candidates
1. Go on x/crypto/ssh (>= v0.52.0), self re-exec privilege separation, per-connection workers.
2. OpenSSH sshd with `ForceCommand` running a per-open helper (`ExposeAuthInfo yes`), clients use `ProxyCommand`.
3. Rust on russh.

## Decision rule (set before the evidence, so the evidence decides)
- A candidate that cannot pass Z1-Z4, F3, O1, O2 and S1 is out.
- Then hostile input: X1-X4 (ssh-audit, sshamble, fuzzing, 72 h soak). Any crash or unbounded memory growth that
  cannot be fixed inside the candidate is out.
- Among the survivors: OpenSSH + helper wins if its helper stays under about 800 lines and plain `ssh -J` is not a hard
  requirement; otherwise Go, with privsep (P3, P4) as an entry condition. Rust re-enters only if a target board under
  about 64 MB RAM is named.
- Recorded with the measured numbers and each red team's findings.

## Per-component rule (2026-12-06)
Inputs since the spikes: browser access as a client (ADR-0016 revision 2, page plus WebAssembly under 400 kB), the
delegation certificate extension, the auditor bundle and verifier (ADR-0015), the keyless relay.

| Component | Choice | Reason |
|---|---|---|
| Browser SSH client (WebAssembly) and decoder Worker | Rust | Size: Go compiled to WebAssembly is several MB (the Tailscale SSH console is Go), Rust fits the 400 kB budget; the later RDP decoder (IronRDP) is Rust. Condition: the phase 1c spike below. |
| Node | Go (decided 2026-12-07, see below) | Leaning Go since 2026-12-06: the delegation check, per-channel evidence leaves and refusal codes live in one process and share format code with the controller. The OpenSSH variant stays viable (principals helper receives the certificate via `%k` and returns `permitopen`), but its evidence is reconstructed outside sshd. |
| Controller, issuer, relay, signer | Go | Mature OIDC and WebAuthn libraries; the relay is a few hundred lines on the standard library; static binaries. |
| Native client `jumpcheck-connect` | Go | One static, signed binary per OS. |
| Verifier `jumpcheck-verify` | Go CLI, and the Rust verifier in the page | Two independent implementations kept honest by the shared vectors (W1); the documented `ssh-keygen -Y verify` plus `sha256sum` procedure stays the tool-free third path. |
| Web-HMI renderer (ADR-0016, later) | none yet | Firecracker plus Chromium; only glue code. |

Consequences: two languages (Go server side and native, Rust in the browser); every format is implemented twice and
both implementations must pass every vector; Rust on the node re-enters only under the 64 MB board rule above.

Open checks (phase 1c): the Rust-in-WebAssembly spike; Go binary size and idle RSS on the reference small board
against `data/budgets.toml`; the extra cost of the second format implementation, measured as vector failures and
lines of code.

## Node decision (operator, 2026-12-07)
Go on x/crypto/ssh. Candidate 2 (OpenSSH with a `ForceCommand` helper) is out before the lab runs, on the evidence
format: every node writes an `auth_ok` record with the session id, the user's publickey-auth signature over it and
the node's host signature over it (SPEC-formats 10.3), so that the record proves itself to a third party (acceptance
V2). Stock sshd gives a helper neither the session id nor the signature (`ExposeAuthInfo` carries only the key or
certificate; no `AuthorizedPrincipalsCommand` token has them), and `objects.Auth` runs the ticket steps only with
both. A stock OpenSSH node would therefore write records that fail V2; patching sshd or a custom client defeats the
candidate's reason to exist. Consider the opposite: candidate 2 wins on the audit record of its core; it re-enters
only if records that cannot prove themselves become acceptable, which gives up the product's main claim.

Go has the same gap at a smaller cost: x/crypto/ssh verifies the signature inside the library and exposes neither the
bytes nor a hook (not even `VerifiedPublicKeyCallback`). The node carries one hook, `AuthSignatureCallback`, in a
pruned copy of x/crypto under `third_party/` (`tools/xcrypto_sync.py` makes and checks it against the module cache;
the hook is the only difference), until upstream offers one. Entry conditions that stay: privilege separation (P3,
P4) and per-connection recover; the X1-X4 hostile-input runs and the 72 h soak still run on the Go node.
