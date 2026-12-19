# Acceptance criteria (draft 1, 2026-12-05)

Five properties hold from the first real commit, each proven by harness cases. A case that cannot pass in a
variant disqualifies that variant for v1. Sources and pitfalls: `docs/research-five-properties.md`.

## Z: zero trust (continuous verification, per-open authorisation)
- Z1: a channel opened with a 60 s certificate is closed within the declared skew plus 5 s of `valid_before`, measured on
  the monotonic clock; audit `close reason=cert_expired`.
- Z2: a higher-serial bundle puts the certificate's key id on the deny list; the live channel closes within one sync.
- Z3: offering key A (unauthorised) then certificate B binds permissions and audit to B only; the reverse order too.
- Z4: an sk certificate signature without the user-presence flag is refused.
- Z5: the node listens only on the addresses its bundle names (no wildcard default); a named address missing at start
  is retried with backoff and audited, never replaced by a wildcard.

## F: federation
- F1: a fleet-A certificate carrying a fleet-B principal name is refused at B's entry node.
- F2: a fleet-A certificate valid 8 h under an acceptance with a 4 h maximum is refused, not truncated.
- F3: an acceptance removed in serial N+1: A's live channels on B close within one sync; new opens are refused.
- F4: a fleet-A certificate at a B node not in `allowed_entry_nodes` is refused, even with a valid route ticket.
- F5: each peer's CA is verified only against that peer's key set (never a merged CA list).

## S: survivability
- S1: after seeing serial N, a restart with a validly signed serial N-1 refuses to start (persistent high-water).
- S2: clock set back 24 h and restart: opens refused, audit `clock_regress` (time floor = max(build time, newest verified
  bundle signing time); audit timestamps never raise the floor).
- S3: controller unreachable past the timestamp expiry but inside the bundle window: serves, heartbeat flags
  `feed_stale`; past `not_after` only `break_glass` routes work, each alarmed at the next sync.
- S4: controller wiped and restored from backup: nodes accept only serials above their high-water.

## O: observability
- O1: audit volume full: new opens refused with `audit_unavailable`; existing streams follow a signed bundle setting.
- O2: 10k denied opens in 10 s from one certificate: memory flat, file growth bounded, a counted `suppressed=N` line,
  chain verifies.
- O3: last 5 audit leaves deleted and node restarted: a witness that is not the controller detects it (checkpoint
  inconsistency) and the incident is raised.
- O4: one byte flipped mid-file: the verifier names the first bad line.
- O5: metrics and counters travel only inside the signed heartbeat; the node has no listener besides SSH.

## P: small footprint and hardening
- P1: CI fails when module count, binary size or idle RSS exceed the committed budget.
- P2: two clean builds on different hosts give identical digests.
- P3: inside the network process, opening the host key and connecting to an unlisted port both fail (debug probe
  build); a sandbox that cannot be applied refuses start (no silent best effort).
- P4: killing one worker mid-session ends only its session, and the monitor writes its close (`worker_exit`) with the
  audit chain intact; killing the monitor ends every worker within 5 s, the service restarts, and before its `start` record it
  records how many opens were left unclosed, which closes them for the verifier (amended 2026-12-13 for a worker per connection, decision monitor-and-worker-split).

## X: SSH hostile input (all variants, before choosing)
- X1: ssh-audit shows only the SPEC algorithms and strict KEX (Terrapin).
- X2: sshamble auth-state and forwarding checks pass.
- X3: Ed25519 everywhere except browser-origin session certificates, which may be P-256 (OD-6): every other key
  or certificate type is rejected on the type string before parsing, and so is the P-256 certificate type on a node
  without a browser rule; fuzz targets on packet, certificate and ticket parsing run on every change.
- X4: 1 h soak with slow KEX, half-open floods, window-adjust and channel-reject storms: no crash, memory flat;
  unauthenticated slots counted per IPv6 /64 and IPv4 /24 with penalty decay. The node runs capped in its unit (1 CPU,
  512 MB until the reference board is known) and the evidence states the caps and the host (amended 2026-12-14,
  operator: 1 h for v0.1.0; the 72 h soak on the release build stays in the first supported release's gate, ADR-0020).

## M: modern protocols (added 2026-12-05 at the operator's request; references [M], verify before an ADR)
Design rule: the node does no DNS and no time protocol on the data path. The controller and the issuer do, and hand
the node signed results; the node only checks them.
- M1, IPv6: the node runs IPv6-only, IPv4-only and dual-stack from the same bundle; bundle targets are address
  literals of either family; limits and penalties count per IPv6 /64 and IPv4 /24 (RFC 6540: IPv6 is not optional).
- M2, IPv6 hygiene: no IPv4-mapped addresses (`::ffff:0:0/96`) accepted as targets or sources unless listed; link-local
  targets refused; zone ids never parsed from user input.
- M3, DNSSEC: the controller resolves target names only through a validating resolver, refuses an unsigned or bogus
  answer unless the rule marks the target `dnssec: not_required`, and records the validation result in the bundle.
- M4, SSHFP: each node publishes its ed25519 host key as an SSHFP record (RFC 4255, RFC 7479) for third-party checks;
  the client trusts only the fleet host CA (no `VerifyHostKeyDNS` fallback, which would trust the resolver's AD bit).
- M5, NTS (host requirement): the host syncs with NTS (RFC 8915, chrony); the node runs no time protocol, reads the
  host's synchronised flag and reports `time_unauthenticated` in the heartbeat when it is clear.
- M6, post-quantum KEX: `mlkem768x25519-sha256` preferred, `curve25519-sha256` as fallback; nothing older offered
  (checked with ssh-audit, X1).
- M7, sync transport: TLS 1.3 only (no 1.2), with a hybrid post-quantum group (X25519MLKEM768) where the library has
  it; bundles stay signed regardless of the transport, so a broken TLS layer cannot change policy.
- M8, no legacy: no RSA/DSA keys or SHA-1 signatures, no CBC or chacha20-poly1305 (SPEC: AES-GCM only), no
  password or keyboard-interactive auth; Ed25519 everywhere except browser-origin session certificates, which may be
  P-256 (OD-6).

## G: graphical access (no node code)
- G1: an RDP target rule opens a session through two hops with `jumpcheck gui`; audit records `kind=rdp`; the node
  binary is unchanged.
- G2: the client forward is a Unix socket (mode 0600) where the viewer supports it; otherwise (mstsc and most Windows
  viewers) 127.0.0.1 on a random port, closed when the viewer exits, with a warning on multi-user clients.
- G3: a VNC rule whose target port answers with classic VNC auth (security type 2) without VeNCrypt is refused at
  bundle compile time unless the target is the target host's own loopback via SSH.
- G4: waypipe over SSH runs a single remote Wayland app through the hop chain.

## K: access kinds
- K1: the bundle compiler refuses a `rdp` rule without NLA/TLS, a `winps` rule on 5985 and any UDP or 2375 target.
- K2: a SOCKS forward through two hops reaches an allowed `https` target with a matching certificate name; a SOCKS
  request to an unlisted destination is refused and audited per destination.
- K3: every open in the audit carries the rule's `kind`.
- K4: the refuse list is a single data file used by both the compiler and the documentation.

## J: just in time
- J1: a principal with no standing rule cannot open anything; after a KeyClerk approval the issuer mints a
  certificate whose route ticket expires with the approval window, and the live session closes at expiry (Z1).
- J2: a rule marked `approvers: 2` refuses a ticket carrying one approval.
- J3: the controller reports rules unused for 30 days from the audit trail.
- J4: a ticket whose approval is a KeyClerk approval proof (keys pinned in the manifest) is accepted offline; the same
  ticket with Jumpcheck approver keys only, where the rule demands KeyClerk, is refused.
- J5: a forged KeyClerk proof, a proof bound to another ticket, holder or path, and a replayed proof are refused.

## N: mesh client
- N1: `jumpcheck-connect` reaches a first hop over the mesh with no system VPN installed; its size and module count are
  recorded against the client budget.
- N2: with the mesh management server stopped, existing paths keep working; the time until new paths fail is
  measured and published.
- N3: the node passes every acceptance case with and without a mesh beside it.

## Round-4 red team additions

### T: tickets and paths
- T1: a ticket not signed by the approver keys (or the checking signer) named in the bundle is refused, even inside a
  certificate from a valid issuer.
- T2: a ticket bound to another holder key fingerprint is refused.
- T3: a ticket segment for fleet B signed by fleet A is refused.
- T4: a path longer than the bundle's cap is refused.
- T5: a direct connection to n2 that skips n1 is refused (n2 admits ticketed opens only from n1's pinned egress address).
- T6: a reordered path is refused.
- T7: a compromised-n1 probe cannot open a stream to anything but its ticketed successor.

### V: verifiable evidence
- V1: an independent implementation verifies an exported log and its checkpoints.
- V2: a fabricated `auth_ok` leaf without the user's signature over the session fails verification.
- V3: a forked log is detected by a witness that is not the controller.
- V4: an export filtered per customer or principal verifies with inclusion proofs.
- V5: sessions through an existing OpenSSH bastion enter a witnessed log from its own auth log, and their export
  verifies offline; each record says which facts the bastion reported and which it could not (added 2026-12-13: the
  bastion adapters had no case).
- V6: as V5, for Warpgate's own log.
- V7: as V5, for Teleport's audit log.

### W: wire formats
- W1: every variant passes the committed positive and negative vectors for every signed object.
- W2: an object signed in one namespace is refused in another (cross-namespace replay).
- W3: an object with an unknown critical field is refused.

### C: signer and controller
- C1: a policy change in an unsigned commit is never signed into a bundle.
- C2: a push made with an automation or CI token is never signed.
- C3: an expiry-only re-sign cannot change any rule (policy hash unchanged).
- C4: a malformed heartbeat or enrolment request cannot crash the controller (fuzzed).

### E: enrolment
- E1: a second use of an enrolment token raises an incident and enrols nothing.
- E2: an unenrolled host cannot fetch any bundle or manifest.

### U: updates
- U1: a node refuses to run below the minimum version named in its bundle.
- U2: a release-key rotation and revocation drill completes with no node accepting the old key afterwards.

### B: break-glass (cut candidate)
- B1: a break-glass certificate works once, on one node, for one route.
- B2: break-glass is refused beyond the bundle's maximum window after `not_after`.
- B3: each use is audited locally and reported at the next sync.

### D: data protection
- D1: pruning a past checkpoint epoch keeps every later proof valid.

### More cases in existing groups
- P5: a worker cannot obtain a heartbeat signature, a hop statement or any signature over more than a 32-byte KEX hash,
  nor more exchange signatures than the monitor's count allows (amended 2026-12-13, MW-3 and MW-10).
- P6: a worker probe cannot open a connection to an unlisted target (dialling is the monitor's).
- P7: worker A cannot read worker B's memory, streams or metadata.
- S5: the node's disk restored to an older snapshot is detected (TPM counter where present, otherwise the controller sees
  a lower boot count or high-water) and raises an incident or refuses.
- S6: a forward clock glitch (year 2099) is recoverable through a controller-signed time-reset object.
- S7: setting the clock back cannot extend a live session past its deadline (monotonic reaper).
- S8: a software time-reset key is accepted in the manifest, but never on the controller: a manifest whose
  `timereset` role holds a bundle key or the `ctl` log key is refused, and the controller and the signer refuse to
  start while their key store holds a `timereset` private key (OD-10).
- O6: an unauthenticated flood cannot cause `audit_unavailable` (pre-auth events are counters; space is reserved for
  `open_ok` and `close`).
- X5: one user's sessions through n1 cannot starve other users at n2 (limits keyed on the authenticated predecessor).
- X6: a P-256 certificate without browser origin (no delegation extension, or a node without a browser rule) is
  refused before any ECDSA verification; both variants give the stated verdict on the ECDSA edge-case set of
  SPEC-formats section 3.1 (high-S, r and s range, point and curve checks, signature encodings) (OD-6).
- F6: a key-id collision does not evade the deny list (deny by CA fingerprint, serial and key fingerprint).
- F7: an acceptance not signed by the federation key is refused even inside a valid bundle.
- F8: B's audit names the individual A principal (`a/<principal>`), never only a mapped role.

### I: identity (ADR-0012)
- I1: the issuer mints certificates after a Keycloak sign-in and after a second OIDC provider's (Entra ID) with no
  provider-specific code.
- I2: every node case passes while the identity provider is unreachable.
- I3: a group-to-role mapping yields individual principals; a mapping that would produce a wildcard is refused.
- I4: a rule demanding step-up (`acr`) is refused after a plain sign-in and minted after the step-up.

### H: high availability (ADR-0013)
- H1: with one node of a hop group killed, new opens succeed through a sibling within 10 s using the generated client
  configuration.
- H2: a ticket naming a hop group is accepted on any member and refused on a node outside the group.
- H3: two issuers with separate CA keys are both accepted; revoking one in the manifest leaves the other working.
- H4: with the signer down for 6 days, no user or node is affected; the heartbeat shows `feed_stale` only after the
  configured warning time.
- H5: with one witness of a k-of-n set down, checkpoints still reach k cosignatures.
- H6: a break-glass certificate is refused on every node except the one it names.
- H7: a witness quorum at or below half (k <= n/2) is accepted, not refused: `jumpcheck-verify` reports the warning
  `quorum_below_majority`, and the auditor bundle states k, n and that a split view is possible (OD-12).

### L: telemetry and logging (ADR-0014)
- L1: a WAN outage carrying 72 h of records at the measured peak rate: the spool keeps all evidence; after reconnect
  the upload resumes from the last cosigned index with no gaps and no duplicates (amended 2026-12-14, operator: the
  outage lasts 1 h at an accelerated rate that writes the same volume; the evidence states the factor; effects that
  depend on elapsed time across days, such as expiry and holdover during the outage, are not shown by L1).
- L2: at the spool cap, debug is dropped first, then metrics, each with a counted gap; evidence is never dropped (when
  its reserved space is exhausted, O1 applies). Reading of 2026-12-12 (operator): the node keeps no debug or metrics spool; metrics
  travel only in the heartbeat (O5), debug is stderr kept by the service manager, so gaps stays 0 and nothing but O1
  applies. Reopen if a version stores either on the node's data volume.
- L3: a scanner over debug and operational logs finds no ticket, certificate, key or token after a full test run.
- L4: control characters, newlines and oversized values in principal, target, banner or client version cannot forge a
  leaf or break any parser of the log or the export.
- L5: evidence at rest and in transit is encrypted to the fleet's audit key; checkpoints and inclusion proofs verify
  without decryption.
- L6: SIEM export leaves the controller in OCSF or RFC 5424 over TLS; the node has no SIEM configuration at all.
- L7: each alert class (chain gap, feed_stale, rollback, break-glass, auth-failure spike, time unauthenticated)
  reaches the operator within one sync after reconnect.
- L8: daily write volume on the reference small board is measured and stays under its eMMC endurance budget for 5
  years.
- L9: when an evidence leaf cannot be signed or appended (signer error, key unavailable), new opens are refused with
  `audit_unavailable` as in O1, and `jumpcheck-verify` reports missing indices and deleted segments, not only bad
  signatures (CVE-2025-59339, signing that failed silently).

### Q: data surfaces (ADR-0015)
- Q1: every exported record carries its leaf index and checkpoint reference; a record altered after export fails `jumpcheck-verify` against the log.
- Q2: the auditor bundle verifies on an offline machine with `jumpcheck-verify`, and its signatures and hashes with `ssh-keygen -Y verify` and `sha256sum`, without controller access.
- Q3: the RFC 5425 export carries OCSF JSON records to a syslog sink in the lab; an export outage resumes by leaf index with no gaps or duplicates.
- Q4: T1 reads return per-reader pseudonyms only; a T2 re-identification without a reason is refused; a reader re-identifying records about themselves needs a second approver.
- Q5: every read above T0 (API, export configuration change, report, MCP) appears as an evidence leaf within one sync.
- Q6: the effective-access export lists every grant with all ADR-0015 fields; the standing-privilege metrics are computed; a principal removed at the IdP is flagged as an orphan.
- Q7: each binding detection (ticket use from a non-holder key, use outside window or target set, self-approval, break-glass) produces an OCSF Detection Finding with evidence references in a scripted run.
- Q8: control characters, oversized values and instruction-like text in free-text fields reach exports, reports and MCP results only as escaped structured values (extends L4).
- Q9: the MCP server is read-only: its tool list is static and signed; no tool writes, issues, revokes or returns content, keys or raw export; a token for another audience is refused; no caller token reaches the controller.
- Q10: MCP page caps and per-principal rate limits hold; every MCP call is an evidence leaf with caller, tool, parameter hash and result hash.
- Q11: a valid CAEP session-revoked SET for a mapped subject ends that subject's sessions within the push budget and lands a signed revocation in the next bundle; a bad signature, wrong audience or replayed `jti` is refused.
- Q12: OSCAL 1.2.x assessment results generated from an auditor bundle validate against the NIST schema, and each observation links proof hashes.
- Q13: the Veza OAA adapter output validates against the published schema and round-trips the effective-access export without loss.
- Q14: an OTLP logs export (mTLS) carries the same records as Q3; collector recipes deliver to Splunk HEC, Sentinel and Elastic in the lab.
- Q15: behavioural detections (first-seen target, approval and denial bursts, off-hours outliers) produce Detection Findings with evidence references.
- Q16: every read above T0 is answered only after the reader's signed read receipt is a leaf in the `ctl` log; a receipt signed by an unenrolled key, for another request or with another scope is refused; `jumpcheck-verify` checks a reader's receipt set against the log and reports a held receipt that the log lacks (OD-3).
