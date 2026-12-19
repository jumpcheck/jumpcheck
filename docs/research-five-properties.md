# Prior art for the five properties (research, 2026-12-05)

We borrow ideas, not stacks. [V] = checked against a source on 2026-12-05; [M] = from memory, verify before it
goes into an ADR. Acceptance cases derived from this: `acceptance-criteria.md`.

## Zero trust
Pitfalls
- Session outlives the credential (all three prototypes). Teleport needed `disconnect_expired_cert` plus locks [V option; M semantics].
- Auth callback state confusion: CVE-2024-45337 (x/crypto `PublicKeyCallback` per offered key) [V]; x/crypto
  v0.52.0 fixed CVE-2026-39828 (permissions dropped on partial success), CVE-2026-46595 (source-address skipped),
  CVE-2026-39831 (FIDO user-presence never checked) [V].
- Authorisation frozen at connect: OpenSSH `permitopen` is evaluated once (prototype finding).
- Agent forwarding as a pivot: matrix.org, April 2019 [V].
- Public pre-auth listener: regreSSHion CVE-2024-6387 [M].

Ideas, own minimal form
- Expiry reaper: each connection holds deadline = min(cert `valid_before`, bundle `not_after`); every bundle load
  re-evaluates live channels against rules and the deny list (Teleport idea).
- Check mode: rule field `max_auth_age`; the issuer stamps auth time in a certificate extension (Tailscale SSH idea).
- Agentless device trust: the issuer writes a `device` extension only for an attested FIDO/TPM-bound key; a rule can
  require it (Teleport device trust idea). The node never talks to a device agent.
- Dark node: bind only the mesh interface; refuse to start otherwise (OpenZiti, Boundary workers dialling out [M]).

## Federation
Pitfalls
- Pooled trust roots: SPIFFE Federation 7.3, verify only against the bundle of the identity's own trust domain [V].
- Mapping bug gives foreign users native roles: Teleport 5.2.1 [V, release note].
- Origin not bound to identity: Mastodon CVE-2024-23832 [M].
- Peer infrastructure reaching through you: Teleport GHSA-hw4x-mcx5-9q36 (withdrawn) [V].
- Endpoint profile inferred from a URL: SPIFFE 7.1/7.2 says configure it [V].

Ideas
- Per-peer key set, never a merged CA list; mapping deny-by-default into a namespace the peer cannot name.
- Early key publication: `peer_user_ca` as a list plus `refresh_after` (SPIFFE 4.1, 3-5 refresh periods ahead [V]).
- Effective lifetime = min(cert, acceptance maximum, acceptance `not_after`, bundle `not_after`); route ticket
  path length capped (OpenID Federation metadata policy and `max_path_length` [M]).
- Audit share gives the peer a stable pseudonym per principal (eduroam Chargeable-User-Identity idea [M]).

## Survivability
Pitfalls
- Rollback state not persisted (prototype finding); go-tuf CVE-2022-29173 [V].
- A frozen feed looks healthy (TUF timestamp role [M]).
- Break-glass that depends on what is down: Facebook outage 2021-10-04 [M].
- Boards without RTC boot in the past and accept expired material [M].
- Re-enrolment needs the dead controller (SPIRE single-use join tokens [M]).

Ideas
- Persistent high-water: one atomically written file `{serial, max_seen_time}`, TPM NV counter where present (TUF
  trusted metadata, Android AVB rollback index [M]).
- Time floor: never run with now < max(build time, last bundle signing time, last audit timestamp) (systemd-timesyncd,
  Roughtime [M]).
- Fail-closed window as signed data, not code (Consul `acl down_policy`, Nomad `disconnect.lost_after` [M]).
- A/B update with a tries counter and automatic revert (ChromeOS update_engine [M]).
- Controller restore drilled, not assumed.

## Observability
Pitfalls
- A bare hash chain can be truncated or forked without an external head (Crosby-Wallach 2009 [M]).
- Split view by a compromised controller; C2SP tlog-witness refuses a same-size different root [V].
- Audit fails open and floods (prototype finding); auditd `disk_full_action`, `backlog_limit` [M].
- Rejected-channel bookkeeping as DoS: x/crypto CVE-2026-39827 [V].
- Storage corruption poisons the chain (CT log Yeti 2022 bit flip [M]).

Ideas
- Audit write is part of the decision: no line, no open. Bounded queue; per-principal rate limit with a counted
  `suppressed=N` line.
- Checkpoint plus cosignature (C2SP signed-note, tlog-checkpoint, tlog-cosignature [V]): the heartbeat carries
  `{origin, size, head}`; the controller returns a timestamped Ed25519 cosignature; a second witness later.
- Keep lines Merkle-ready (leaf = line hash) so inclusion proofs can come later without rewriting history.
- Metrics inside the signed heartbeat; no listener.

## Small footprint and hardening
Pitfalls
- A transitive dependency in the daemon: xz CVE-2024-3094 via libsystemd [M].
- Sandbox silently off: go-landlock GHSA-vv6c-69r6-chg9 [V]; Landlock network rules need ABI v4 (kernel 6.7) and
  filter ports [V].
- Work in the privileged process: regreSSHion; OpenSSH split sshd-session and sshd-auth [M].
- GOMEMLIMIT is soft, not an OOM guard [M].

Ideas
- Self re-exec privsep: the same binary as `net` (no keys, sandboxed) and `key` (host key signing, audit append)
  over a socketpair with 3-4 message types (OpenSSH privsep, OpenBSD smtpd [M]); about 300-500 lines.
- Phases: load keys and bundle, bind, lock; refuse start when the sandbox self-test fails.
- Counted budgets in CI; `CGO_ENABLED=0 -trimpath -buildvcs=false`, SOURCE_DATE_EPOCH, two-builder digest compare;
  govulncheck; SBOM from the build graph; capability diff on dependency updates (capslock idea [M]).

## SSH, cross-cutting
- Terrapin CVE-2023-48795: GCM-only plus strict KEX; assert with ssh-audit [M].
- x/crypto v0.52.0: 13 CVEs from an NCC Group review, including CVE-2026-46597 (server panic in the AES-GCM decoder,
  our only cipher) and CVE-2026-39829 (pre-auth CPU burn) [V]. Pin >= 0.52.0; reject non-ed25519 keys before parsing.
- russh: CVE-2025-54804, CVE-2024-43410, CVE-2026-42189 (pre-auth DoS) [V].
- OpenSSH CVE-2025-26466 pre-auth ping flood; `PerSourcePenalties` + `PerSourceNetBlockSize` is the idea for our
  IPv6 /64 slot finding [V].
- ProxyCommand host-name injection CVE-2023-51385 [M]: client config generation emits fixed strings only.
- Tests: sshamble, ssh-audit, native fuzz targets on packet and certificate parsing, 72 h soak.

## Effect on the language decision
1. x/crypto now has an independent audit (russh does not); Go entry conditions: x/crypto >= 0.52.0 and privsep so a
   decoder panic kills one network worker.
2. Z1, Z2, F3 and O2 are not expressible in stock sshd `permitopen`; only Go, Rust or the untested ForceCommand
   helper can pass them. Build that variant against Z1-Z4 before deciding.
3. The ForceCommand variant costs client simplicity (ProxyCommand) but brings privsep and PerSourcePenalties free.
4. Self re-exec privsep is equally feasible in Go and Rust and removes OpenSSH's main structural advantage.
5. Sandboxing needs a start-time self-test in any language: no differentiator.
6. Rust stays held back by russh's pre-auth DoS history and single maintainer.

## Sources
- https://groups.google.com/g/golang-announce/c/a082jnz-LvI/m/s1YmlO5LCgAJ
- https://www.nccgroup.com/research/public-report-go-xcryptossh-cryptographic-implementation-review/
- https://spiffe.io/docs/latest/spiffe-specs/spiffe_federation/
- https://newreleases.io/project/github/gravitational/teleport/release/v5.2.1
- https://advisories.gitlab.com/pkg/golang/github.com/gravitational/teleport/GHSA-hw4x-mcx5-9q36
- https://goteleport.com/docs/zero-trust-access/management/trustedclusters/
- https://nvd.nist.gov/vuln/detail/CVE-2022-29173
- https://advisories.gitlab.com/pkg/cargo/russh/
- https://advisories.gitlab.com/pkg/golang/github.com/landlock-lsm/go-landlock/GHSA-vv6c-69r6-chg9
- https://docs.kernel.org/userspace-api/landlock.html
- https://openssh.com/txt/release-9.8 and https://openwall.com/lists/oss-security/2025/02/18/4
- https://matrix.org/blog/2019/05/08/post-mortem-and-remediations-for-apr-11-security-incident/
- https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md and https://c2sp.org/tlog-witness
- https://github.com/runZeroInc/sshamble

Not yet covered: Pomerium, NetBird SSH, pam-ussh, Uptane, Rekor specifics.
