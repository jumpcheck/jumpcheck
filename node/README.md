# node
The jump node: SSH in, TCP out to pinned successors and targets. Go on x/crypto/ssh (ADR-0002, decided 2026-12-07).
Must pass every case in `docs/acceptance-criteria.md` marked for the node.

## Built (2026-12-07, first cut)
- `Load`: the node file (pinned fleet and genesis, manifest and topology chains as envelopes, the bundle in force)
  verified from the genesis, the bundle at the start time, applied.
- Logins: certificates only; once the user's signature verified, steps 1 to 12 run in `objects.Auth` with the
  session id, the user's signature (through the carried x/crypto hook `AuthSignatureCallback`, ADR-0002), the
  source address and the user name. Each login yields an `auth_ok` record (SPEC-formats 10.3) with `sid`,
  `user_sig`, `host_sig` and `host_key`, which passes the auditor's V2 check on its own; refusals yield `auth_fail`
  with the registry code.
- Opens: `direct-tcpip` only, step 13 in `objects.Open`, then the relay; `open_ok`, `open_fail`, `close`. Session
  channels and global requests (remote forwards) are refused.
- The connection closes at the certificate's `valid_before` (Z1). A panic in one connection closes that connection.
- `cmd/jumpcheck-node` listens on the bundle's listen set (Z5) and seals its records in an audit log (`-log DIR
  -logkey KEY`, SPEC-formats 10). It refuses to start without one unless `-clear-records` asks for a lab run: then
  records go in clear as JSON lines to `-records` or standard output, and it warns at start (L3).
- `node_test.go`: client > node-1 > node-3 > target on loopback with a lab kit, each lab certificate refused with
  its code, the ticketed path only (T5), expiry close (Z1), V2 on every `auth_ok`.

## Bundle sync (2026-12-08, `sync.go`, SPEC-formats H10)
- `Sync` pulls the node's own bundle envelope every interval from a `Source`: `HTTPSource` (HTTPS; plain HTTP only to
  loopback; redirects refused; capped at the bundle size limit) or `FileSource` (a mirror kept current by something
  else). `jumpcheck-node -sync <url or file> -sync-every 1m`.
- `Apply` verifies it (steps 7 to 11), persists the high-water serial and the floor first, makes it the bundle in force
  and writes `bundle_apply`. The payload in force again is no change; a refused bundle is a counter
  (`sync:refused:<code>`), a failed fetch `sync:fetch_failed`.
- Every live login repeats steps 1 to 12 (`objects.Recheck`) and every live channel step 13 plus its rule id, kind and
  scope; failures close with `deny_listed` or `bundle_change` (counter `revoked:<code>`). The session end is computed
  again, so a newer bundle also moves `bundle_expired`. A login or channel decided while a bundle was being applied is
  rechecked when it registers.
- `sync_test.go`: Z2 (deny closes the live session, new logins refused), a removed rule ends only its sessions, the
  same policy keeps sessions, rollback refused, S1 restart from an older node file refused, the deadline and its
  timer move, HTTP source rules. Mutation-checked (9 mutants, all caught).
- Not yet: manifest and topology updates over sync (restart with a new node file), TUF-shaped timestamp metadata
  (section 19 answer 10 accepts per-node freshness), F3 withdrawal over a live channel is covered by the same
  recheck but has no node test yet.

## Red team 2026-12-07
An internal review: the session ends with the ticket (J1); deferred unlock and recover everywhere;
refusals are counters, never records (O6); handshake, per-source and channel caps; M6 algorithms only; records per
SPEC-formats 10.3. What it left open was decided on 2026-12-07 (`docs/decisions/2026-12-07-node-redteam-decisions.md`).

## Front listener (H15)
`ServeFront` with `Config.Front` (flags `-front-listen`, `-front-sources` or `-front-uid`, `-front-id`,
`-front-proxy`): raw SSH from a TCP-mode proxy that terminates TLS on 443 (HAProxy or nginx `stream`), after a strict
PROXY v2 header. The claimed address is recorded as `src_claimed` and decides nothing; only position 0 from `client`
logs in (`front_scope` otherwise); break-glass only with the bundle's `break_glass.via_front`. Own pools: counters
`conn_refused:front_conns`, `front_peer`, `front_header`, `front_handshakes`, `front_per_source`, and `front_local`.

## Not built yet
Privilege separation (P3, P4: entry condition of ADR-0002), the node log writer (sealed leaves, epochs, checkpoints;
records go to `Config.Record` until then), flood counters and pre-auth limits (X5, O2), the audit-full rule (O1),
manifest and topology updates over sync.
