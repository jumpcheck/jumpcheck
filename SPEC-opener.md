# Opener interface (draft 2, 2026-12-12; draft 1 2026-12-07)

The interface between a fleet's controller and its opener (ADR-0019): how the opener reaches the controller, what
it asks for, what it checks, and what it sends back. Published so that a customer can audit the opener this project
ships, or build its own (OP6). The objects it carries are in `SPEC-formats.md`: the manifest's `custody` and
`openers` (4.1), opener logs and their `opening` and `answer` records (10.1, 10.3), the read receipt, the sealed
answer and the answer statement (10.6), and the opener request (10.8). Where this file and `SPEC-formats.md`
disagree, `SPEC-formats.md` wins.

## 1. Roles and trust
- The **opener** holds the `audit_key` private key, the pseudonym secret, its opener `key` and its log key. It is
  run by the customer (custody `opener`) or by the operator (custody `single_party`); the manifest says which, as a
  declaration of the fleet root.
- The **controller** relays: it queues reads whose receipts it has logged, stores and serves the logs and the epoch
  key files, and passes the opener's log to the witnesses. It never holds the `audit_key` private key unless it
  runs the opener itself.
- The opener **trusts nothing the controller says** that it cannot check: the manifest chain verifies from the
  genesis digest the opener is configured with; a log's leaves verify against a checkpoint cosigned by the
  manifest's witness quorum; a key file is used only when its epoch key matches the `ekc` of a verified epoch leaf; a
  receipt verifies against a reader holder signed by the manifest's `enrolment` role; the `evidence_read` leaf
  verifies by its key commitment. Controller responses are not signed, and need not be.
- Residual, stated: the controller can withhold work (a read is then not answered, and the reader sees that), and
  can delay or withhold leaves (the opener answers only from what is covered by a cosigned checkpoint, below). It
  cannot make the opener open something without a logged receipt, and cannot make it answer from fabricated
  leaves.

## 2. Transport
- The opener has **no listener**. It dials the controller at the origin it is configured with, over HTTPS with TLS
  1.3, and checks the controller's certificate against the trust anchors it is configured with (the WebPKI, or a
  pinned CA).
- **Mutual TLS (RFC 8705, section 2.2, self-signed certificate):** the opener presents a self-signed X.509
  certificate whose subject public key is the Ed25519 key of its manifest `key`, made fresh for each handshake.
  When the TLS session reaches the controller, the controller refuses a client certificate whose key is not that
  opener's key. A controller that terminates the openers' TLS itself, with no inspecting proxy on the way, can
  require the certificate on every call.
- The opener follows no redirect: a signed call goes to the configured origin or fails.
- **Signed requests:** every call also carries an opener request (`SPEC-formats.md` 10.8) in the header
  `Jumpcheck-Opener-Request`, as the base64 of its envelope. It names the fleet, the opener, the operation, the
  controller's origin, the time, a nonce and the digest of the request body, and is signed with the opener `key`.
  It is checked on every call, so the interface still authenticates where a TLS-inspecting proxy ends the TLS
  session on the way (OP3). The controller remembers each nonce for as long as its request could still pass: 300
  seconds plus twice `skew_s`. It keeps nonces in memory only, so after a start it refuses every request dated
  before its start time plus `skew_s` (`expired`): nothing seen before a restart passes after it. An opener whose
  calls are refused this way signs them again; they pass within twice `skew_s` of the start.
- Every call is `POST <origin>/opener/v1/fleets/<fleet>/<op>` with a JSON body (UTF-8, `application/json`). Binary
  values are standard base64 with padding. Errors are RFC 9457 problems with a registry `code` where one applies.

## 3. Operations

| Op | Body | Answer | Purpose |
|---|---|---|---|
| `manifests` | `{"from": <serial>}` | `{"envelopes": [b64]}` | manifest envelopes from that serial on, in order |
| `topologies` | `{"from": <serial>}` | `{"envelopes": [b64]}` | the same for the topology chain, whose node log keys the checkpoints need |
| `log` | `{"log": <id>, "from": <idx>}` | `{"leaves": [b64], "checkpoint": <note, b64>, "more": bool}` | one page of stored leaves from `from` towards the newest cosigned checkpoint's size, and that checkpoint; `more` says the checkpoint covers leaves past the page |
| `key_file` | `{"log": <id>, "epoch": <n>}` | `{"file": b64}` | the epoch key file of SPEC-formats 10.1, sealed to the `audit_key` |
| `claim` | `{"max": 1..16, "wait_s": 0..30}` | `{"jobs": [job]}` | reads waiting for an answer; waits up to `wait_s` when there are none |
| `result` | `{"request_id": .., "sealed": b64}` or `{"request_id": .., "refused": {"code": .., "detail": ..}}` | `{}` | the sealed answer of a job, or why it was refused |
| `append` | `{"leaf": b64}` | `{"size": <n>}` | the next stored leaf of the opener's own log |
| `checkpoint` | `{"note": b64}` | `{}` | a checkpoint of the opener's log, signed with its log key, for the witnesses |
| `export_files` | `{"request_id": ..}` | `{"files": {path: b64}}` | for a claimed export job: the controller's part of the bundle (section 4.1): `manifests/`, `topologies/`, `bundles/`, `readers/`; no log file, no `release/` |
| `checkpoint_of` | `{"log": .., "size": ..}` | `{"checkpoint": b64}` | one published checkpoint of a log by size (404 when none): an export cut at an older size (section 4.1 step 6) |

A job is `{"request_id", "receipt", "query", "ctl_idx", "ctl_leaf", "ctl_leaf_key", "holder"}`: the receipt
envelope, the query bytes exactly as the reader sent them, the index, stored bytes and leaf key of the
`evidence_read` leaf that carries the receipt, and the envelope of the reader's holder object. A claimed job is held
for this opener for 120 seconds; with no result by then it is offered again, to the opener that claimed it first,
and to another opener of the fleet only once the job is 600 seconds old, so two openers do not both open one read
while the first is still at work. A result for a job that is no longer held is refused (`409`); the opener's log
still shows the opening. The controller cannot open a result, but it refuses one without the shape of section 10.6
of `SPEC-formats.md` (a 32-byte encapsulated key, a padded frame of a power of two from 1024 bytes, a 16-byte tag)
and a refusal whose code is not a registry code or whose detail is not one printable sentence of at most 512 bytes
(`field_invalid`).

A page of `log` holds at most 4096 leaves and 8 MiB of them (one leaf at least). The opener asks for the next page
until `more` is false and verifies the last page's checkpoint against all the leaves it got; a page that says
`more` with no leaves, or a sync past 4096 pages, is refused (`size_exceeded`).

`append` takes the leaf at the log's next index only: the controller refuses another index, and refuses a leaf that
is not a well-formed opener leaf of this opener's log (`leaf_invalid`). The opener stores its log itself; the
controller's copy is what readers, auditors and the witnesses see, and a checkpoint the witnesses cosigned is the
point both copies agree on.

## 4. A read, at the opener (normative)
For each job, in this order; the first failure refuses the job with its code and opens nothing:
1. The request id is 32 lowercase hex digits (`field_invalid`). When the opener's own log already holds an
   opening for it: with an answer leaf, the opener sends its sealed copy of that answer again, or refuses
   (`receipt_replay`) when it no longer holds one; without one, the job resumes (step 5).
2. The holder verifies as a kept object against the manifest (`SPEC-formats.md` 18), is a reader, and is in force
   at the time of the `evidence_read` record.
3. The `evidence_read` leaf opens with `ctl_leaf_key` (key commitment, then AES-GCM), its `log` is `ctl` and its
   `idx` is `ctl_idx`; its record carries exactly the job's receipt bytes, and that receipt passes section 10.6 at
   the record's `t` against the record's members, as `jumpcheck-verify` checks it (`SPEC-formats.md` 10.4). The
   record's `t` is not ahead of the opener's clock by more than `skew_s` (`not_yet_valid`). When a cosigned ctl
   checkpoint covers `ctl_idx`, the leaf there is the job's (`opening_unlogged`); when none does yet, the opener
   keeps the index and the leaf's digest and compares them once one does (section 6).
4. The record's `query_hash` is the digest of the job's query bytes, and the query's `tier`, `logs`, `from_idx`,
   `to_idx` and `reason` are the record's (`receipt_mismatch`). A T2 read needs the record's `second` and
   `second_approval` (`SPEC-formats.md` 10.6.1, `read_second_approver` without them); tier scopes from
   customer-signed objects are still not applied (section 8). A
   range of more than 65536 indices (`to_idx - from_idx + 1`) is refused (`size_exceeded`); the controller refuses
   such a query already when it is offered, so this bounds the work of one read before anything is opened.
5. The opener appends its `opening` leaf (`purpose` `read`, the request id, the receipt digest, `ctl_idx`, the
   scope), syncs it to disk, and sends it with `append`. Nothing has been decrypted before this point. A resumed
   job writes no second opening: the logged one must carry the job's receipt digest, `ctl_idx` and scope
   (`receipt_replay` otherwise), and it is sent before the opener goes on.
6. For each node log in scope, the opener syncs its copy (`log`), verifies the checkpoint (for this log, signed by
   the log key the topology pins, witness quorum, consistency with what it verified before), that its leaves hash
   to the checkpoint's root and pass the stored-leaf checks of this log in order, fetches the key files of the
   epochs the range touches (`key_file`), and opens only the records from `from_idx` to `to_idx` that the checkpoint
   covers. Records past the cosigned size are not answered; the answer's `next_from_idx` says where the covered
   part ends. A key file the controller does not hold refuses the job (`leaf_missing`): rows are never left out
   silently. A transport fault is not a refusal: the job is offered again and resumes.
7. It builds the answer (section 5), signs the answer statement, seals statement and answer to the receipt's
   `answer_key` (`SPEC-formats.md` 10.6), keeps the sealed copy on disk, appends its `answer` leaf, and sends
   `result`. The sealed copy is deleted once the controller has the result.

The reader's receipt call waits a short while for the result; when the opener has not answered by then, the
controller answers `202` with the ctl index and leaf key, and the reader fetches the sealed answer with
`GET /api/v1/fleets/<fleet>/reads/<id>/answer` (`getReadAnswer`). The controller holds a sealed answer for that
until 300 seconds after its result (ADR-0019). A sealed answer the reader loses after that needs a
new read, which is a new opening.

## 4.1 An export (auditor bundle), at the opener (normative, draft 2)
An export is a read (section 4) with `surface` `export`. Its query bytes are the export request of
`SPEC-formats.md` 10.7 step 1 (`export_id`, `filter` when filtered, `logs` with their sizes); the receipt's `tier`
is `t2` (leaf keys open clear principals), its `export_id` and `logs` are the request's, `from_idx` is 0 and
`to_idx` the largest size less one. Steps 1 to 3 of section 4 apply; then:
4. The query parses as an export request whose `export_id` and log set are the record's (`receipt_mismatch`); the
   sizes add up to at most 32768 (`size_exceeded`); the record passes `SPEC-formats.md` 10.6.1.
5. The opening, as section 4 step 5, `purpose` `read`. An export job is held for this opener for 900 seconds, not
   120, and offered to another opener only once it is 1800 seconds old.
6. The opener syncs every requested log (`log`) to at least the requested size, which must be the size of a
   checkpoint it verified (`leaf_missing` otherwise: a bundle is never cut at an uncovered size), and fetches
   `export_files`. The opener keeps the newest 256 checkpoints it verified per log; for a size below its newest
   head that it never synced as newest it fetches the published checkpoint (`checkpoint_of`), verifies its quorum
   and keeps it only if its root is that of its own first `size` leaves (`leaf_missing` otherwise, its newest size
   in the detail). Its manifest and topology chains must equal the opener's own synced chains from serial 1 to its
   high-water serials, and every reader holder must be one the opener checks as kept (`opening_unlogged`
   otherwise). The leaves, checkpoints and consistency proofs come from its own copy.
7. It opens every record of the requested logs (`key_file` for every epoch, `ctl` included) and releases a leaf key
   for each, except: an `auth_ok` whose certificate's `valid_before` + `skew_s` is after `created`, with every record
   of its session (counted in `withheld`; v1 has no override); with a filter, every record the filter does not
   select (section 10.7.1). It writes `statement.json` (`created` its clock, `newest` its newest verified sizes), the
   log files and key files, computes `SHA256SUMS` over them and the controller's files, and runs section 10.7 steps
   1 to 5 over the whole content; a bundle that does not verify is never signed (`auditor_bundle_invalid`, the step
   in the detail).
8. It signs the answer statement over the bytes of `SHA256SUMS`, seals it with the export files
   (`SPEC-formats.md` 10.7.2) to the receipt's `answer_key`, appends its `answer` leaf, and sends `result`. A resumed
   job sends the sealed copy it kept.

The controller takes the digest from the opener's `answer` leaf (its log is in clear), writes the `export` leaf
(format `auditor-bundle`, `sink` `reader`, that digest), waits for a cosigned `ctl` checkpoint covering it, and hands
the reader its part and `release/` less `release/answer.json` and `release/SHA256SUMS` (API `reads/exports` and
`reads/{request_id}/export`); the reader's tool adds both. The release is built once, at the first cosigned
`ctl` checkpoint over the export leaf, with keys for this export's `evidence_read` and `export` leaves and for `approval` leaves in the stretch only; it is
handed out for 300 seconds from the first fetch and never after `created` + 86400. `reads/{request_id}/answer`
refuses an export (409): its answer leaves only with its export leaf. An `export_id` is used once per fleet. The
controller refuses at the offer, and the opener before it decrypts, a request whose stored leaves would not fit the
16 MiB answer cap. The opener refuses a request without `ctl`, a chain file with another spelling of a serial, and a
node bundle of a log the export does not hold. A custody `single_party` fleet does the same with the operator's opener; a `keyless` fleet has
only the controller's `ctl`-only bundle.

## 5. The answer
`ReadAnswer` of `api/openapi.json`, built by the opener:
- `content` is `opener-statement` at T1 (rows are projections in the opener's word, signed by its statement) and
  `verified` at T2 (every row carries its leaves with their leaf keys, which the reader checks itself).
- Each row's `refs` names the records it was derived from; `proofs` carries the checkpoint each log was answered
  from and an inclusion proof for every ref.
- At T1 session ids are pseudonyms as well: `sn1:` and the first 16 bytes of HMAC-SHA-256 over `sid:<node>:<sid>`
  with the same salt, so two readers cannot join their rows on a session id. A principal the range does not show
  (its `auth_ok` lies before `from_idx`) is `null`. Times, nodes, targets and tickets stay exact at T1 (ADR-0015):
  pseudonyms keep one reader from naming people, not readers who pool their answers.
- At T1 principals are pseudonyms: `pn1:` and the first 16 bytes of HMAC-SHA-256 over the principal, keyed with the
  reader's salt. The salt is HMAC-SHA-256(pseudonym secret, `jumpcheck-pseudonym-salt-v1:<fleet>:<reader>`); the
  pseudonym secret is 32 random bytes the opener makes once and never sends anywhere (SPEC-formats 2, SF-21).
- Resources the opener answers in this draft: `sessions` (one row per `sid`: node, start, principal, targets,
  whether and why it closed, bytes) and `accesses` (one row per `open_ok`: node, time, principal, rule, target,
  ticket, scope). Any other resource is refused with `field_invalid` and a detail that names it.

## 6. Outage and restart
- When the opener is unreachable, reads are logged and wait; collection, T0 and access continue. The controller
  reports a job older than 120 seconds without a result.
- The opener's own log is on its disk; at start it reads it back, checks that it is contiguous and well formed,
  and indexes every opening by request id and every answer by its opening. A last line without its newline is a
  write a crash cut short, never sent, and is dropped. Its copies of the node logs are rebuilt from the controller
  and re-verified; nothing is trusted from a previous run except its own log, its secrets, its sealed copies and
  its ctl watch list.
- The ctl watch list (`ctl-watch.json`) holds each `ctl_idx` the opener opened a read for before a cosigned ctl
  checkpoint covered it, with the digest of the leaf it was shown. When a cosigned checkpoint covers the index and
  the leaf there differs, the controller showed the opener a read its log does not hold: the opener stops answering
  and says so, until the fleet's auditor has looked at its own log and that list.
- The newest manifest the controller serves must not have ended (`not_after` plus `skew_s`): a controller that
  withholds newer manifests cannot keep the opener on an old one, and the opener answers nothing until a current
  one arrives.
- Nodes log the manifest serial they run on in clear (the `state` of epoch and `bundle_apply` leaves). The opener
  keeps the highest serial a cosigned node log shows (`manifest-hw`) and answers nothing while the controller's
  chain ends below it: a manifest the fleet already runs on cannot be held back from the opener alone.
- At every sync, before it sends anything, the opener reads its own log back from the controller (`log` with its
  own id) up to the newest cosigned checkpoint and compares it with its disk. A cosigned copy that differs, or
  holds leaves the disk does not, stops the opener until the fleet's auditor has looked: either the disk lost
  leaves the witnesses already saw, or the controller shows others leaves this opener did not write.

## 7. Reference build
`opener/` and `cmd/jumpcheck-opener` follow this file; `opener/opener_test.go` runs a read end to end against the
demo fleet (a real ctl ledger, the queue, the opener over HTTP and TLS) and checks the answer as a reader would.

## 8. Not in this draft
Tier scopes from customer-signed objects (ADR-0019 defaults; the second approver is section 4
and SPEC-formats 10.6.1 since draft 2); `detect` and `export` openings without a reader, and pushing findings and
exports to the customer's sinks (OP4); high availability beyond several openers each with its own log.

## References

### Normative
- RFC 8705, OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens (section 2.2,
  self-signed certificates): <https://www.rfc-editor.org/rfc/rfc8705>
- RFC 9457, Problem Details for HTTP APIs: <https://www.rfc-editor.org/rfc/rfc9457>
- RFC 5280, Internet X.509 Public Key Infrastructure Certificate and CRL Profile: <https://www.rfc-editor.org/rfc/rfc5280>
- `SPEC-formats.md` (this repository): the auditor bundle and the reason-code registry.

### Informative
- RFC 9110, HTTP Semantics: <https://www.rfc-editor.org/rfc/rfc9110>
