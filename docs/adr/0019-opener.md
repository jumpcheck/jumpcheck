# ADR-0019: The opener
Status: accepted (operator, 2026-12-07) after a red team the same day; OP0 to OP6 decided by the operator (Outcome).
The Proposal section is the draft; where the Outcome differs, the Outcome holds. Not built.
Builds on the record-opening decision (`docs/decisions/2026-12-07-record-opening.md`, RO1 to RO5 and the RO3
revision), ADR-0010 (tenancy), ADR-0015 (data surfaces), ADR-0018 (API, R1 and R6), SPEC-formats 2 (pseudonym),
10.1 to 10.6.

## Context
RO2 makes a customer-run opener the default place where node usage records are opened; the controller opens only
when the customer opts in (single-party mode), and a fleet with neither runs keyless. RO3 (revised) puts the full
binding detections, with references to the evidence, where records are opened. RO5 keeps T2 re-identification as
procedural four-eyes, enforced and logged by the opener. Nothing yet says what the opener is, how the controller
reaches it, what it returns, or how its openings become evidence.

Constraints already fixed elsewhere:
- An offer must name the digest of the answer before the receipt exists (SPEC-formats 10.6 step 1), so the answer
  is built, and records opened, before the reader has signed anything. The controller now bounds unsigned offers
  per reader; the opener has to make every opening visible, receipted or not.
- The pseudonym salt is a secret held where pseudonyms are made (SPEC-formats 2, SF-21); with an opener, that is
  the opener.
- The operator always reads `ctl` (the red team of the record-opening decision, point 2); anything the controller
  relays in plaintext is operator-readable.
- The red team of the withdrawn field-split proposal, finding 3: T1 answers carry targets and times; relayed in
  plaintext they hand the operator what RO1 keeps from it.

## Proposal
1. **What it is.** One binary, run by the customer (on its own host, or in its own cloud account), holding the
   `audit_key` private key, the pseudonym salts and its own log key. It has no inbound listener: it dials the
   controller over mutually authenticated TLS (RFC 8705 client certificate bound to its `opener_key`) and pulls
   work. A customer can audit it as a small program with one job.
2. **Manifest.** Two new members: `opener_key` (Ed25519 vkey; signs its log and identifies it to the controller)
   and `custody` (`opener`, `single_party`, `keyless`), which the console and the auditor bundle show. A manifest
   signed by the customer's fleet root is what makes an opener the fleet's opener; the controller cannot appoint
   one.
3. **Work it takes.** Each job names a `request_id` the controller created for an open offer, the query (as the
   reader sent it) and the reader's token claims. The opener checks the query against the tier rules (scopes,
   `reason` at T2, the second approver when the reader is a subject of the records), and refuses a job whose
   `request_id` it has seen before. For a receipt, the controller passes the envelope; the opener verifies it
   (SPEC-formats 10.6) before it releases any leaf key at T2.
4. **Every opening is a leaf in the opener's own log.** Before it opens anything, the opener appends an
   `opening` leaf (request id, reader `iss`/`sub`, tier, logs and index range, query hash, and after the build the
   answer digest) to its log `opn`, checkpointed and cosigned by the fleet's witnesses like any other log. The
   controller's `evidence_read` leaf says the reader signed; the opener's leaf says the records were opened. An
   opening with no matching `evidence_read` within the offer's lifetime is an abandoned offer, visible to the
   customer and the auditor, not only counted by the controller.
5. **Answers are sealed to the reader.** The query carries a fresh X25519 public key made by the reader's client
   for this read (in the browser a non-extractable WebCrypto key; it is inside the query, so the receipt's
   `query_hash` binds it). The opener seals the answer to that key (HPKE base mode, info
   `jumpcheck-answer-v1:<fleet>:<request_id>`), and the offer's digest is over the sealed bytes. The controller
   relays bytes it cannot read; the reader checks the digest, then opens. T2 leaf keys travel inside the sealed
   answer.
6. **Detections and exports.** The opener runs the full binding detections (SPEC-formats 6.5, ADR-0015 item 6)
   over the records it can open, and pushes identified findings and SIEM exports straight to sinks the customer
   configures. To the controller it sends only findings by class with leaf references (log, index), so the
   console can show "finding X at node-1 leaf 412" and link the T0 proof without an identity. The heartbeat
   verdict counters stay as the signal for every fleet.
7. **Outage.** When the opener is unreachable, T1, T2, exports and detections pause; collection, T0, access and
   the heartbeat counters continue. The controller alerts after a configured gap, and the opener resumes by leaf
   index per log (its own checkpoint of what it has processed), so nothing is skipped.
8. **Single-party mode** is the same program run by the operator next to the controller, with `custody` =
   `single_party` in the manifest. One code path; the difference is who runs it, which the manifest states and
   the auditor bundle labels.

## Red team (independent agent, 2026-12-07; findings 1 and 3 checked against `controller/apiserver/reads.go`)
Verdict: sound to accept with fixes; points 3 and 5 have a hole that leaks T1 as written.
1. Critical: the offer must name the answer digest (SPEC-formats 10.6 step 1), so the sealed answer reaches the
   controller at offer time and it holds it (`reads.go`, `held.answer`). A controller can put its own X25519 key in
   a job's query, decrypt the answer and never send a receipt; the opener's log shows only an abandoned offer. Fix:
   the opener keeps the answer at every tier and releases it only after verifying the receipt itself (reader in
   force under the manifest, `query` the digest of the job's bytes, `result` its own digest).
2. High: before a receipt, the reader in a job is the controller's word. Label it "claimed" in the `opening` leaf;
   the opener bounds abandoned openings itself; better, the opener checks the reader's DPoP-bound token or the
   reader signs the query. Add a `release` leaf (request id, receipt digest): a release with no `evidence_read` in
   `ctl` is opener-signed proof that the controller omitted a read.
3. High: leaks the draft misses. The query's filter (node, target, ticket) and the T2 `reason` reach the controller
   in plaintext (`reads.go` Query/Filter), and the reason sits in the `ctl` receipt; seal them to an opener
   encryption key in the manifest and put `reason_digest` in the receipt. Answer length leaks the row count: pad to
   buckets. Findings as class + node + leaf index give exact time and connection position, which the operator joins
   with its issuer records (the field-split finding 1 again): by default class + node + heartbeat interval, the leaf
   reference only through a T1 read. `opn` leaves are sealed under 10.1 like any log.
4. High: tier rules (scopes, the second approver) must come from customer-signed objects, and the second approver's
   signature be checked against the manifest's `approvers`, not taken from controller configuration.
5. Medium: detection passes and push exports are openings without a reader: an `opening` member `purpose` (`read`,
   `detect`, `export`), one leaf per pass; the leaf fsynced before decrypting; seen request ids come from the log.
6. Medium: `custody` is declared, not attested (as the `timereset` row of SPEC-formats 20): an MSP hosting "the
   customer's opener" is single-party in disguise; the auditor bundle says "custody declared by the fleet root".
7. Medium: TLS-inspecting egress proxies break RFC 8705: signed jobs at the application layer as a fallback. HA:
   `opener_key` a set (1 to 4), one `opn` log per instance. One opener may serve several fleets.
8. Low: the reader key single-use; an opener signature over (request id, plaintext digest) inside the sealed
   answer, so the reader can prove content to a third party and R1(a) becomes "opener statement"; the controller may
   keep the ciphertext for re-fetch until the offer expires.
Browser: X25519 in WebCrypto since Chrome 133 and Firefox 130 (cited sources); Safari version uncertain; HPKE is
not in WebCrypto, so a JavaScript HPKE layer over `deriveBits` is needed.
Prior art (from memory): Google EKM with Key Access Justifications (the justification is the provider's claim,
not tied to data); AWS XKS (the provider still holds plaintext data keys after unwrap: "A with extra hops");
Microsoft Customer Lockbox (approval log is the provider's) and Double Key Encryption (breaks server-side search,
the cost point 6 accepts); Signal sealed sender (timing de-anonymised senders); Cloudflare Keyless SSL (customer-run key
servers).
Simpler alternative: receipt first. The reader signs a receipt over the query and a nonce; the opener opens only
after it, then signs the answer digest in `opn` and inside the sealed answer. No opening before a receipt, no
abandoned offers; findings 1 and 2 disappear. Cost: the receipt no longer names the result; the opener's
signature does.

## Choices
Decide: OP0 read order (receipt first: the reader signs query + nonce, the opener opens after it and signs the answer digest / keep 10.6 offer-then-receipt with the opener holding the answer until the receipt)
Decide: OP1 where openings are logged (the opener's own witnessed log opn / entries in ctl written by the controller on the opener's request / nothing beyond evidence_read)
Decide: OP2 what the controller sees of an answer (sealed to a per-read reader key, controller relays blind / plaintext to the controller as today)
Decide: OP3 how the opener connects (dials out to the controller, mTLS, no listener / controller calls an opener endpoint)
Decide: OP4 where identified detections and exports go (opener pushes to the customer's sinks, controller gets classes with leaf references / opener sends everything to the controller for its sinks)
Decide: OP5 manifest members (opener_key and custody now, before the format freeze / custody only, opener identified by configuration)
Decide: OP6 who builds the opener (this project ships it as a second binary / interface spec only, customers build their own)

## Outcome (2026-12-07)
- **OP0 read order (operator): receipt first, in every custody mode.** The reader signs a receipt over its query
  and a nonce; records are opened only after the opener (the controller in single-party mode) has verified it; the
  opener then signs the answer digest in its log and inside the sealed answer. No opening happens before a
  signature, so the key-swap attack (red team 1), claimed readers (2) and abandoned offers are gone. Cost: SPEC
  10.6, its vectors, `controller/apiserver` and `controller/ctllog` are reworked; the receipt no longer names the
  result, the opener's signature does.
- **OP1 (operator):** the opener's own witnessed log `opn`; one `opening` leaf per opening with request id,
  receipt digest, answer digest and `purpose` (`read`, `detect`, `export`), committed before anything is
  decrypted. The verifier cross-checks `opn` against `ctl` `evidence_read`: an opening with no read in `ctl` is
  opener-signed proof that the controller left one out.
- **OP2 (operator): the answer is sealed, the query is not.** The answer is sealed to the reader's per-read X25519
  key (inside the signed query, so the controller cannot swap it) and padded to size buckets. The query filter
  (node, target, ticket) and the T2 `reason` stay readable by the controller and in the `ctl` receipt. Accepted
  residual: the operator sees what readers search for and, at T2, why, which often names the person under
  investigation.
- **OP3 (operator):** the opener dials out over mTLS (RFC 8705) and pulls jobs; no listener. Jobs and results are
  also signed with the opener's key, so a TLS-inspecting proxy does not break it.
- **OP4 (operator):** the opener pushes identified findings and SIEM exports to the customer's sinks. The
  controller gets class, node and heartbeat interval; the leaf reference only through a T1 read.
- **OP5 (operator):** manifest members `opener_keys` (1 to 4 Ed25519 keys, one `opn` log per instance) and
  `custody` (`opener`, `single_party`, `keyless`), before the format freeze. The auditor bundle shows custody as
  "declared by the fleet root".
- **OP6 (operator):** this project ships the opener as a second binary under ADR-0008 (reproducible, offline-rooted
  release keys, no self-update, nothing from the controller carries code or configuration) and publishes its
  interface spec.

Taken from the red team as defaults (not asked): tier rules and the second approver come from customer-signed
objects and are checked against the manifest's `approvers` (4); the reader key is single-use (8); one opener may
serve several fleets (7); the controller may keep a sealed answer for re-fetch until the read expires (8).
Open questions, from the review: who holds the `enrolment` keys in the MSP case (whoever does
can enrol a reader and read in plain sight); who installs the opener for small customers.

## Consequences
- SPEC-formats: manifest members `opener_keys`, `custody`; log `opn` and the `opening` leaf kind (10.3); 10.6
  rewritten for receipt first, the per-read reader key and the sealed, padded answer; the pseudonym salt moves to
  the opener (2); key files live at the opener (10.2). New vectors for each.
- ADR-0018: `ReadRelease.answer` becomes the sealed answer; T1 rows are built by the opener; the keyless T1 form
  is stated.
- `controller/apiserver`: the read flow becomes query-with-receipt, then answer; the Answerer becomes a job queue
  the opener pulls from; the abandoned-offer bound goes away with the offer step.
- Residuals: the customer, as key holder, can still open off-log with its own copy of the key (the opener's log
  covers what the opener does, not what a key holder does by hand); the operator still sees `ctl`, the roster and
  activity volume; a sealed answer the reader loses cannot be fetched again unless the opener rebuilds it, which
  is a new opening.

## Specified (2026-12-07, SPEC-formats section 28 H2)
How the spec carries this out, and where it differs from the wording above:
1. The manifest member is `openers` (1 to 4 objects with `id`, `key`, `log_vkey`), not `opener_keys`: each opener needs
   an id for its log and a log key apart from its signing key (one key, one slot, SF-31).
2. Two records per opening, not one: `opening` is written and synced before any key file is opened, `answer` after the
   answer is built. One leaf cannot be written before decryption and also carry the answer's digest.
3. Opener logs are stored in clear: they hold ids, indices and digests that the operator already sees in the jobs, and a
   reader can check its own opening without a key.
4. Custody `single_party` also has an opener in the manifest, run by the operator: one format for both, and `custody`
   declares who runs it. Only `keyless` has none.
5. A read over the `ctl` log alone is answered by the controller with an empty statement; a `keyless` fleet answers only
   such reads.
6. The per-read answer key is in the receipt, not the query (receipt-first build, e34cc67): the reader signs it there
   directly.
Not yet specified: the push of findings and exports (OP4).

## Interface and build (2026-12-07, SPEC-formats section 28 H3)
The job interface (OP3, OP6) is `SPEC-opener.md`: the opener dials out over TLS 1.3 with a self-signed certificate of
its opener key (RFC 8705), and every call also carries a signed opener request (SPEC-formats 10.8), so it holds
through a TLS-inspecting proxy. Built: `opener/` and `cmd/jumpcheck-opener`, and on the controller `apiserver.Queue`
(the `Answerer` that hands reads to the opener) with the opener operations, `GET reads/{id}/answer` and a 202 for a
receipt whose answer is still pending. Where the build settles points the proposal left open:
1. The controller's responses are not signed: the opener verifies the manifest chain from its pinned genesis, every
   log against a witness-cosigned checkpoint, the reader's holder and receipt, and the evidence_read leaf by its key
   commitment. Signing them would add a key on the controller and prove nothing the opener does not check.
2. The opener answers only from leaves a cosigned checkpoint covers; the rest of the range is `next_from_idx`.
3. T1 pseudonyms are keyed per reader from a pseudonym secret the opener makes once and keeps in its state directory.
4. The opener answers `sessions` and `accesses`; other resources are refused (`field_invalid`) until they are built.
5. The opener's own log is kept on its disk, synced before it is sent; the controller takes only the next index, and
   a restarted opener re-sends what the controller lacks and treats every request id in its log as seen.
Still open: tier rules and the second approver from customer-signed objects (red team point 4), detect and export
openings, a red-team pass on the built opener.

## Amendment (operator, 2026-12-12): the second person of a T2 read
The Outcome asked for a second approver only when the reader is a subject of the records. The build requires one for
every T2 read (SPEC-formats 10.6.1), because the opener cannot know the subjects before it decrypts. The operator
decided: required by default, waivable by the fleet's root in a signed manifest (`read_approval_waived`), and the
waiver is stated in every verdict over the fleet. Capable by policy, secure by default: a small fleet with one
operator can read at T2, and an auditor sees that it did so without a second person.
