# Decision: who can open evidence records (RO1 to RO5)
Status: decided (operator, 2026-12-07): RO1 to RO3 by the operator, RO4 and RO5 defaults; RO3 revised and RO4
superseded the same day (FS0, below).
Feeds ADR-0018 (T1 answers, R1), ADR-0015 (exports), SPEC-formats 10.2.

## Why this is a decision now
Every node record is sealed under a per-epoch key, and each epoch key is sealed to the fleet's `audit_key`
(SPEC-formats 10.1). Whoever holds the audit private key can open every record of every epoch whose key file still
exists. The controller now needs plaintext for three things:
- T1 answers: pseudonymised rows (who reached what, when, on which ticket) built from node records (ADR-0018 R1);
- T2 answers: the stored leaves with their leaf keys, which are derived from the epoch key;
- SIEM and pull exports: OCSF records derived from the log (ADR-0015 item 1).

## What the documents already say (they assume an answer without stating it)
- SPEC-formats 10.2: key files "live only in the node spool and the controller's key store", and a copied key file
  "still opens for whoever holds the `audit_key` private key". It names where the files are, not who holds the key.
- ADR-0014: evidence is encrypted "to the fleet's audit key ... and the fleet decrypts content for its own audits
  and exports". "The fleet" is not a component.
- ADR-0015 item 1: the controller derives every outward record from the log. That needs plaintext at the controller,
  or at something the controller can ask.
- SPEC-formats 2 (Pseudonym): the per-reader salt is a controller secret (SF-21). Pseudonyms are therefore made
  where the controller's secrets are, which is where T1 rows get built.
- ADR-0010: one operator (an MSP, a vendor) can run the control plane for several customers' fleets. Whoever runs
  the controller is then not the customer whose people the records describe.

So controller-side opening is assumed in three places, never decided, and in the MSP case it means the operator can
read the customer's access records.

## Options
- **A. The controller holds the audit private key** (in its key store, an HSM or a cloud KMS) and opens records for
  T1, T2 and exports.
- **B. A separate opener holds it.** A small service, possibly run by the customer rather than the operator, opens
  records on request, applies the tier rules, makes the pseudonyms, and logs each opening. The controller never holds
  the key and sees only what the opener returns.
- **C. Nothing online opens.** T1 shows only what is readable without keys (counts, times, cleartext bundle state);
  row views and exports need an offline step by the key holder.
- **D. Per-fleet policy.** The manifest states where opening happens (controller or opener), with a secure default.
- **E. Field-split sealing** (added by the red team, below).

## Red team (independent agent, 2026-12-07; claims checked against the cited lines)
What constrains the choice beyond the list above:
1. The customer already holds the lever. `audit_key` is a manifest member and the customer's fleet root signs the
   manifest (ADR-0010: roots "held by that customer"). Whoever the customer gives the private key to can open;
   options A and B differ in that hand-over, not in the format.
2. The operator always reads `ctl`: the controller makes the ctl epoch keys, so approvals and `evidence_read`
   (reader identity, T2 reasons) are operator-readable under every option, and bundles name principals and holders
   (ADR-0018 R3). RO1 decides who reads node usage records, not ctl.
3. More consumers need plaintext than T1 and exports: the binding detections (Q7: ticket use from a non-holder
   key, outside window, self-approval, break-glass), the effective-access export (Q6) and alerting. None of these
   is a read with a receipt.
4. Stored leaves carry no clear `kind` or `t` (SPEC-formats 10.1). Without keys, T1 shrinks to leaf counts per log,
   checkpoint times and the clear `state` of epoch and bundle_apply leaves; ADR-0018 R1(b) overstated it.

Contradictions found:
- ADR-0016 section 9: recordings (same audit key) are decrypted "on the fleet's side with a standalone tool", i.e.
  customer-side and offline; ADR-0014 ("SIEM export from the controller only"), ADR-0015 item 1, SPEC-formats 2
  (salt at the controller) and 10.2 (key files in the controller's key store) assume opening at the controller.
- ADR-0014 says "the fleet decrypts" without naming a component.

Per option, the strongest attacks:
- A (controller holds the key): in the MSP case one controller holds N customers' keys, so one breach or one
  subpoena to the operator opens every fleet's usage records (and recordings, if ever enabled). Nothing ties a KMS
  decrypt to an `evidence_read` leaf, so an operator can open off-log unseen; tier rules become policy, not
  cryptography. Erasure leaks through derived state (projection caches, export buffers).
- B (separate opener, customer-run): only works if the opener also makes the pseudonyms (the salt moves off the
  controller) and runs detections and exports itself, shipping to the customer's SIEM; otherwise it streams
  plaintext to the controller and is A with extra hops. The key holder can still open off-log unless the opener
  keeps its own witnessed log. Opener down means T1, T2, exports and detections pause (collection, T0 and node
  opens continue): needs an alert and resume by leaf index.
- C (nothing online opens): undoes ADR-0018 R1(a) and v1 cases Q3, Q6, Q7. Honest and cheapest, but no SIEM row to
  show.
- D (per-fleet policy): a manifest flag cannot attest where a key lives (the same argument as for `timereset`
  keys, SPEC-formats 20); its real content is controller behaviour plus what the auditor bundle labels.
- E (new, field-split sealing): seal non-identifying metadata (kind, time, node, rule, target, outcome, reason
  codes, ticket id hash) to a controller metadata key and identifiers (principal, user name, certificate, key
  fingerprints, signatures) to the customer's audit key. Detections, counts and an identity-free SIEM feed run at
  the controller; identified T1, T2 and full exports go through the customer's opener. Cost: two ciphertexts per
  leaf, a second epoch key file, new vectors; the formats are not frozen yet (OD-7).

The red team's verdict: D with a customer-run opener (B) as the default, the opener making pseudonyms, T2 keys,
identified exports and its own witnessed opening log; A only as an explicit single-party mode (operator is the
customer); E evaluated for detections at the controller.

Residual risks under any choice: the key holder can open off-log; the operator always sees ctl, the roster and
activity volume from leaf timing; leaf keys handed out cannot be recalled; erasure needs every key file copy and
every derived cache purged; T1 pseudonyms join across readers.

Code findings, to fix whatever is decided (not decisions):
- `controller/ctllog`: `leafKeys` is kept for the process lifetime; it must be epoch-scoped and erased with the key
  file, or derived on demand, before persistence lands.
- `controller/apiserver`: the answer is prepared before the receipt (SPEC-formats 10.6 step 1), so an offer that is
  never receipted is an opening without an `evidence_read` leaf. Openings must be accounted at offer time, or the
  opener must refuse work without a pending request id.

## Decide
Decide: RO1 may an operator that is not the customer (MSP, vendor) read the customer's node usage records (hard no / only by contract opt-in / yes)
Decide: RO2 where records are opened (customer opener by default, controller only when operator is the customer / controller always / nothing online)
Decide: RO3 where binding detections run in v1 (controller via field-split sealing / customer opener / controller with the key)
Decide: RO4 field-split sealing before the format freeze (yes, design and vectors now / after v1 / no)
Decide: RO5 custody of re-identification and replay (split key across custodians / procedural four-eyes as today)

## Outcome (2026-12-07)
- **RO1 (operator):** an operator that is not the customer reads the customer's node usage records only by explicit
  opt-in. By default the customer keeps the audit key; a customer may hand opening to the operator knowingly
  (single-party mode), and the auditor bundle labels such a fleet.
- **RO2 (operator):** records are opened by a customer-run opener by default, by the controller only on that
  opt-in. A fleet with neither runs keyless: T1 shows leaf counts, checkpoint times and clear bundle state; there are
  no SIEM rows, detections or row views, and the console says why. Collection, T0 and access are unaffected.
- **RO3 (operator):** binding detections run at the controller for every fleet, through field-split sealing:
  non-identifying metadata (kind, time, node, rule, target, outcome, reason codes, ticket id hash) sealed to a
  controller key, identities (principal, user name, certificate, key fingerprints, signatures) to the customer's
  audit key. Accepted: the operator sees targets and timing for every fleet.
- **RO4 (default, not asked):** field-split sealing is designed, with vectors, before the format freeze. It follows
  from RO3 and v1 case Q7; after v1 would mean two leaf formats and no detections for default fleets in v1.
- **RO5 (default, not asked):** T2 re-identification stays procedural four-eyes in v1, enforced and logged by the
  opener with the signed receipt and reason. Split-key custody is reserved for T3 replay if recording ever ships;
  T1 and T2 need continuous opening, so a split key would be reassembled in the opener anyway.

## Follow-ups
1. SPEC-formats 10.1/10.3: field-split leaf (two sealed parts, two epoch key files, which members go where), the
   node's `ticket_use` verdict carrying what the non-holder-key detection needs without identities; new vectors.
2. Done 2026-12-07 (SPEC-formats section 28 H2): the pseudonym salt is the opener's (section 2), key files stay
   sealed at the controller and are opened at the opener (10.2); the metadata key file fell away with RO4.
3. One custody statement across ADR-0014 (Confidentiality, SIEM export), ADR-0015 items 1, 4, 5, 6, ADR-0016
   section 9 and ADR-0018 R1 (add the keyless T1 form); a new ADR for the opener (API, its own witnessed opening
   log, tier enforcement, outage alert, export resume by leaf index).
4. Code (done 2026-12-07): `controller/ctllog` stores no leaf keys; it derives them from the held epoch key and
   the leaf's salt, the release hands the reader its key, and the evidence endpoint answers 410 once the epoch key
   is gone. `controller/apiserver` counts offers that end without a released answer (expired, refused receipt)
   per reader, refuses new ones over 8 an hour, and exposes the counts for metrics. Residual: within that limit an
   unsigned offer is still an opening without a leaf, because the offer must name the answer's digest
   (SPEC-formats 10.6 step 1). Still to do with the opener: it refuses work without a pending request id.
5. The auditor bundle and the console label the fleet's custody mode (customer opener, single-party, keyless).
   Auditor bundle done 2026-12-07 (manifest `custody`, shown as declared by the fleet root); the console is open.

## Revision (2026-12-07): RO3 revised, RO4 superseded (FS0)
Writing the field-split format (an internal proposal) and red-teaming it showed that an operator
that runs the issuer and the approval service joins split metadata back to tickets from its own records (expiry
and deny reasons against known windows and deny lists, issuance-to-login timing), and that ciphertext length links
a person's sessions. With every fix it would only deter a curious operator, at the cost of a second ciphertext,
padding, coarse time and new vectors. The operator chose to replace it:
- **RO3 (revised, operator):** every fleet, keyless ones included, gets node-signed verdict counters in the
  heartbeat (non-holder key, outside the window, outside the target set, deny-listed, break-glass). Full binding
  detections with evidence references run where records are opened: the customer's opener, or the controller on
  opt-in. Self-approval stays at the controller, decided on `ctl` approval leaves.
- **RO4:** superseded; no format change for detections. The leaf format stays single-part.
- Residual, stated: a keyless fleet gets detection signals (which node, which verdict, how many per heartbeat)
  without a pointer to the record until its key holder looks.

Follow-ups replacing item 1 above:
1a. Done 2026-12-07: `data/counters.toml` holds the registry (verdict counters mapped to reason codes, each code
    counted once; break-glass use; pre-authentication counters), checked by `tools/check.py`. The unknown-name
    vector lands with the heartbeat object, which has no generator or verifier yet (COVERAGE: not started).
1b. The controller raises a finding when a verdict counter rises between two heartbeats, as an OCSF Detection
    Finding without a record reference, labelled as a node-signed count.
1c. The opener ADR covers detections with evidence references.
