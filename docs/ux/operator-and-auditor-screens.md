# Operator and auditor screens: design note (draft 1, 2026-12-06)

Design only, nothing built. Follows ADR-0017 (one public API; the browser is untrusted and verifies with `formats/`
compiled to WebAssembly; a static, content-addressed frontend; what you see is what you sign) and the house pattern
of `docs/ux/approver-flow.md`, as amended by AQ1 to AQ6. Sources: ADR-0015 (read tiers T0 to T2), SPEC-formats 5
(bundle), 6.5 (deny), 8 (heartbeat), 10.3 to 10.7 (leaves, receipts, auditor bundle), 11 (checkpoints and quorum),
16 (reason codes), 18 (reader holders), acceptance cases Q2 and Q16, `brand/BRAND.md`, `demo/README.md`, and the
real output of `jumpcheck-verify bundle` and `jumpcheck-verify receipts` on `demo/auditor-bundle`. Open questions for
the operator are in section 9. API resources this note needs are named as open points (section 8): the API resource
model is still open in ADR-0017, and this note adds no endpoint of its own.

## 1. One rule for both screens: say where each fact comes from

Both roles look at evidence produced by a party they do not trust. The screen therefore labels every fact with how
it is known, in words, never by colour alone. Five labels, one meaning each:

| Label (exact text) | Meaning | Examples |
|---|---|---|
| Verified | Checked on this device against the genesis you pinned: signatures, chains, and inclusion under a checkpoint cosigned by the witness quorum | an `auth_ok`, `ticket_use`, `open_ok` or `close` leaf; an `approval` leaf with `decision` `approve` (it carries the approver's signature); a reader's receipt inside an `evidence_read` leaf; the clear `state` of a node log |
| Logged, awaiting witnesses | Included under a checkpoint signed by the log's own key, but fewer than `k` witness cosignatures so far | the newest leaves of a live session |
| Signed report from {node} | The signature is checked (the node's host key, pinned in the topology); the content is that node's own claim | heartbeat fields: flags, clock, spool, reported serials |
| Operator statement | The controller says so; nothing on this page can prove it | a deny decision (no approver signature, SPEC 6.5); that the `ctl` log holds every read; pending requests; whether a bundle was downloaded |
| Failed check | A verification failed; the value is not shown as data | the reason in words, then the code |

Two refinements, shown as a second line, not as more labels:
- An operator statement that is in a cosigned `ctl` checkpoint reads "Logged on {time}; it can no longer be changed
  or removed without a visible fork." A live one reads "Not logged."
- A section whose rows all share one label carries the label once, in its heading. Per-row labels appear only where
  a section mixes them (the access detail, the release block).

The help text behind every label is one short paragraph plus "What would make this verified" where that exists
(for example: "A deny carries no signature, so it stays an operator statement. Its place in the log is verified.").

## 2. Task analysis

### 2.1 Fleet operator

**Who.** The people running a fleet's controller: an MSP's duty engineer, the asset owner's OT security lead, an
on-call engineer at night. Customer-side viewers (a security officer, a plant manager) use the same console with
fewer scopes; what their scopes exclude is absent, never greyed out or counted.

**Triggers.** An alert (overdue checkpoint, quorum shortfall, stale bundle, `ticket_after_deny`); a vendor or
approver on the phone ("my request is stuck"); a reader asking for an auditor bundle; a routine morning look.

**Context of use.** A desk with two screens for most work; a phone for alerts and a quick look at what is open.

**Goals, in order.**
1. Know whether the evidence machinery is healthy: every log has a recent witnessed checkpoint, every witness
   cosigns, every node runs a bundle in force that does not expire soon.
2. See live and recent access: who (pseudonym or name), path, target, window, approvals, open sessions.
3. Unstick or stop access: requests waiting on a missing approver type; the effect of a deny or a revocation.
4. Answer for reads: who read what, at which tier, with which signed reason; produce an auditor bundle for a reader
   who asked.

**What the operator must not be led to believe.** That the console's own controller is proof. The operator console
verifies its own controller's answers exactly like the auditor's page does, because the operator's screenshots and
exports are later shown to customers and auditors.

**Failure modes to design against.**
- Treating the controller's word as evidence (deny decisions, log completeness).
- Mixing up "denied request" (the approval veto of AQ3) and "revoked" (a deny-list entry in a new bundle).
- Not noticing a witness that quietly stopped cosigning, while the quorum still holds.
- Missing that a quorum `k` <= n/2 allows a split view.
- A bundle that expires over a weekend with `on_stale: refuse`.
- Reading identified records (T2) out of curiosity; reading records about oneself.
- Believing an auditor bundle was delivered because the controller says so.
- A live view that silently goes stale because the controller holds back new records.

### 2.2 External auditor

**Who.** An auditor engaged by the asset owner, the vendor or a regulator; registered as a reader (holder kind
`reader`, SPEC 18), with no rule in any policy. Often not a Jumpcheck expert; often working on a locked-down or
offline laptop.

**Triggers.** An annual audit; an incident review; a customer contract clause; a vendor proving its own conduct.

**Goals, in order.**
1. Know that the bundle is genuine for the fleet they were told about (the genesis pin, out of band).
2. Get a clear verdict, and on refusal a reason they can quote and a next step.
3. Read who accessed what, through which path, approved by whom, for how long, from verified leaves only.
4. Know exactly what the bundle does not prove (the `ctl` log is an operator statement; anything after the last
   checkpoint; a possible split view).
5. Check that their own reads are in the log (held receipts).
6. Request a bundle: sign a read receipt with their reader key, then download.
7. Reproduce the verdict with `jumpcheck-verify` and stock tools for their working papers.

**Failure modes to design against.**
- Copying the genesis digest from the bundle into the pin field (pinning on the bundle's own word).
- Reading a refused bundle's contents anyway.
- Reading the ledger as complete for reads and denies.
- Reading two hop rows as two accesses.
- A receipt shown "accepted" when it is only too recent to judge.
- A receipt that expires (300 s) while they fumble with `ssh-keygen`.

## 3. Prior art

- **Teleport audit log** ([audit events and records](https://goteleport.com/docs/reference/deployment/monitoring/audit/),
  [get started with audit](https://goteleport.com/docs/ver/20.x/get-started/audit/)):
  - A filterable event table in the web UI (Audit > Audit Log), structured JSON events, session list.
  - Take: one row per event type with who, where, when; filters by user, resource and time; links from a session to
    its events.
  - Leave: the server-rendered table as the only truth. Nothing in it can be checked by the reader.
- **Sigstore Rekor search** ([search.sigstore.dev](https://search.sigstore.dev),
  [Chainguard's contribution note](https://www.chainguard.dev/unchained/chainguard-contributes-rekor-search-project-to-sigstore),
  [Rekor overview](https://docs.sigstore.dev/rekor/overview/)):
  - Search a transparency log by hash, entry id or log index; the API returns inclusion proofs.
  - Take: lookup by digest and leaf index; the log index as a citable reference ("ctl #3").
  - Leave: a web page that displays entries without checking their proofs on the client.
- **Certificate Transparency monitors** ([crt.sh](https://crt.sh/), [Cloudflare Merkle Town](https://ct.cloudflare.com/)):
  - Per-log health: tree size, growth, age of the latest signed tree head.
  - Take: one health row per log with size and age of the newest witnessed head; growth as numbers, not a chart.
  - Leave: dense charts as the primary view (a table equivalent is required here anyway).
- **Grafana alert states** ([state and health of alert rules](https://grafana.com/docs/grafana/latest/alerting/fundamentals/alert-rule-evaluation/alert-rule-state-and-health/)):
  - Distinct states Normal, Pending, Firing, and separate health values Ok, Error, NoData.
  - Take: "no data" is its own state, never shown as healthy; a pending state before an alert fires.
  - Leave: colour-coded panels as the only carrier of state.
- **Offline verification as the reference**: the CLI (`jumpcheck-verify`) stays authoritative; every browser verdict
  offers the exact command that reproduces it, the way Sigstore documents offline verification with inclusion
  proofs.

## 4. Information architecture

```
Operator console (online, API client, verifier in the page)
  Header: fleet a | genesis 14767bdc... pinned on this device | your role | theme
  Overview ............ evidence health (T0, no read needed) + activity summary (signed read)
  Access .............. open now / recent; access detail (one ticket, all hops)
  Requests ............ waiting for approvers (stuck reasons), denied, expired
  Evidence ............ logs and witnesses: checkpoints, age, cosignatures, quorum
  Nodes ............... bundle in force per node, expiry, heartbeat report
  Readers ............. reads (evidence_read), reader holders, bundle requests
  My reads ............ the receipts this person signed (also reachable from every "Signed read" chip)

Auditor page (offline after load, no API calls)
  1 Load bundle -> 2 Pin genesis -> 3 Verify (6 steps)
  4 Verdict: Summary | Checkpoints | Access ledger | Approver decisions | Release | Notes | Files
  Check my receipts (separate tool, same bundle)
  Request a bundle (online, separate page: the only part that talks to the fleet's API)
```

**Reads cost a signature.** Everything above T0 (decoded leaves, names, reads, pending requests) is an evidence read
and needs the reader's signed receipt before the answer is released (SPEC 10.6; ADR-0017 point 1). T0 (checkpoints,
consistency and inclusion proofs, stored leaves without keys, so the clear `state` serials) needs none. The operator
console is built around that split:
- Health views (Evidence, the T0 half of Overview, the log-state half of Nodes) load and refresh without a read.
- Activity views (Access, Requests, Readers) open with a signed read. How the console signs them is question 1; this
  note draws the recommended answer (a per-device reader key that signs T1 reads on navigation, and an explicit
  dialog with a signed reason for T2).
- Every answer to a signed read carries a "Signed read" chip: tier, request id, the `ctl` leaf index once logged.
  The chip opens the receipt in My reads.

**Tiers on screen.** T1 shows per-reader pseudonyms ("person p-7f3a"), stable for this reader so rows can be
followed. "Show names" asks for a T2 read with a reason. A record about the reader needs a second approver
(`read_second_approver`); the console says so before the reader writes a reason.

## 5. Operator console

### 5.1 Overview (desktop)

```
+------------------------------------------------------------------------------------------+
| jumpcheck  Overview  Access  Requests  Evidence  Nodes  Readers       fleet a [v]  [you]  |
| Genesis 14767bdc...4f94a9f pinned on this device                         Theme [auto v]  |
+------------------------------------------------------------------------------------------+
| Needs attention                                                                           |
|  [!] node-3 log: no witnessed checkpoint for 1 h 20 min; expected every 1 h.   [Evidence] |
|      Verified (checkpoint times checked on this device)                                   |
|  [!] node-2 bundle 41 refreshes in 6 h; after that new connections are refused  [Nodes]   |
|      (on_stale: refuse). Verified (bundle signature checked)                              |
|                                                                                           |
| Evidence health                                    no read needed, refreshed 14:02 local  |
|  Logs        3 of 4 current, 1 overdue                                                    |
|  Witnesses   2 of 2 cosigning (quorum 2 of 2)                                             |
|  Nodes       3 of 3 report in; bundles in force on 3; 1 refreshes within 24 h             |
|                                                                                           |
| Activity, last 24 h                       Signed read (T1, ctl #1042) [view receipt]      |
|  Open now     2 sessions on 2 targets                                         [Access]    |
|  Recent       14 accesses, 1 break-glass                                                  |
|  Requests     3 waiting, 1 waiting on a security-key approver                 [Requests]  |
|  Detections   1 ticket used after a deny                                       [Access]   |
+------------------------------------------------------------------------------------------+
```

- "Needs attention" lists only what needs an action, worst first, each with its provenance line and a link.
- The activity half appears only after its signed read. Its counts cover only what this person may see.

### 5.2 Evidence: logs and witnesses

```
+------------------------------------------------------------------------------------------+
| Evidence: logs and witnesses                    no read needed, refreshed 14:02 local     |
| Witness quorum 2 of 2. Checkpoints expected every 1 h (manifest serial 2).                |
|                                                                                           |
| Log      Size   Newest witnessed checkpoint   Age          Cosigned      State            |
| ctl      1043   14:00                          2 min        2 of 2, k 2   Current         |
| node-1    880   13:58                          4 min        2 of 2, k 2   Current         |
| node-2    412   13:59                          3 min        2 of 2, k 2   Current         |
| node-3    977   12:42                          1 h 20 min   2 of 2, k 2   [!] Overdue     |
|          + 9 leaves after 977 logged, awaiting witnesses (newest 14:01)                   |
|                                                                                           |
| Witnesses                                                                                 |
| Name                 Last cosignature   Logs cosigned in the last hour                    |
| witness-a1.example   14:00              ctl, node-1, node-2                               |
| witness-a2.example   14:00              ctl, node-1, node-2                               |
|                                                                                           |
| Checked on this device: each checkpoint's log key, cosignatures and the consistency      |
| proof from the previous one. Times are cosignature times, compared with this device's    |
| clock (UTC+1).                                                                            |
+------------------------------------------------------------------------------------------+
```

States per log (exact text in section 7): Current, Overdue, Below quorum, No checkpoint yet, Fork or truncation.
With `k` <= n/2 a banner sits above the table, not dismissible, with the sentence of SPEC 11 (section 7). A
`checkpoint_inconsistent` turns the whole page into the fork view: both checkpoints, their sizes and roots, copy
buttons, and the next step.

### 5.3 Access: open now and recent

```
+------------------------------------------------------------------------------------------+
| Access                         [Open now] [Recent]   Range [last 24 h v]  Node [all v]    |
| Signed read (T1, ctl #1044) [view receipt]                [ Show names... ]  [Refresh]    |
|                                                                                           |
| Open now (2)                                                                              |
| Person     Target              Path            Started  Window ends  Approvals  Scope     |
| p-7f3a     ssh 10.0.3.10:22    edge > inner    13:51    14:11        2 of 2     [!] Control|
|            Verified to 13:58; later leaves awaiting witnesses                              |
| p-19c2     ssh 10.0.4.20:22    edge            13:40    17:40        1 of 1     View      |
|                                                                                           |
| Recent                                                                                    |
| 14:20  p-7f3a  ticket b3b95ebf...d5b9  [!] Used after a deny     node-3   [details]       |
| 13:02  p-55e0  ticket 8c1e...07aa      closed after 7 min        node-1   [details]       |
| 12:10  p-19c2  break-glass on node-2, rule ssh-plc-inner, 14 min after expiry [details]  |
|                                                                                           |
| The controller can hold back new records; it cannot change those shown. Newest witnessed |
| checkpoints: node-1 13:58, node-3 12:42 (overdue).                                        |
+------------------------------------------------------------------------------------------+
```

- One row per ticket, not per hop; hops appear in the detail.
- "Open now" means an `open_ok` without a `close` in the leaves seen so far. Its freshness line says up to where the
  rows are verified.
- Refresh is manual; question 2 decides whether a 5-minute refresh runs while the tab is visible.

### 5.4 Access detail: one ticket

```
+------------------------------------------------------------------------------------------+
| < Access   Ticket b3b95ebf...d5b9 [copy]                       Signed read (T2, ctl #1047) |
| alice  (names shown for this answer; your reason: "INC-2231 review")                      |
|                                                                                           |
| What the ticket says                                         Verified (decoded from the   |
|  Target   ssh 10.0.3.10:22, rule ssh-plc-inner               certificate in auth_ok)      |
|  Scope    [!] Control: can change settings, not only view                                 |
|  Window   20:16:40 to 20:36:40 UTC (20 min)                                               |
|  Change   CHG-4411                                                                        |
|  Path     edge > inner                                                                    |
|                                                                                           |
| Hops                                                                                      |
|  node-1 (edge)   auth 20:21:40  opened  closed after 420 s, reason client    Verified     |
|  node-3 (inner)  auth 20:21:42  opened  closed after 420 s, reason client    Verified     |
|                                                                                           |
| Approver decisions                                                                        |
|  carol  approve  20:15:02  Verified (signature over the segment)                          |
|  dave   approve  20:15:40  Verified (signature over the segment)                          |
|                                                                                           |
| Effects                                                                                   |
|  (none for this ticket)                                                                   |
+------------------------------------------------------------------------------------------+
```

Effects block variants (exact copy in section 7): a denied request (operator statement, logged); a revocation
(bundle with the deny entry, applied per node, verified from each node's `bundle_apply` and `state`); channels closed
with `deny_listed` (verified); nodes that have not applied the revocation yet (signed report from the node); and the
`ticket_after_deny` detection, whose two halves carry their own labels.

### 5.5 Requests

```
+------------------------------------------------------------------------------------------+
| Requests                                        Operator statement (from the approval     |
| Signed read (T1, ctl #1045)                     service; not logged until decided)        |
|                                                                                           |
| Waiting (3)                                                                               |
| Code            Person  Target            Waiting  Have   Still needed                    |
| 7KQ4-M2XD-91FA  p-7f3a  ssh 10.0.3.10:22  12 min   1 of 2 1 from a security key           |
|                 No approver of that type has opened it.                [Tell approvers]   |
| ...                                                                                       |
| Decided today                                                                             |
| 9F2C-...        p-55e0  denied by p-a1b0 at 09:12, change CHG-4390      Operator statement|
|                         Logged on 09:12; it can no longer be changed or removed ...       |
+------------------------------------------------------------------------------------------+
```

- The operator cannot approve here. An operator who is also an approver uses the approver view.
- "Tell approvers" sends the AQ6 minimal notice again; nothing else.
- Approvals already in the container are classified by the verifier as in the approver view (counted, or not
  counted with the reason).

### 5.6 Nodes and policy in force

```
+------------------------------------------------------------------------------------------+
| Nodes                                                                                     |
| Node    Group  Bundle in force       Refresh by (warn_after)  Expires (not_after)  Report |
| node-1  edge   41  applied 2 Dec     Fri 12 Dec 14:00 (4 d)   Tue 16 Dec (8 d)     13:59  |
| node-2  edge   41  applied 2 Dec     [!] today 20:00 (6 h)    Thu 11 Dec           14:00  |
|                on_stale: refuse: new connections stop at 20:00                            |
| node-3  inner  112 applied 5 Dec     Mon 15 Dec               Fri 19 Dec           13:58  |
|                [!] Report: clock not synchronised (time_unsynced)                         |
|                                                                                           |
| Sources: bundle in force from each node's log (bundle_apply and its state): Verified.     |
| Refresh and expiry from the bundle signature: Verified. Report column: signed report      |
| from the node.                                                                            |
+------------------------------------------------------------------------------------------+
```

- A disagreement between the node's report and its log ("node-3 reports bundle 113; its log last records 112")
  shows both values with their labels and "The log may lag by one sync; if this stays after 14:10, check node-3."
- Times are local with the zone named; the detail shows UTC.

### 5.7 Readers: reads, readers, bundle requests

```
+------------------------------------------------------------------------------------------+
| Readers        [Reads] [Readers] [Bundle requests]               Signed read (T2, ctl #1050)|
|                                                                                           |
| Reads                                                                                     |
| Time (UTC)        Reader  Tier  Surface  Scope                Reason (signed by reader)   |
| 28 May 21:28:10   erin    T2    export   ctl, node-1, node-3  "annual access audit 2026"  |
|                   Verified: erin's receipt. Bundle demo-export-1.                         |
| 6 Dec 13:50:02    you     T1    api      ctl                  -                           |
|                                                                                           |
| That a read was asked for by its reader is verified by the reader's signed receipt.       |
| That this list holds every read is an operator statement.                                 |
|                                                                                           |
| Bundle requests                                                                           |
| Export          Reader  Status                                                            |
| demo-export-1   erin    Ready, released 21:28:10. Downloaded 21:29 (operator statement).  |
| exp-0007        erin    Waiting for erin's receipt. Contents fixed at 13:40; erin must    |
|                         sign by tomorrow 13:40 or the bundle is made again.               |
+------------------------------------------------------------------------------------------+
```

**Producing an auditor bundle.** The reader asks; the operator watches and unblocks. Stages, from SPEC 10.6 and 10.7:

| Stage | Shown as | Provenance |
|---|---|---|
| Reader sent the query | Requested by erin: logs, range, tier | Operator statement |
| Controller fixed the contents | Contents fixed at {created}; digest of SHA256SUMS {short} | Operator statement |
| Waiting for the receipt | Waiting for erin's receipt; must sign by {created + 24 h} | Operator statement |
| Receipt and export logged | Receipt logged (ctl #{i}); export leaf ctl #{j} | Verified once witnessed |
| Waiting for a witnessed `ctl` checkpoint | Waiting for a witnessed checkpoint, due within {interval} | Verified (checkpoint age) |
| Release assembled | Ready for erin, released {time} | Verified |
| Downloaded | Downloaded {time} | Operator statement |

The 24-hour limit is the format's: the release leaves must fall within `created` to `created` + 86400 (10.7 step
6), otherwise the bundle fails `export_mismatch`. Whether the operator approves a release is question 3.

### 5.8 Phone (360 px, 16 px gutter)

```
+------------------------------+
| jumpcheck   fleet a     [=]  |
|------------------------------|
| Needs attention (2)          |
| [!] node-3 log overdue       |
|     1 h 20 min, expected 1 h |
| [!] node-2 bundle refreshes  |
|     in 6 h, then refuses     |
|------------------------------|
| Evidence health              |
|  Logs      3 of 4 current    |
|  Witnesses 2 of 2            |
|  Nodes     3 of 3 report     |
|------------------------------|
| Activity (signed read)       |
|  Open now  2 [show]          |
|  Waiting   3 requests [show] |
+------------------------------+
```

Tables become stacked rows with the column name before each value. T2 reads on a phone go through KeyClerk only; a
native key shows "Continue on a computer" with a QR, as in the approver view.

### 5.9 Operator states

| State | Detection | Behaviour |
|---|---|---|
| Loading health | T0 fetch running | "Checking evidence on this device..." with the step names (checkpoints, cosignatures, consistency); rows stay hidden until checked |
| Waiting for a signed read | offer received, no receipt yet | The read dialog (5.10); nothing of the answer is shown |
| Empty access | answer has no rows | "No access in this range." |
| Empty requests | | "No requests are waiting." |
| No checkpoint | a log with no cosigned checkpoint | "No witnessed checkpoint yet for {log}. Records in it cannot be verified." |
| Verification failed | any check fails | Failed check row with words and code; that row's data is not shown; "Tell the fleet's witnesses and the root key holders" |
| Genesis not pinned | no pin on this device | Hard stop: "This device has no genesis pin for this fleet. Get the pin from your root ceremony record, not from this server." No trust on first use |
| Genesis changed | server's genesis differs from the pin | Hard stop: "This server serves another genesis than the one pinned on this device. Do not continue. Tell the root key holders." |
| Read refused | controller refuses the receipt | Refusal copy, section 7; nothing released |
| Network error | | "Could not reach the controller. Nothing was read or signed. Try again." |
| Out of scope | role lacks a view | The view and its nav item are absent |

### 5.10 The read dialog (T2)

```
+--------------------------------------------------------------+
| Show names                                                   |
| Names are identified records (T2). Your reason is signed by  |
| you and kept in the fleet's log. It cannot be changed later. |
|                                                              |
| Reason (required, up to 256 bytes)                           |
| [ INC-2231 review                                    ]       |
| Do not put personal details in the reason.                   |
|                                                              |
| What you sign                                                |
|  Tier      T2, identified                                    |
|  Logs      node-1, node-3                                    |
|  Records   node-1 0 to 880, node-3 0 to 977                  |
|  Answer    sha256:5d0c...a1e2 (checked when it arrives)      |
|  Request   r-01J9...  valid 5 min after you sign             |
|                                                              |
| [ Cancel ]          [ Sign with this device's reader key ]   |
|                     [ Sign with KeyClerk ]                   |
+--------------------------------------------------------------+
```

When the records include the reader: the dialog opens with "These records include you. A second approver must
sign before names are shown." and no sign actions until the second approver flow exists (question 7).

## 6. Auditor page

### 6.1 Start: load and pin

```
+------------------------------------------------------------------------------------------+
| jumpcheck  Verify an auditor bundle            Verifier 0.1.0, page sha256:9a1f...  [?]   |
+------------------------------------------------------------------------------------------+
| Everything happens on this computer. The bundle is never uploaded.                        |
|                                                                                           |
| 1  Bundle                                                                                 |
|   +------------------------------------------------------------------+                    |
|   |  Drop the bundle folder or its .tar file here                    |                    |
|   |  [ Choose folder ]  [ Choose .tar file ]                         |                    |
|   +------------------------------------------------------------------+                    |
|   Loaded: auditor-bundle, 49 files, 3 logs                                                |
|                                                                                           |
| 2  Genesis pin                                                                            |
|   Get this digest from the fleet's owner by another channel than the bundle: a signed     |
|   contract annex, a letter, or read aloud on a call.                                      |
|   [ sha256:                                                              ]                |
|   1476 7bdc a125 029a fac1 76bf a496 4002 0939 7699 039c 772c 91b4 7d03 4f94 a9f          |
|   (your pin, in groups of 4, to read back)                                                |
|                                                                                           |
|                                                              [ Verify ]                  |
+------------------------------------------------------------------------------------------+
```

- The page never shows the bundle's own `genesis` before verification, so it cannot be copied into the pin field.
- The pin field accepts the digest with or without `sha256:`, ignores spaces, and refuses anything that is not 64
  hex characters ("A genesis digest is 64 hex characters, optionally after sha256:.").
- Pins can be saved on this computer under a label the auditor chooses ("Fleet a, from contract annex 3"). A saved
  pin is never filled from a bundle.

### 6.2 Verifying

```
+------------------------------------------------------------------------------------------+
| Checking the bundle on this computer...                                     [ Cancel ]    |
|                                                                                           |
|  1  Files match SHA256SUMS                                   Passed                       |
|  2  Genesis matches your pin; manifest and topology chains   Passed (2 manifests, 1 top.) |
|  3  Checkpoints, witnesses and consistency                   Passed (5 checkpoints)       |
|  4  Records checked and opened                               Running: node-3, 9 of 15     |
|  5  Leaf keys match; no live credentials exposed             Not started                  |
|  6  Delivery record of this bundle                           Not started                  |
+------------------------------------------------------------------------------------------+
```

Verification runs in a Web Worker so the page stays responsive. Each step is a list item with its status in words;
the running step has `aria-current="step"`; status changes go to a polite live region. The step and item progress
need the verifier to report them (question 5).

### 6.3 Verdict: accepted (demo bundle)

```
+------------------------------------------------------------------------------------------+
| Verified                                                                                  |
| This bundle checks out against the genesis you pinned (sha256:14767bdc...4f94a9f).        |
| Checked on this computer, verifier 0.1.0. The same checks as jumpcheck-verify bundle.     |
|                                                                                           |
| [Summary] [Checkpoints] [Access ledger] [Approver decisions] [Release] [Notes] [Files]     |
|                                                                                           |
| Fleet       cea2865e...fde0                                                               |
| Made        28 May 2026 21:26:40 UTC, export demo-export-1                                |
| Chains      2 manifests, 1 topology                                                       |
| Records     15 verified; 12 opened, 3 are epoch markers with no content                   |
| Covers      logs ctl, node-1, node-3, up to their last witnessed checkpoints              |
|                                                                                           |
| What this proves                                                                          |
|  - The records in these logs are exactly what the fleet logged, and the witnesses saw the |
|    same history (quorum per checkpoint under Checkpoints).                                |
|  - Each access in the ledger used a ticket that the listed approvers signed on their own  |
|    keys.                                                                                  |
|  - This bundle was released to erin, who signed for it with the reason under Release.     |
| What this does not prove                                                                  |
|  - That the fleet logged every read and every deny: the ctl log is an operator statement. |
|  - Anything after the last checkpoint of each log.                                        |
|  - What was done inside a session: no session content is recorded.                        |
|                                                                                           |
| [ Save verification report ]   [ Show the command to reproduce ]                          |
+------------------------------------------------------------------------------------------+
```

"Show the command to reproduce" shows, with copy buttons:
`jumpcheck-verify bundle -genesis sha256:<your pin> <folder>`, `sha256sum -c SHA256SUMS`,
`sha256sum -c release/SHA256SUMS`. "Save verification report" writes a text file with the same sections as the CLI
output, plus the pin, the verifier version and the page digest.

The "3 are epoch markers" line counts unopened leaves by cause: epoch leaves (no content), and leaves whose key is
not in the bundle ("N records not opened: their key is not in this bundle"). Counts of unopened leaves are T0 and
leak nothing beyond the tree size.

### 6.4 Checkpoints

```
| Log      Size  Cosigned           Verified against      Cosignature time (UTC)   |
| ctl      3     1 of 1, quorum 1   manifest 2            28 May 21:26:40          |
| node-1   3     1 of 1, quorum 1   manifest 2            ...                      |
| node-1   5     1 of 1, quorum 1   manifest 2            consistent with size 3   |
| node-3   5     1 of 1, quorum 1   manifest 2            ...                      |
| ctl      5     1 of 1, quorum 1   manifest 2            release checkpoint       |
```

With `k` <= n/2 (for example quorum 1 of 2), a block above the table, styled as a warning but carrying the word:
"Warning: Witness quorum 1 of 2 is not a strict majority: two disjoint witness sets could each have cosigned a
different view of this log. A split view is possible and this bundle alone would not show it." The verdict itself
does not change (`quorum_below_majority` is a warning class). The demo's 1 of 1 is a strict majority, so no warning.

### 6.5 Access ledger

```
| Filters: Person [any v]  Target [any v]  From [    ] To [    ]  Scope [any v]  [Exceptions only] |
|                                                                                  |
| 28 May 20:21:40 UTC   alice   ssh 10.0.3.10:22   [!] Control   2 hops   420 s   |
|   Ticket b3b95ebff1cbdc4033a9d5be8a2bd5b9   Change CHG-4411                      |
|   Window 20:16:40 to 20:36:40 UTC (20 min)  Rule ssh-plc-inner  Path edge > inner|
|   Approvers carol, dave (both signatures verified)                               |
|   Hops  node-1 auth 20:21:40, closed after 420 s                                 |
|         node-3 auth 20:21:42, closed after 420 s                                 |
```

- One entry per ticket use, grouped across hops; the CLI prints one block per hop, the page groups them by ticket
  and shows the hops inside.
- Every value comes from verified, opened leaves, never from `README.md` or `statement.json`.
- "Exceptions only" shows: self-approval attempts, refused ticket uses (`ticket_use` with `ok` false), refused opens,
  break-glass, closes with `deny_listed`, ticket use after a logged deny, sessions with no close record in the
  bundle ("No close record in this bundle"), and windows longer than 8 hours.
- A table view with sortable columns is the default for screen readers and the only view on narrow windows.

### 6.6 Approver decisions, release, notes

```
Approver decisions (from the ctl log)
 Ticket b3b95ebf...d5b9
  carol  approve   Verified: carol's signature over the segment
  dave   approve   Verified: dave's signature over the segment
 (a deny would read: "carol deny, change CHG-4390. Operator statement: a deny carries no signature.")

Release (this bundle's own delivery)
 Released to   erin (reader key SHA256:..., enrolled as a reader)
 Tier          T2, identified
 Time          28 May 2026 21:28:10 UTC, 90 s after the bundle was made
 Reason        "annual access audit 2026", signed by erin
 Records       ctl #3 (erin's receipt), ctl #4 (export demo-export-1), under a witnessed checkpoint
 If you are erin: [ Check my receipts ] compares the receipt you kept with this record.

Notes
 - The ctl log is an operator statement. Approvals in it carry the approvers' own signatures; deny decisions and its
   completeness are vouched for by the operator.
 - This bundle covers records up to: ctl 21:26:40, node-1 ..., node-3 ... UTC.
```

### 6.7 Refused verdicts

```
+------------------------------------------------------------------------------------------+
| Not verified                                                                              |
| Step 2 of 6, genesis: this bundle is for a different fleet than the genesis you pinned,  |
| or your pin is wrong.                                                                     |
| genesis_mismatch                                                                          |
|                                                                                           |
| Your pin starts with 0000 0000. The bundle's genesis starts with 1476 7bdc.               |
| Do not copy the digest from the bundle. Ask the fleet's owner to read the pin to you      |
| again, by another channel.                                                                |
|                                                                                           |
|  1  Files match SHA256SUMS                         Passed                                 |
|  2  Genesis and chains                             Failed                                 |
|  3-6                                               Not run                                |
|                                                                                           |
| Nothing from this bundle is shown. Do not rely on any part of it.                         |
| [ Change pin ]  [ Save refusal report ]                                                   |
+------------------------------------------------------------------------------------------+
```

```
+------------------------------------------------------------------------------------------+
| Not verified                                                                              |
| Step 3 of 6, checkpoints: the records of log node-1 do not add up to its checkpoint.     |
| A record was changed, added or removed after it was witnessed.                            |
| inclusion_invalid  (first bad record: node-1 #3)                                          |
|                                                                                           |
| Do not rely on any part of this bundle. Keep this report and ask the fleet's owner for   |
| an explanation. Check the files yourself: sha256sum -c SHA256SUMS                         |
+------------------------------------------------------------------------------------------+
```

The partial digest display on `genesis_mismatch` is question 6.

### 6.8 Check my receipts

```
+------------------------------------------------------------------------------------------+
| Check my receipts against this bundle                                                     |
| Drop the receipt files you kept (receipt.json and others).   [ Choose files ]            |
| Judged at: now (6 Dec 2026 14:05 UTC)  [change]                                           |
|                                                                                           |
| receipt.json         In the log. Record ctl #3, under the witnessed checkpoint of size 5.  |
| receipt-r-02.json    Too recent to judge. Signed 12 min ago; a checkpoint is due every     |
|                      1 h. Check again after 15:05 with a newer bundle.                     |
| receipt-r-01.json    Not in the log. The fleet holds no record of this read.               |
|                      receipt_unlogged                                                     |
|                      If you also hold the answer and it contains leaf keys that match     |
|                      this fleet's records, together they prove the read took place.       |
|                      Otherwise this is a finding to raise with the fleet's owner, not a    |
|                      proof.                                                               |
+------------------------------------------------------------------------------------------+
```

"Judged at" maps to `-now` of the CLI, for re-performing an earlier audit.

### 6.9 Request a bundle (the signing handoff)

The only online part of the auditor's work. The browser cannot make an sk SSHSIG (ADR-0017), so the receipt is
signed with KeyClerk or natively.

```
+------------------------------------------------------------------------------------------+
| Request an auditor bundle from fleet a              Signed in as erin (reader)            |
|                                                                                           |
| 1  What you ask for                                                                       |
|    Logs     [x] ctl  [x] node-1  [x] node-3                                               |
|    Period   [ 1 Jan 2026 ] to [ 28 May 2026 ]                                             |
|    Reason   [ annual access audit 2026                          ]  (required, signed)     |
|             Your reason is kept in the fleet's log for good. No personal details.         |
|                                                     [ Ask the fleet ]                     |
|                                                                                           |
| 2  What you sign                                         (offer received 21:26:40 UTC)   |
|    Fleet    cea2865e...fde0          Tier     T2, identified                              |
|    Export   demo-export-1            Contents sha256:... (digest of SHA256SUMS)           |
|    Records  ctl 0-2, node-1 0-4, node-3 0-4                                               |
|    Reason   "annual access audit 2026"                                                    |
|    The fleet must release by 29 May 21:26 UTC; after that it makes the bundle again.      |
|                                                                                           |
|    [ Sign with KeyClerk ]                                                                 |
|    Or with your security key:                                                             |
|     1 [ Download what you sign ] (receipt-payload-r-01J9.json)                            |
|     2 ssh-keygen -Y sign -n jumpcheck-read-receipt-v1 -f KEY receipt-payload-r-01J9.json  |
|                                                                    [ Copy command ]       |
|     3 [ Upload signature (.sig) ]                                                         |
|    Sign and upload within 5 minutes of step 1 (until 21:31:40). After that, make a fresh  |
|    one: [ Make a new payload ]                                                            |
|                                                                                           |
| 3  Your receipt is logged (ctl #3). The bundle is assembled after the next witnessed      |
|    checkpoint, due within 1 h.                                                            |
|    [ Save my receipt ]  Keep it. It proves you asked for this read and what you got.      |
|                                                                                           |
| 4  [ Download bundle (.tar) ]   Then verify it here or on an offline computer.            |
+------------------------------------------------------------------------------------------+
```

- The payload's `time` is set when "Download what you sign" is pressed, so the 5-minute window starts there.
- On download the page checks that SHA-256 of `SHA256SUMS` equals the receipt's `result` before offering "Verify".
- A reader not yet enrolled sees: "Your key is not registered as a reader for fleet a. Send the operator your public
  key (fingerprint SHA256:...) to enrol it." Enrolment is an operator ceremony with the enrolment quorum (SPEC 18),
  not something this page can do.
- On a phone: "Continue on a computer", with a QR carrying the request link; the same rule as the approver view.

### 6.10 Auditor states

| State | Detection | Behaviour |
|---|---|---|
| Nothing loaded | | The drop area and "Choose folder" / "Choose .tar file" |
| Not a bundle | no `statement.json` or `SHA256SUMS` | Step 1 fails: "This folder is not an auditor bundle: statement.json is missing." (`auditor_bundle_invalid`) |
| Unreadable tar | parse error | "Could not read this file as a tar archive. Unpack it and drop the folder." |
| No pin | Verify pressed without pin | "Enter the genesis digest you got from the fleet's owner." Focus moves to the field |
| Verifying | | 6.2; Cancel returns to 6.1 with the bundle still loaded |
| Accepted | | 6.3 |
| Refused | first failing step | 6.7; nothing from the bundle shown |
| No WebAssembly or too old a browser | feature test | "This browser cannot run the verifier. Use a current Firefox, Chrome, Edge or Safari, or run jumpcheck-verify." |
| Out of memory | worker error | "This bundle is too large for this browser. Run jumpcheck-verify bundle on it." |
| Empty ledger | no opened `auth_ok` | "This bundle opens no access records." (CLI: "no opened authentication") |
| Phone width | | Works with "Choose .tar file"; a note that a computer is easier for large bundles |

## 7. Copy

| Key | Text |
|---|---|
| Label: verified | Verified |
| Label: awaiting | Logged, awaiting witnesses |
| Label: node report | Signed report from {node} |
| Label: operator | Operator statement |
| Label: failed | Failed check |
| Logged operator statement | Logged on {time}; it can no longer be changed or removed without a visible fork. |
| Live operator statement | Not logged. |
| Freshness line | The controller can hold back new records; it cannot change those shown. |
| Signed read chip | Signed read ({tier}, ctl #{idx}) |
| Signed read, pending | Signed read ({tier}), awaiting the log |
| Log current | Current |
| Log overdue | Overdue: no witnessed checkpoint for {age}; expected every {interval}. |
| Log below quorum | Below quorum: cosigned by {c} of {n} witnesses; {k} needed. |
| Log no checkpoint | No witnessed checkpoint yet for {log}. Records in it cannot be verified. |
| Log fork | Fork or truncation: two checkpoints of {log} do not agree. Someone may be showing different histories. Keep both checkpoints, delete nothing, and tell the witnesses and the root key holders. (checkpoint_inconsistent) |
| Witness silent | {witness} has not cosigned {log} for {age}. The quorum still holds with {c} of {n}. |
| Quorum warning | Witness quorum {k} of {n} is not a strict majority: two disjoint witness sets could each have cosigned a different view of this log. A split view is possible and this bundle alone would not show it. |
| Bundle refresh soon | Bundle {serial} refreshes in {time}. After that new connections are refused (on_stale: refuse). / After that the node keeps serving and reports a stale policy (on_stale: serve). |
| Bundle expired | Bundle {serial} expired at {time}. Only break-glass rules work, for at most {max_after}. |
| Report vs log | {node} reports bundle {a}; its log last records {b}. The log may lag by one sync; if this stays after {time}, check {node}. |
| Flag feed_stale | Policy is past its refresh time. |
| Flag time_unauthenticated | Clock source is not authenticated. |
| Flag time_unsynced | Clock is not synchronised. |
| Flag audit_low | Evidence storage is nearly full. New connections are refused when it is full. |
| Flag reset_pending | A time reset was applied. Connections wait for the next bundle. |
| Flag break_glass_used | Break-glass was used on this node. |
| Flag listen_retry | The node is retrying to open its listening port. |
| Denied request | Denied by {approver} at {time}{, change ref}. The request is closed; {principal} must ask again. Operator statement: a deny carries no approver signature. |
| Revoked | Revoked: {ticket, certificate or key} is on the deny list from bundle {serial}. |
| Revocation applied | Applied on {node} at {time}. (Verified) |
| Revocation not applied | {node} has not applied bundle {serial} yet (last report {time}). |
| Closed by revocation | Connection closed on {node} at {time}: deny-listed. (Verified) |
| Ticket after deny | Ticket used after a deny. {node} logged the use at {time} (Verified) after {approver}'s deny at {time} (Operator statement, logged). |
| Break-glass | Break-glass used on {node}, rule {rule}, {after} after the bundle expired. No approval was involved. |
| Show names | Show names... |
| T2 reason hint | Your reason is signed by you and kept in the fleet's log. It cannot be changed later. Do not put personal details in it. |
| Auditor verdict accept | Verified / This bundle checks out against the genesis you pinned ({short pin}). |
| Auditor verdict refuse | Not verified / Step {n} of 6, {step}: {plain reason}. |
| Refusal footer | Nothing from this bundle is shown. Do not rely on any part of it. |
| Receipt logged | In the log. Record ctl #{idx}, under the witnessed checkpoint of size {size}. |
| Receipt pending | Too recent to judge. Signed {age} ago; a checkpoint is due every {interval}. Check again after {time} with a newer bundle. |
| Receipt unlogged | Not in the log. The fleet holds no record of this read. (receipt_unlogged) |
| Receipt unlogged help | If you also hold the answer and it contains leaf keys that match this fleet's records, together they prove the read took place. Otherwise this is a finding to raise with the fleet's owner, not a proof. |
| Network error | Could not reach the fleet. Nothing was read or signed. Try again. |

**Reason codes in plain language.** Every refusal shows the sentence, the next step, and the code on a smaller
monospace line. Codes that carry a location ({path}, {log}, {idx}) need the verifier to return it (question 5).

| Code | Plain reason | Next step |
|---|---|---|
| `auditor_bundle_invalid` (step 1) | A file is missing, extra or changed since the bundle was made, or the statement does not match the files ({path}). | Ask for a fresh copy; compare with `sha256sum -c SHA256SUMS`. |
| `auditor_bundle_invalid` (step 4) | A session record was checked against a policy other than the one the node ran ({log} #{idx}). | Do not rely on the bundle; ask the fleet's owner. |
| `auditor_bundle_invalid` (step 5) | The bundle holds a key that opens a credential that was still valid when the bundle was made ({log} #{idx}). | Tell the fleet's owner: that credential was exposed. |
| `auditor_bundle_invalid` (step 6) | The delivery files changed after the bundle was made. | Ask for a fresh copy. |
| `genesis_mismatch` | This bundle is for a different fleet than the genesis you pinned, or your pin is wrong. | Ask the fleet's owner to read the pin to you again, by another channel. |
| `fleet_id_mismatch` | The fleet id does not follow from the fleet's root keys. | Do not rely on the bundle. |
| `manifest_chain` | The fleet's chain of manifests or topologies is broken: a serial is missing or out of order, or the log address changed. | Ask the fleet's owner. |
| `sig_invalid` | A signature does not verify ({path}). | Ask the fleet's owner. |
| `sig_threshold` | {object} has {c} valid signatures; the fleet requires {k}. | Ask the fleet's owner. |
| `sig_key_unknown` | Signed by a key the fleet does not know ({path}). | Ask the fleet's owner. |
| `checkpoint_format` | A checkpoint is malformed ({path}). | Ask for a fresh copy. |
| `checkpoint_origin` | A checkpoint belongs to another log or fleet ({path}). | Ask the fleet's owner. |
| `checkpoint_inconsistent` | Two checkpoints of {log} do not agree: the log was forked or truncated. | Keep the bundle; ask the fleet's owner and the witnesses. |
| `not_yet_valid` | A signature is dated in the future beyond the allowed clock difference. | Check this computer's clock, then verify again. |
| `inclusion_invalid` | The records of {log} do not add up to its checkpoint: a record was changed, added or removed. | Keep this report; ask the fleet's owner. |
| `leaf_hash_mismatch` | Record {log} #{idx} was changed after it was logged. | Keep this report; ask the fleet's owner. |
| `leaf_missing` | Record {log} #{idx} is missing. | Ask for a complete bundle. |
| `leaf_invalid` | Record {log} #{idx} is malformed, or its key does not match it. | Ask the fleet's owner. |
| `leaf_evidence_invalid` | Record {log} #{idx} carries a signature, certificate, ticket or receipt that does not verify. | Keep this report; ask the fleet's owner. |
| `receipt_missing` | A read record has no signed receipt from its reader ({log} #{idx}). | Ask the fleet's owner. |
| `receipt_mismatch` | A read record says something other than the receipt its reader signed ({log} #{idx}). | Keep this report; ask the fleet's owner. |
| `export_mismatch` | The delivery record does not match this bundle: other contents, another export, or a time outside 24 hours of the bundle. | Ask for a fresh copy. |
| `enc_*`, `field_*`, `size_exceeded`, `type_mismatch`, `version_unsupported`, `unknown_critical`, `crit_invalid` | A file is not in the expected format ({path}). | Ask for a fresh copy; this verifier may also be too old. |

Operator read refusals (SPEC 10.6):

| Code | Text |
|---|---|
| `read_reason_missing` | A reason is needed to see names. |
| `read_second_approver` | Names need a second person. Ask a read approver of this fleet to approve this request, then sign again. |
| `expired` | Your signature took longer than 5 minutes. Nothing was released. Sign again. |
| `not_yet_valid` | This computer's clock is ahead. Fix the clock, then sign again. |
| `receipt_replay` | This read was already signed, or the offer closed. Load it again. |
| `sig_key_unknown` | Your reader key is not registered, or it lapsed on {date}. Ask an enrolment officer to enrol it. |
| `sig_key_binding` | That is a reader key, but not the one registered for you. |
| `receipt_mismatch` | The offer changed after you signed. Nothing was released. Load it again. |
| Answer digest differs | The answer does not match what you signed. It is not shown. Tell the fleet's root key holders. |

## 8. API resources this design needs (open points of ADR-0017)

Named here only; the resource model is open. Each must exist in the public API with its tier:
1. Checkpoints with cosignatures, consistency and inclusion proofs per log (T0).
2. Stored leaves by log and index range, without keys (T0; gives the clear `state`).
3. Manifest and topology chains; the witness list (T0).
4. Bundle envelopes per node and serial (tier to decide: they hold rules, holders and deny entries).
5. Signed heartbeats per node (tier to decide).
6. The read flow: query, offer (request id and answer digest), receipt, answer with leaf keys (SPEC 10.6).
7. Pending and decided requests from the approval service (a read above T0 under ADR-0017 point 1).
8. Reader holders in force.
9. Auditor bundle requests and their stages (5.7), and the bundle download.
10. The reader's own `evidence_read` leaf with key and inclusion proof (SPEC 10.6 step 4), for My reads.

## 9. Open questions

> Decided 2026-12-06 as SQ1 to SQ8, each the recommendation below (SQ4 on condition of a `file://` browser test):
> `docs/decisions/2026-12-06-operator-and-auditor-screens.md`.

1. **How does the operator console sign read receipts?** (a) A per-device `ssh-ed25519` reader key held as a
   non-extractable WebCrypto key, enrolled as a reader, signing T1 reads on navigation; (b) KeyClerk for every read;
   (c) native signing for every read. Recommendation: (a) for T1, with the explicit dialog (5.10) for T2, which may
   use KeyClerk. Cost: one enrolment ceremony per device. (b) and (c) make every page a sign-in.
2. **How often does the access view refresh?** (a) Manual only, each refresh a signed read; (b) every 5 minutes while
   the tab is visible, plus manual; (c) every 60 seconds. Recommendation: (b). Every refresh is a `ctl` leaf, so (c)
   floods the log with hundreds of reads per open tab per day.
3. **Who releases an auditor bundle?** (a) Automatic once the reader's receipt verifies and policy allows that reader,
   tier and scope; (b) the operator confirms each release; (c) a second person confirms each T2 release.
   Recommendation: (a). An operator gate adds a silent withholding point without adding proof; refusals reach the
   reader with a reason.
4. **How is the auditor page delivered for offline use?** (a) One self-contained HTML file named by its digest,
   opened from disk, with a CSP that allows no network connections; (b) a hosted page that works offline after
   loading, with connections limited to its own origin; (c) only the CLI for offline work. Recommendation: (a), after
   a test that WebAssembly runs from a local file in current browsers; fall back to (b).
5. **What does the verifier report to the page?** (a) Step events, progress counts, and on refusal the step, file
   path, log and index; receipts reported as logged, pending or unlogged; the CLI prints the same; (b) only the final
   verdict and code, as the CLI does today. Recommendation: (a). Today's CLI prints "refused: genesis_mismatch" with
   no location, and "accept" both for a logged receipt and a receipt too recent to judge.
6. **On `genesis_mismatch`, what does the page show of the bundle's genesis?** (a) The first 8 hex characters of
   both; (b) nothing of the bundle's; (c) both in full. Recommendation: (a): enough to spot a wrong-fleet mix-up,
   too little to paste as a pin.
7. **What is the operator console's default tier?** (a) T1 pseudonyms; names by a T2 read with a reason;
   (b) T2 by default for operators with a standing reason. Recommendation: (a). A standing reason contradicts the
   time-limited T2 of ADR-0015, and the second-approver flow for reads about oneself needs a design of its own
   before T2 can be routine.
8. **Does the brand get a failure colour?** (a) Add a failure token with at least 4.5:1 on both papers, always with
   the word and an icon; (b) no colour, only the word, an icon and a bold border. Recommendation: (a). The brand has
   ink, green, teal and tag yellow, and nothing for failure.

## 10. Accessibility, devices and dark mode

- **Contrast.** Brand ink and green for text in both themes (14.3:1 and 6.8:1 light, 13.7:1 and 7.6:1 dark). Tag
  yellow never as text on light paper (1.7:1); as the fill of the "Verified" mark, ringed in green. A failure
  colour waits on question 8; until then failures carry the word, an icon and a bold border.
- **No meaning by colour alone.** Every provenance label and state is a word plus an icon shape: "Verified" a small
  keystone (the brand's checked mark), "Logged, awaiting witnesses" a hollow keystone, "Operator statement" a speech
  mark, "Failed check" a cross in a square. Never a check in a circle (brand).
- **Tables for everything.** Health, checkpoints, ledger, reads: real tables with header cells and captions. Any age
  bar or growth sparkline has the number next to it and is `aria-hidden`.
- **Focus and keyboard.** On load focus goes to the h1. Step list, verdict heading, then tabs (arrow keys inside the
  tablist). Drop areas are also buttons ("Choose folder", "Choose .tar file"). No single-key shortcuts; Ctrl+K search
  in the operator console is allowed. Dialogs trap focus and return it.
- **Live regions.** Verification progress and refresh results through a polite region; a verdict moves focus to its
  heading.
- **Time.** Local time with the zone named, UTC beside it in details; the auditor page defaults to UTC (bundles
  span zones) with a toggle. Relative ages in words ("1 h 20 min"), no animated countdowns; the 5-minute receipt
  window as a clock time ("until 21:31:40").
- **Codes and digests** in a monospace face, grouped in fours where people compare them, with labelled copy buttons
  ("Copy ticket id").
- **Devices.** Operator console responsive: no horizontal scroll at 320 px, tables stack as labelled rows, 44 by
  44 px targets. Auditor page desktop-first (1280 px and up), usable on a tablet, functional on a phone with a tar
  file.
- **Theme.** `prefers-color-scheme` with a manual toggle; dark uses the brand's dark values.
- **CSP.** No inline styles or scripts; layout by classes; the verifier in a Web Worker.

## 11. Acceptance checks a test can verify

- Every value in the access ledger and access detail equals a field decoded from a verified leaf; a test serves a
  `README.md` and a server summary that disagree, and the page ignores both.
- A deny decision always carries "Operator statement"; an approve with a valid signature carries "Verified"; no
  operator statement ever renders with the Verified mark.
- On any refused bundle the page shows no ledger, approvals or release, and steps after the failing one read
  "Not run".
- The pin field is never filled from the bundle; the bundle's genesis is not in the DOM before verification.
- The demo bundle with the demo pin gives "Verified", five checkpoint rows with "1 of 1, quorum 1", one ledger entry
  with two hops for alice, approvers carol and dave, and a release to erin with "annual access audit 2026" and the
  time 2026-05-28 21:28:10 UTC.
- The demo bundle with an all-zero pin gives "Not verified", step 2, `genesis_mismatch`.
- A manifest with `k` <= n/2 shows the split-view sentence on Checkpoints and in the saved report; the verdict is
  unchanged.
- Receipts: the demo's `release/receipt.json` reads "In the log"; a stray receipt reads "Too recent to judge" at
  created + 200 s and "Not in the log" with `receipt_unlogged` at created + 3780 s (the existing CLI test times).
- A log whose newest witnessed checkpoint is older than `checkpoint_interval_s` shows "Overdue" with both durations.
- No activity data is fetched without a receipt; a T2 read without a reason is not sent.
- Views and nav items outside the signed-in role's scope are absent from the DOM; counts include only visible rows.
- The saved verification report contains the pin, the verifier version, the page digest and the reproduce command.
- axe finds no WCAG 2.2 AA violation in light and dark; no horizontal scroll at 320 px on the operator console; both
  flows work by keyboard alone.

## Review notes (2026-12-06)

Findings against the current CLI, for parity with this design:
- `jumpcheck-verify bundle` prints the release time as raw Unix seconds ("read by erin (t2) at 1780003690"); every
  other time is ISO. Print `2026-05-28 21:28:10Z`.
- `jumpcheck-verify receipts` prints "accept" for a logged receipt and for one too recent to judge; distinguish
  "logged" from "pending" (question 5).
- A refusal prints only the code ("refused: genesis_mismatch"); add the step and the location (question 5).
- The ledger prints one block per hop; the page groups by ticket. The CLI may keep its form, but the saved report
  should match the page.
- The demo has no deny, break-glass, second fleet or quorum warning, so the deny, break-glass and split-view copy
  above is checked against the spec only, not against output.
- Assumption to settle with the API design: the operator console can fetch bundle envelopes and heartbeats (section
  8, items 4 and 5); their tiers are not yet set.

Sources: [Teleport audit events and records](https://goteleport.com/docs/reference/deployment/monitoring/audit/),
[Teleport get started with audit](https://goteleport.com/docs/ver/20.x/get-started/audit/),
[Rekor search](https://search.sigstore.dev),
[Chainguard on Rekor search](https://www.chainguard.dev/unchained/chainguard-contributes-rekor-search-project-to-sigstore),
[Rekor overview](https://docs.sigstore.dev/rekor/overview/), [crt.sh](https://crt.sh/),
[Cloudflare Merkle Town](https://ct.cloudflare.com/),
[Grafana alert rule state and health](https://grafana.com/docs/grafana/latest/alerting/fundamentals/alert-rule-evaluation/alert-rule-state-and-health/).

