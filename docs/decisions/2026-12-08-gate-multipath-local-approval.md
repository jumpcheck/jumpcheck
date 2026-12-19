# Decision: gate, multi-path, WAN-outage survival and local approval (D1 to D12)
Status: decided (operator, 2026-12-08). D1 to D5, D7, D8, D11 and D12 by the operator; D6, D9 and D10 defaulted by
precedent and stated as such in the loop. Reviews: internal reviews (R1 to
R55). Proposals: an internal proposal and
`docs/decisions/2026-12-08-multipath-tickets-redteam.md`.

## What follows from it
- The gate and the keep are built next, as their own processes and OS users on the node's host, without network,
  managed only through the node; ADR-0001 and 0008 are amended (same date).
- Every required change of the third round goes into the build: R1 to R6, R9, R13, R17, R32, and the HTTP lessons.
- Island mode (D2, D3 case B) gets its own red team before any build; the case A local approval tool comes first.
- SPEC-formats draft 7 (D7) carries the sealed set, keep key object, session statement, gate records, approver
  objects, `approvals.from` and `approvals.local`, `paths`, `break_glass.ticket_required`, `secrets_custody`, and
  `sealed.min_serial`; then one freeze and one outside paper review.

Source: an internal review section 5 (2026-12-08).

| # | Decision | Outcome | Status |
|---|---|---|---|
| D1 | Reopen the gate proposal as option B with a network-less gate (separate process and user on the node's host, node dials and passes the socket), accepting amendments to ADR-0001, 0008 and 0011 | Reopen as option B with a network-less gate, and build next (in parallel with node v1) | resolved |
| D2 | What "survive a WAN outage" means: which of controller, sealer, issuer, approval service and time source are assumed gone, and for whom; accept the 24 h certificate bound or open partition-certificate (island) work | Full island: design for the issuer and approval service being unreachable for everyone (ransomware at HQ case) | resolved |
| D3 | Local approval: case A only (supporter can reach the issuer), or case B (true island) as well after its own red team | Case B (true island) is required; case A comes with it | resolved |
| D4 | Break-glass for gate rules always needs a ticket with approvals, or may an issuer certificate alone release a stored credential | Break-glass on a gate rule always carries an approved ticket | resolved |
| D5 | Secrets custody: central plaintext read by a sealer on its own host, or seal at entry so no central plaintext exists; who runs the store per ADR-0010 | Both custody models, declared per fleet in the root-signed manifest; default customer-run central OpenBao with a hardened sealer, amended: Seal at entry (custody key on two hardware tokens, optional OpenBao transit custody key for automatic re-seals) per fleet as opt-in for distrust-pair and MSP setups; operator custody of plaintext only on the customer's explicit opt-in (R20) | resolved |
| D6 | Keep key enrolment by the enrolment quorum, or in the topology (offline key ceremony per board swap) | Keep keys are enrolled by the enrolment quorum (a signed keepkey object), never by the controller alone | resolved |
| D7 | Formats: draft 7 before the freeze, or a v2 namespace after it | Draft 7 before the freeze: all new objects and policy members in SPEC-formats, then one freeze and one outside paper review | resolved |
| D8 | Releases that include the keep: one release signature as today, or two | One release signature (k = 1, ADR-0008) plus build guards, amended: Fixed-shape keep records, reproducible builds, gate and keep digests in every heartbeat with an alert on mismatch (R21); policy may raise to k = 2 once there is a second maintainer | resolved |
| D9 | Multi-path: drop the uniqueness rule and put the index in the user name; gate rules direct or never direct; paths only for single-fleet tickets | Index in the SSH user name, uniqueness rule dropped; paths only with segs 1 in v1; gate rules never direct unless rule and sealed entry both mark it | resolved |
| D10 | Box loss: rotation SLA for a site's target secrets, and who is alerted | Product provides the mechanism; the rotation SLA and contacts are per-fleet customer settings | resolved |
| D11 | Evidence versus content for gate events: summary in evidence plus a separate encrypted request log, or no request log in v1 | Summary in evidence plus a separate encrypted request log, on by default per gate rule | resolved |
| D12 | Local approval limits: k and lifetime per scope, and whether local-only tickets count only past warn_after | Per-scope caps, always allowed: view 1 local approver (L1 or L2) max 8 h; control 1 L2 with user verification or 2 local approvers max 4 h; never standing | resolved |

### D1: Reopen the gate proposal as option B with a network-less gate (separate process and user on the node's host, node dials and passes the socket), accepting amendments to ADR-0001, 0008 and 0011

- Status: resolved (2026-12-08 06:51)
- Context: status: open
- Decision outcome: "Reopen as option B with a network-less gate, and build next (in parallel with node v1)", because Operator 2026-12-08. Amends ADR-0001 (gate never in the node process; separate process and user on the node's host), ADR-0008 (separate root-owned updater or OS packages; the node never installs binaries, R3) and ADR-0011 point 2 (own process instead of own host); Amendment 1 to ADR-0011 is withdrawn. Build carries the third-round required changes (R1-R6, R9, R13, R17, R32).

### D2: What "survive a WAN outage" means: which of controller, sealer, issuer, approval service and time source are assumed gone, and for whom; accept the 24 h certificate bound or open partition-certificate (island) work

- Status: resolved (2026-12-08 06:46)
- Context: status: open
- Considered options: What "survive a WAN outage" means: which / controller, sealer, issuer, approval service and time source are assumed gone, and for whom; accept the 24 h certificate bound / open partition-certificate (island) work
- Decision outcome: "Full island: design for the issuer and approval service being unreachable for everyone (ransomware at HQ case)", because Operator 2026-12-08. The OT emergency that matters is an HQ-wide outage; sites must still get remote help. Implies partition certificates issued in advance and an on-site ticket deposit path (R54), which is a new credential path into the node and needs its own red team before any build.
- Unblocked: D3, D4

### D3: Local approval: case A only (supporter can reach the issuer), or case B (true island) as well after its own red team

- Status: resolved (2026-12-08 06:46)
- Context: status: open
- Considered options: Local approval: case A only (supporter can reach the issuer), / case B (true island) as well after its own red team
- Decision outcome: "Case B (true island) is required; case A comes with it", because Collapsed by D2 (full island): local approval must work with nobody reaching the issuer. Case B (partition certificates issued in advance to sk holder keys, ticket deposited at the site node by an on-site approver, R54) gets its own red team before any build; case A (supporter reaches the issuer, R53) is the same tool and ships first.

### D4: Break-glass for gate rules always needs a ticket with approvals, or may an issuer certificate alone release a stored credential

- Status: resolved (2026-12-08 06:47)
- Context: status: open
- Considered options: Break-glass for gate rules always needs a ticket with approvals, / may an issuer certificate alone release a stored credential
- Decision outcome: "Break-glass on a gate rule always carries an approved ticket", because Operator 2026-12-08. Break-glass relaxes bundle freshness only, never approvals (R9); in island mode approvals come from on-site FIDO keys (D3 case B). One issuer key never releases a stored credential. Accepted cost: unmanned sites without an on-site approver cannot use break-glass on gate rules; plain forwarding rules keep today's break-glass. Compiler: break_glass.ticket_required whenever a gate rule is in break_glass.rules.
- Unblocked: D9

### D5: Secrets custody: central plaintext read by a sealer on its own host, or seal at entry so no central plaintext exists; who runs the store per ADR-0010

- Status: resolved (2026-12-08 06:56)
- Context: status: open
- Considered options: Secrets custody: central plaintext read by a sealer on its own host, / seal at entry so no central plaintext exists; who runs the store per ADR-0010
- Decision outcome: "Both custody models, declared per fleet in the root-signed manifest; default customer-run central OpenBao with a hardened sealer", amended: Seal at entry (custody key on two hardware tokens, optional OpenBao transit custody key for automatic re-seals) per fleet as opt-in for distrust-pair and MSP setups; operator custody of plaintext only on the customer's explicit opt-in (R20), because Operator 2026-12-08: adoption needs the flexibility; central credential stores are the norm (Boundary+Vault, CyberArk, Warpgate). Site side is identical in both models (keep, gate, sealed set); only the sealer's input differs. Hardened sealer: own host, pull-only, no inbound port, one OpenBao role per fleet, short-lived auth (R19). Day-2 cost of seal at entry: custody-token re-seal per keep key change.

### D6: Keep key enrolment by the enrolment quorum, or in the topology (offline key ceremony per board swap)

- Status: resolved (2026-12-08 06:56)
- Context: status: open
- Considered options: Keep key enrolment by the enrolment quorum, / in the topology (offline key ceremony per board swap)
- Decision outcome: "Keep keys are enrolled by the enrolment quorum (a signed keepkey object), never by the controller alone", because Defaulted by precedent, not asked: per-device keys are already enrolment-signed (holder objects, SPEC-formats 18); topology enrolment would need an offline ceremony per board swap, against the day-2 concern the operator raised in D5. Secret-reference prefixes stay bound to the topology group (R18).

### D7: Formats: draft 7 before the freeze, or a v2 namespace after it

- Status: resolved (2026-12-08 07:03)
- Context: status: open
- Considered options: Formats: draft 7 before the freeze, / a v2 namespace after it
- Decision outcome: "Draft 7 before the freeze: all new objects and policy members in SPEC-formats, then one freeze and one outside paper review", because Operator 2026-12-08. The gate is built next (D1) and needs the formats now; no dual format versions. Accepted cost: freeze and outside review start later with a larger scope.

### D8: Releases that include the keep: one release signature as today, or two

- Status: resolved (2026-12-08 07:10)
- Context: status: open
- Considered options: Releases that include the keep: one release signature as today, / two
- Decision outcome: "One release signature (k = 1, ADR-0008) plus build guards", amended: Fixed-shape keep records, reproducible builds, gate and keep digests in every heartbeat with an alert on mismatch (R21); policy may raise to k = 2 once there is a second maintainer, because Operator 2026-12-08. A second signature from the single maintainer adds ceremony, not judgment. Accepted residual: one stolen release key reaches the keep; detection by digest mismatch in heartbeats.

### D9: Multi-path: drop the uniqueness rule and put the index in the user name; gate rules direct or never direct; paths only for single-fleet tickets

- Status: resolved (2026-12-08 06:47)
- Context: status: open
- Considered options: Multi-path: drop the uniqueness rule and put the index in the user name; gate rules direct / never direct; paths only for single-fleet tickets
- Decision outcome: "Index in the SSH user name, uniqueness rule dropped; paths only with segs 1 in v1; gate rules never direct unless rule and sealed entry both mark it", because Defaulted by precedent, not asked: the first part corrects a contradiction (R39, R40; M3 already corrected 2026-12-08); single-fleet scope is inward and cheaply widened; never-direct-by-default follows the operator's standing rule capable by policy, secure by default.
- Unblocked: D12

### D10: Box loss: rotation SLA for a site's target secrets, and who is alerted

- Status: resolved (2026-12-08 07:10)
- Context: status: open
- Decision outcome: "Product provides the mechanism; the rotation SLA and contacts are per-fleet customer settings", because Defaulted, not asked: the SLA is a fact of each customer's operations. Mechanism: 'box lost?' alert after missed heartbeats, the rotation list generated from the signed sealed-set manifest alone, per-fleet fields for the SLA and alert contacts; lab drill per R13 and R24.

### D11: Evidence versus content for gate events: summary in evidence plus a separate encrypted request log, or no request log in v1

- Status: resolved (2026-12-08 07:13)
- Context: status: open
- Considered options: Evidence versus content for gate events: summary in evidence plus a separate encrypted request log, / no request log in v1
- Decision outcome: "Summary in evidence plus a separate encrypted request log, on by default per gate rule", because Operator 2026-12-08. Evidence: gate_release, gate_summary at close (counts per method or command, refusals, bytes, request-log digest), refused requests up to a cap then suppressed (R28). Request log: separate stream encrypted to the auditor holders (record opening 2026-12-07), own drop rule so it never stops the site, switchable off per rule for data protection (ADR-0009).

### D12: Local approval limits: k and lifetime per scope, and whether local-only tickets count only past warn_after

- Status: resolved (2026-12-08 07:15)
- Context: status: open
- Decision outcome: "Per-scope caps, always allowed: view 1 local approver (L1 or L2) max 8 h; control 1 L2 with user verification or 2 local approvers max 4 h; never standing", because Operator 2026-12-08. The node cannot detect an outage, so no warn_after gating; local approval is made visible instead: heartbeat counter local_approval_used, alert at next sync, late ctl approval leaf marked late, verifier report of locally approved tickets (R49, R50). Needs approver objects per site (R46), approvals.from for L1/L2 (R47), approvals.local caps, approver keys in the deny list (R51).


## Changelog
- 2026-12-08: decided by the operator.
