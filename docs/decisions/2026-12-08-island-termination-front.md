# Decision: island mode, terminating gate kinds and the HTTPS front (I-D1 to I-D10, T-D1 to T-D11, H-D1 to H-D10)
Status: decided (operator, 2026-12-08). I-D1 to I-D6, I-D8 to I-D10, T-D1 to T-D3, T-D6, T-D7, T-D10, H-D2 to H-D4 by the
operator; I-D7, T-D4, T-D5, T-D9, T-D11, H-D1 and H-D5 to H-D10 defaulted by precedent and stated as such in the loop;
T-D8 collapsed into I-D8. IDs appear below without the hyphen (ID1 = I-D1).
Reviews and proposals: internal (not published).

## What follows from it
- Against the red team: T-D1 allows a per-fleet gate CA in v1; its critical findings T1 to T4 become build
  requirements (root-enabled only, IP SANs constrained and checked by the client tool, leaf keys never in the parsing
  process). I-D8 keeps one L2 for gate rules on the island path, also for terminating kinds.
- Short red-team passes before build: resume tokens (I-D2), the edge hop on the island path (I-D9), break-glass and
  island arrivals through a front listener (H-D3).
- Build order: https-gate before ssh-gate (T-D2); TLS-wrapped SSH on 443 through a TCP-mode proxy before our own
  WebSocket front (H-D2); the reverse-tunnel paper before the draft 7 freeze (H-D9).
- SPEC-formats draft 7 adds: island ticket, partition certificate, resume token, `site_approvers` role, manifest
  `gate` object, `to.gate` digest, legacy profile and `legacy_until`, `kex_min` and `kex` in `auth_ok`, a hybrid KEM
  for sealed objects, front record fields (`via`, `front`, `src_claimed`), reason `front_scope`, the reserved id
  `front`.

Source: the three reviews below, section "Decisions" of each (2026-12-08).

| # | Decision | Outcome | Status |
|---|---|---|---|
| ID1 | Is the island path always present, or gated (no controller contact for N hours, or armed by a level 2 on site)? | Island path always present, loud and rate-capped | resolved |
| ID2 | Ticket bound to one SSH connection (`sid`), or to the holder key for a window with a reconnect count? | Island ticket bound to the SSH connection, plus up to N single-use resume tokens pre-signed by the approver at deposit time, each valid for one reconnect by the same holder key within the approved duration | resolved |
| ID3 | Partition certificate lifetime: default 14 days, cap 30? | Partition certificates valid 14 days by default, cap 30, renewed at each normal sign-in; an off-boarding deny entry is a hard precondition for enabling the island path (I11) | resolved |
| ID4 | Who signs approver objects: the `enrolment` role (R46 as decided) or a separate `site_approvers` role with `k` 2? | Separate site_approvers manifest role signs approver objects; k 1 allowed | resolved |
| ID5 | How long past bundle `not_after`: default 7 days, cap 14; and does the island path override `on_stale: refuse` and `on_unsynced: refuse`? | Island path works up to 7 days past bundle not_after (policy may set up to 14), and overrides on_stale and on_unsynced refuse, with a compiler warning | resolved |
| ID6 | May a level 1 approver deny a supporter key and end sessions? | An L1 on-site approver may end supporter sessions and deny a supporter key locally for 8 hours; an L2 can lift the deny; every use is loud | resolved |
| ID7 | Resupply by hand during a long outage (carried bundle and certificates, imported locally)? | Hand resupply over the deposit listener as a later step, same verification as sync | resolved |
| ID8 | On gate rules (stored credential release), does one level 2 alone suffice in the island (D12 as decided)? | Keep D12 on the island path for gate rules too: one L2 with user verification suffices | resolved |
| ID9 | Hop groups on the island path: none in v1? | Island path in v1 covers exactly two hops: an edge node that only forwards to the pinned site node, and the site node that checks the deposited ticket | resolved |
| ID10 | Deposit listener inside the node process, or its own process and OS user that relays signed envelopes to the node? | Deposit listener as its own process and OS user that relays signed envelopes to the node over a local peer-checked socket; the node verifies | resolved |
| TD1 | Is a gate CA in client trust stores allowed, now or later? | A per-fleet, name-constrained gate CA is allowed in v1 | resolved |
| TD2 | Is `ssh-gate` built at all, given that it makes Jumpcheck a session recorder and a vault for shells? | ssh-gate is built, narrow, after https-gate, off by default (root-enabled), after a lab red team | resolved |
| TD3 | May the bundle key alone introduce terminating kinds, or does the fleet root switch them on in the manifest? | Root-signed manifest gate object required for terminating kinds (ssh-gate, tls-gate); plaintext gate kinds need no switch | resolved |
| TD4 | Does a ticket bind the content of a gate rule (`to.gate`)? | Tickets bind a critical to.gate digest of the gate rule, for all gate kinds | resolved |
| TD5 | Who co-signs a pin: the bundle key alone, or also the sealer through the sealed entry? | Pins co-signed by the sealer through the sealed entry | resolved |
| TD6 | Recording defaults for `ssh-gate`: `out` required and `in` off, or as D11 (on by default, never stops the site)? | ssh-gate: target output recording required (session closes if it cannot be recorded); keystrokes only where the rule sets content in_out; D11's drop rule only for rules marked best_effort | resolved |
| TD7 | Legacy profiles: exact single profile with an end date, or the list of the sketch? | One exact legacy profile per rule, legacy_until at most 400 days, legacy_ok consent in the sealed entry; separate constructors for client side and target side, never a process-wide switch | resolved |
| TD8 | Terminating kinds on the island path? | Terminating kinds are allowed on the island path under the same D12 approvals (one L2); recording follows T-D6; the sealed entry is marked island | superseded |
| TD9 | The PQ items: add `kex_min`, `kex` in `auth_ok` and a hybrid KEM for sealed sets to draft 7? | kex_min, kex in auth_ok and a hybrid KEM for sealed sets go into draft 7 | resolved |
| TD10 | Legacy SSH without termination: may the client config generator write per-host old algorithms from a signed rule member? | A plain ssh rule may carry an exact legacy profile with an end date; the client config generator writes it for that host only | resolved |
| TD11 | Escrow for injected SSH credentials (T37): required declaration per entry? | Escrow declaration required per injected SSH credential; none allowed and printed in the survival report | resolved |
| HD1 | May a front-asserted address carry any authority (caps aside)? | A front-asserted address carries no authority: recorded as src_claimed, used only for the front pool's per-source count | resolved |
| HD2 | Build the WebSocket front now, or shape C first and the front after evidence? | Ship shape C first (TLS-wrapped SSH on 443 via a TCP-mode proxy, strict PROXY v2 into a separate client-only front listener, tls client transport); the WebSocket front right after, defined by a lab test behind an inspecting proxy | resolved |
| HD3 | Break-glass and island through a front? | Break-glass and island sessions may come in through a front listener | resolved |
| HD4 | Hosted front (VDHome or a third party runs it), and third-party TLS termination (CDN)? | v1: customer-run front at the customer's own ingress; hosted later, one instance per fleet with a processor clause; no CDN TLS termination | resolved |
| HD5 | Front settings only in local node config, or repeated in the signed policy with mismatch switching the listener off (the I8 pattern)? | Front settings in local node config plus a heartbeat flag in v1; id front reserved in draft 7 | resolved |
| HD6 | Client support for PAC, WPAD and integrated proxy authentication? | Explicit proxy only in v1; PAC, WPAD and integrated proxy auth later as a separate Windows build | resolved |
| HD7 | Strict PROXY v2 (no TLVs) or tolerant (TLVs up to a cap, discarded)? | Strict PROXY v2 (no TLVs); tolerant parsing only as a flag for a named load balancer | resolved |
| HD8 | Position towards network owners: allow-listable service, no obfuscation, written into the ADR? | Allow-listable service, no obfuscation, written into the ADR | resolved |
| HD9 | Do the reverse-tunnel proposal before draft 7 freezes `via`? | Reverse-tunnel proposal as a paper before draft 7 freezes via | resolved |
| HD10 | Co-located front transport: unix socket only, or also loopback TCP? | Co-located front over a unix socket with peer uid check only | resolved |

### ID1: Is the island path always present, or gated (no controller contact for N hours, or armed by a level 2 on site)?

- Status: resolved (2026-12-08 08:23)
- Context: status: open
- Considered options: Is the island path always present, / gated (no controller contact for N hours, / armed by a level 2 on site)?
- Decision outcome: "Island path always present, loud and rate-capped", because Operator 2026-12-08. Every use: heartbeat counter, alert at next sync, marked evidence leaf, verifier report line; per-site rate cap. A contact-based gate measures the wrong service and is suppressible. Accepted cost: misuse is visible, not impossible.
- Unblocked: ID8, ID9

### ID2: Ticket bound to one SSH connection (`sid`), or to the holder key for a window with a reconnect count?

- Status: resolved (2026-12-08 08:33)
- Context: status: open
- Considered options: Ticket bound to one SSH connection (`sid`), / to the holder key for a window with a reconnect count?
- Decision outcome: "Island ticket bound to the SSH connection, plus up to N single-use resume tokens pre-signed by the approver at deposit time, each valid for one reconnect by the same holder key within the approved duration", because Operator 2026-12-08: flaky OT links must not force the approver back at every drop. Needs: N capped (draft 7, e.g. 1 to 3), each token bound to holder key and ticket id, spent-set persisted like break-glass nonces, duration counted on the node's floor; red-team pass before build (reuse, clock, hop pair from I-D9).

### ID3: Partition certificate lifetime: default 14 days, cap 30?

- Status: resolved (2026-12-08 08:26)
- Context: status: open
- Decision outcome: "Partition certificates valid 14 days by default, cap 30, renewed at each normal sign-in; an off-boarding deny entry is a hard precondition for enabling the island path (I11)", because Operator 2026-12-08. Accepted cost: infrequent vendor staff hold no live partition certificate.

### ID4: Who signs approver objects: the `enrolment` role (R46 as decided) or a separate `site_approvers` role with `k` 2?

- Status: resolved (2026-12-08 08:35)
- Context: status: open
- Considered options: Who signs approver objects: the `enrolment` role (R46 as decided) / a separate `site_approvers` role with `k` 2?
- Decision outcome: "Separate site_approvers manifest role signs approver objects; k 1 allowed", because Operator 2026-12-08. Supporters and on-site approvers come from different keys, so one stolen key mints only one side; small operators keep k 1. Supersedes R46's enrolment-quorum choice for approver objects (D6 keep keys unchanged). Accepted residual: with both roles at k 1 held by one person, separation is nominal.

### ID5: How long past bundle `not_after`: default 7 days, cap 14; and does the island path override `on_stale: refuse` and `on_unsynced: refuse`?

- Status: resolved (2026-12-08 08:23)
- Context: status: open
- Decision outcome: "Island path works up to 7 days past bundle not_after (policy may set up to 14), and overrides on_stale and on_unsynced refuse, with a compiler warning", because Operator 2026-12-08. Without the override, refuse-sites get no island path, against D2. Accepted cost: the weakest-freshness path ignores a site's refuse choice; visible at compile time.

### ID6: May a level 1 approver deny a supporter key and end sessions?

- Status: resolved (2026-12-08 08:45)
- Context: status: open
- Decision outcome: "An L1 on-site approver may end supporter sessions and deny a supporter key locally for 8 hours; an L2 can lift the deny; every use is loud", because Operator 2026-12-08. The person who sees misuse can stop it at once. Accepted cost: one L1 can block remote help for a shift.

### ID7: Resupply by hand during a long outage (carried bundle and certificates, imported locally)?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Decision outcome: "Hand resupply over the deposit listener as a later step, same verification as sync", because Defaulted by precedent, not asked: deferral; inward and reversible.

### ID8: On gate rules (stored credential release), does one level 2 alone suffice in the island (D12 as decided)?

- Status: resolved (2026-12-08 08:24)
- Context: status: open
- Decision outcome: "Keep D12 on the island path for gate rules too: one L2 with user verification suffices", because Operator 2026-12-08: one-person sites must get help at 03:00. Accepted residual: one coerced L2 releases a stored credential; the release is loud (I-D1) and recorded.
- Unblocked: TD3, TD8

### ID9: Hop groups on the island path: none in v1?

- Status: resolved (2026-12-08 08:27)
- Context: status: open
- Decision outcome: "Island path in v1 covers exactly two hops: an edge node that only forwards to the pinned site node, and the site node that checks the deposited ticket", because Operator 2026-12-08: edge-only OT sites must survive an island too (D2). Larger first build; the edge hop's island admission (partition certificate, forward to one pinned site node, no ticket check of its own beyond scope) needs its own red-team pass before build.

### ID10: Deposit listener inside the node process, or its own process and OS user that relays signed envelopes to the node?

- Status: resolved (2026-12-08 08:30)
- Context: status: open
- Considered options: Deposit listener inside the node process, / its own process and OS user that relays signed envelopes to the node?
- Decision outcome: "Deposit listener as its own process and OS user that relays signed envelopes to the node over a local peer-checked socket; the node verifies", because Operator 2026-12-08, against the red team's in-node pick: matches D1 (no second authentication path or LAN parser in the process that holds the host key). Listener address and sources stay local node configuration (I8).

### TD1: Is a gate CA in client trust stores allowed, now or later?

- Status: resolved (2026-12-08 08:46)
- Context: status: open
- Considered options: Is a gate CA in client trust stores allowed, now / later?
- Decision outcome: "A per-fleet, name-constrained gate CA is allowed in v1", because Operator 2026-12-08, against the red team (T1-T4 critical/high): vendor tools that require trusted https must work. Carried into the build as requirements: enabled only by the root-signed gate object (T-D3); constraints cover IP SANs as well as DNS names and the client tool verifies them itself; leaf keys never in the process that parses targets; per-site short-lived leaves; installing the CA scoped per tool where the platform allows; the stolen-key table (T-report 1.9) restated for the CA.

### TD2: Is `ssh-gate` built at all, given that it makes Jumpcheck a session recorder and a vault for shells?

- Status: resolved (2026-12-08 11:12)
- Context: status: open
- Decision outcome: "ssh-gate is built, narrow, after https-gate, off by default (root-enabled), after a lab red team", because Operator 2026-12-08. Modes only 'exact exec, view' and 'recorded shell, control'; closed request table with default refuse (no forwarding, agent, X11, env, subsystems); recording by channel type (T18-T20).

### TD3: May the bundle key alone introduce terminating kinds, or does the fleet root switch them on in the manifest?

- Status: resolved (2026-12-08 08:26)
- Context: status: open
- Considered options: May the bundle key alone introduce terminating kinds, / does the fleet root switch them on in the manifest?
- Decision outcome: "Root-signed manifest gate object required for terminating kinds (ssh-gate, tls-gate); plaintext gate kinds need no switch", because Operator 2026-12-08. Keeps the trial path light for plaintext kinds; 'this fleet terminates no encrypted protocol' stays verifiable from signed data. Accepted residual: a stolen bundle key can add plaintext gate rules (credential release still needs sealed entries and approvals).

### TD4: Does a ticket bind the content of a gate rule (`to.gate`)?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Considered options: Does a ticket bind the content / a gate rule (`to.gate`)?
- Decision outcome: "Tickets bind a critical to.gate digest of the gate rule, for all gate kinds", because Defaulted by precedent, not asked: D4: approvals are never relaxed; T39 shows approvers otherwise sign a rule id whose content can change.

### TD5: Who co-signs a pin: the bundle key alone, or also the sealer through the sealed entry?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Considered options: Who co-signs a pin: the bundle key alone, / also the sealer through the sealed entry?
- Decision outcome: "Pins co-signed by the sealer through the sealed entry", because Defaulted by precedent, not asked: secure by default; R18 pattern (one online key never decides alone what reaches secrets).

### TD6: Recording defaults for `ssh-gate`: `out` required and `in` off, or as D11 (on by default, never stops the site)?

- Status: resolved (2026-12-08 11:40)
- Context: status: open
- Considered options: Recording defaults for `ssh-gate`: `out` required and `in` off, / as D11 (on by default, never stops the site)?
- Decision outcome: "ssh-gate: target output recording required (session closes if it cannot be recorded); keystrokes only where the rule sets content in_out; D11's drop rule only for rules marked best_effort", because Operator 2026-12-08. Closes the flood-then-work-unrecorded gap (T29-T31). Recordings encrypted to auditor holders and stated as the gate's own testimony.

### TD7: Legacy profiles: exact single profile with an end date, or the list of the sketch?

- Status: resolved (2026-12-08 12:03)
- Context: status: open
- Considered options: Legacy profiles: exact single profile with an end date, / the list / the sketch?
- Decision outcome: "One exact legacy profile per rule, legacy_until at most 400 days, legacy_ok consent in the sealed entry; separate constructors for client side and target side, never a process-wide switch", because Operator 2026-12-08 (T14, T15). Applies to tls-gate, ssh-gate and the T-D10 client profiles. Accepted cost: firmware variants may need a profile change; expiry is warned in the heartbeat ahead of time.

### TD8: Terminating kinds on the island path?

- Status: superseded
- Context: status: open
- Decision outcome: "Terminating kinds are allowed on the island path under the same D12 approvals (one L2); recording follows T-D6; the sealed entry is marked island", because collapsed by answer to ID8

### TD9: The PQ items: add `kex_min`, `kex` in `auth_ok` and a hybrid KEM for sealed sets to draft 7?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Decision outcome: "kex_min, kex in auth_ok and a hybrid KEM for sealed sets go into draft 7", because Defaulted by precedent, not asked: D7 (format changes before the freeze); the PQ facts were verified in code.

### TD10: Legacy SSH without termination: may the client config generator write per-host old algorithms from a signed rule member?

- Status: resolved (2026-12-08 08:31)
- Context: status: open
- Decision outcome: "A plain ssh rule may carry an exact legacy profile with an end date; the client config generator writes it for that host only", because Operator 2026-12-08. SSH stays end to end. Correction to the option text: the node cannot see the inner negotiation, so open_ok records the rule's declared profile, not what was negotiated. Accepted: old algorithms run on the vendor's client inside the PQ tunnel.

### TD11: Escrow for injected SSH credentials (T37): required declaration per entry?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Decision outcome: "Escrow declaration required per injected SSH credential; none allowed and printed in the survival report", because Defaulted by precedent, not asked: derive, then require confirmation; never a silent default.

### HD1: May a front-asserted address carry any authority (caps aside)?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Decision outcome: "A front-asserted address carries no authority: recorded as src_claimed, used only for the front pool's per-source count", because Defaulted by precedent, not asked: F-1 verified in code (step 11 trusts the source address); secure by default.

### HD2: Build the WebSocket front now, or shape C first and the front after evidence?

- Status: resolved (2026-12-08 12:04)
- Context: status: open
- Considered options: Build the WebSocket front now, / shape C first and the front after evidence?
- Decision outcome: "Ship shape C first (TLS-wrapped SSH on 443 via a TCP-mode proxy, strict PROXY v2 into a separate client-only front listener, tls client transport); the WebSocket front right after, defined by a lab test behind an inspecting proxy", because Operator 2026-12-08. No own internet-facing front program in v1. Front listener: position 0 from client only (front_scope), claimed address no authority (H-D1), own pool and per-claimed-source caps (F-3, F-4).

### HD3: Break-glass and island through a front?

- Status: resolved (2026-12-08 12:05)
- Context: status: open
- Decision outcome: "Break-glass and island sessions may come in through a front listener", because Operator 2026-12-08: the front is transport only; bad days happen on 443-only networks. Consequences carried into the design: a front listener may sit before any node where these paths land (site and edge nodes, not only HQ entry nodes); the claimed address still carries no authority (H-D1), so source-based checks of break-glass and island (where they exist) use only directly observed addresses and treat front arrivals as unknown source; front arrivals are marked via=front in every record.

### HD4: Hosted front (VDHome or a third party runs it), and third-party TLS termination (CDN)?

- Status: resolved (2026-12-08 12:05)
- Context: status: open
- Considered options: Hosted front (VDHome / a third party runs it), and third-party TLS termination (CDN)?
- Decision outcome: "v1: customer-run front at the customer's own ingress; hosted later, one instance per fleet with a processor clause; no CDN TLS termination", because Operator 2026-12-08 (ADR-0009, ADR-0010).

### HD5: Front settings only in local node config, or repeated in the signed policy with mismatch switching the listener off (the I8 pattern)?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Considered options: Front settings only in local node config, / repeated in the signed policy with mismatch switching the listener off (the I8 pattern)?
- Decision outcome: "Front settings in local node config plus a heartbeat flag in v1; id front reserved in draft 7", because Defaulted by precedent, not asked: inward and reversible; reserving the id costs nothing before the freeze (D7).

### HD6: Client support for PAC, WPAD and integrated proxy authentication?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Decision outcome: "Explicit proxy only in v1; PAC, WPAD and integrated proxy auth later as a separate Windows build", because Defaulted by precedent, not asked: inward and reversible.

### HD7: Strict PROXY v2 (no TLVs) or tolerant (TLVs up to a cap, discarded)?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Considered options: Strict PROXY v2 (no TLVs) / tolerant (TLVs up to a cap, discarded)?
- Decision outcome: "Strict PROXY v2 (no TLVs); tolerant parsing only as a flag for a named load balancer", because Defaulted by precedent, not asked: capable by policy, secure by default.

### HD8: Position towards network owners: allow-listable service, no obfuscation, written into the ADR?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Decision outcome: "Allow-listable service, no obfuscation, written into the ADR", because Defaulted by precedent, not asked: a security product does not evade the network owner's controls.

### HD9: Do the reverse-tunnel proposal before draft 7 freezes `via`?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Decision outcome: "Reverse-tunnel proposal as a paper before draft 7 freezes via", because Defaulted by precedent, not asked: D7: formats once, before the freeze.

### HD10: Co-located front transport: unix socket only, or also loopback TCP?

- Status: resolved (2026-12-08 08:22)
- Context: status: open
- Considered options: Co-located front transport: unix socket only, / also loopback TCP?
- Decision outcome: "Co-located front over a unix socket with peer uid check only", because Defaulted by precedent, not asked: ADR-0001 amendment 1 (local sockets that check the peer's user).

## Follow-up decisions from the short passes (2026-12-08)
Review: an internal review (P1-1 to P3-13).
- P1-D1 (defaulted by precedent, I-D2 as worded): resume tokens are held by the node, deposited with the ticket and
  spent by a reconnect of the same holder key; nothing to steal on the supporter's laptop. Accepted: an accidental
  second connection inside the gap spends a token; lost node state loses the tokens.
- P3-D1 (operator): island and break-glass arrivals through a front pass only with a signed opt-in
  (`island.via_front`, `island.forward.via_front`, `break_glass.via_front`); absent means `front_scope`. Refines H-D3
  and H-D5: the front listener itself stays local configuration; the paths with the weakest approvals need the
  bundle key as well. Accepted: an unprepared site refuses front arrivals on the bad day.

## Changelog
- 2026-12-08: decided by the operator.
- 2026-12-08: P1-D1 and P3-D1 added after the short passes.
