# ADR-0021: One central evidence store: the controller, a write-once archive, a cold standby
Status: proposed (operator asked for it, 2026-12-14). Needs the prior-art review and a red team before acceptance.
Builds on ADR-0006 (evidence), ADR-0009 (data protection, retention by checkpoint epoch), ADR-0013 (HA by groups),
ADR-0014 (telemetry, store and forward), ADR-0015 (data surfaces), ADR-0019 (the opener), SPEC-formats 10 and 11.

## Context
The operator asked how all data gets back to one central place, possibly the node that also runs the fleet manager
and observability, and whether that place can collect, safeguard and archive all the evidence securely.

Most of it is in place:
- Collection: every node and bastion pushes its log outbound to the controller over TLS 1.3 (`node/upload`,
  https only, plain http to loopback only) and keeps a spool for the declared outage window (72 h, ADR-0014); the
  upload resumes from the controller's size, so nothing is skipped or sent twice (L1).
- Confidentiality: leaves are sealed to the fleet's audit key before they leave the node; epoch keys travel wrapped
  to it. The controller stores and proves the logs without reading them. `node/upload/transit_test.go` shows a
  marked record absent from the node's files, the upload, the TLS wire and the controller's store (L5).
- Integrity: the controller writes each file once and never replaces it (`controller/store`), in the layout of the
  auditor bundle; witnesses outside the operator cosign the checkpoints (SPEC-formats 11), so a rewrite by whoever
  holds the controller is detectable by anyone with `jumpcheck-verify` or the independent verifier, without keys.
- Health: heartbeats, counters and alerting already go to the controller (ADR-0014); the SIEM export leaves from it
  (L6, Q3, phase 4).

What is missing: an archive (a second, independent copy), a defined restore path for the controller, and the
rule for what may share the controller's host.

## Decision (proposed)
1. **The controller is the one central place** for evidence, fleet management and health of a fleet: logs,
   checkpoints and cosignatures, epoch key files (wrapped), heartbeats and metrics. Nothing else collects evidence.
2. **Write-once archive.** The controller's fleet directory is copied, file by file, to storage that refuses
   overwrite and early deletion for the retention period (for example an object store with object lock in
   compliance mode, or a WORM volume). Because each file is written once and the logs verify themselves, the copy
   is append-only by construction: a new file is copied, an existing one never again. A periodic check runs
   `jumpcheck-verify` (or the independent verifier) on the archive alone, without keys, and alerts on any failure.
   The archive sits in another failure domain and under other credentials than the controller.
   Not copied: `seen/<node>.json`, a node's last accepted heartbeat state, the one file the controller replaces
   (operator 2026-12-15). It is state, not evidence. A standby restored from the archive starts without it; a node
   restored to an older copy is then still caught by its log, which forks below the size the archive holds (box
   day 1, S5).
3. **High availability without replication.** One active controller per fleet. Its loss stops neither access nor
   evidence: nodes decide alone from signed data (bundles valid 7 days, ADR-0013) and spool evidence. Recovery is a
   cold standby restored from the archive; nodes then upload from the standby's sizes. Two active controllers
   appending one ctl log would need shared state and a consensus protocol in the trust base, which ADR-0013 refuses.
4. **What may share the controller's host:** the fleet manager functions, observability (metrics, dashboards,
   alerting) and the SIEM export. **What may not:** the audit key and the opener (who reads records, ADR-0019),
   the witnesses (outside the operator by definition), the release and bundle signer (offline, ADR-0008), the
   issuers' CA keys and the break-glass CA. Holding any of these beside the store lets one party both read and
   rewrite, or forge what the store would accept; that is exactly what the evidence claims cannot happen.
5. **Retention and erasure** stay per checkpoint epoch (ADR-0009): erasing an epoch destroys its key files (in the
   controller and, at the end of the lock period, in the archive); leaves and proofs remain and keep verifying (D1).
   The archive's lock period is the fleet's retention period, set per fleet and stated in its data-protection
   template.

## Consequences
- New work: an archive copier (new files only, verify-after-copy, counted lag), the keyless archive check, a restore
  procedure and its drill (phase 4 already names the controller restore drill), and the host rule in the
  deployment guide.
- An operator running everything on one box can still do so in a lab; the verdict then states that witnesses,
  opener and controller share a host, and the evidence carries no claim against that host's holder.
- A controller lost between the last archive copy and the failure loses nothing that the nodes still spool; the
  archive lag must stay below the spool window, and an alert fires before it does.
- Erasure and write-once storage pull against each other: the lock period bounds how early an epoch's key file can
  be removed from the archive. Stated, not hidden.

## Open points
- A1: archive target for the reference deployment (an object store with object lock, a WORM volume, or the
  customer's own store).
- A2: archive lag ceiling (proposed: 1 h, well inside the 72 h spool).
- A3: whether the opener's own state (reads, releases) is archived the same way, in the customer's domain.

## Cases (proposed)
- AR1: the archive copy alone verifies with `jumpcheck-verify` and the independent verifier, without keys.
- AR2: an attempt to overwrite or delete an archived file within the lock period is refused by the storage.
- AR3: a controller restored from the archive accepts the nodes' resumed uploads with no gap and no duplicate.
- AR4: the archive check alerts within one cycle on a missing or altered file.

## Changelog
- 2026-12-15: the archive leaves out `seen/` (heartbeat state, replaceable since 2026-12-15).
- 2026-12-14: proposed (operator's question of the same day).
