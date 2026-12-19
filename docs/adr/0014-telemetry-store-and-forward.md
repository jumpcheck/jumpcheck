# ADR-0014: Telemetry as three streams with store-and-forward
Status: accepted (operator, 2026-12-05). Date: 2026-12-05.

## Decision
- **Three streams, each with its own priority and drop rule**:
  1. Evidence (the Merkle audit log, ADR-0006): never dropped; when its reserved space is exhausted the node refuses
     new opens (O1).
  2. Metrics (counters, timings, health): aggregated; dropped before evidence, with a counted gap.
  3. Debug: local, short retention; dropped first, with a counted gap; never contains tickets, certificates, keys or
     tokens.
- **Store and forward**: a local spool sized for the declared outage window (default 72 h at the measured peak rate).
  After reconnect the node ships evidence from the last cosigned index; the append-only log makes resume idempotent
  (no gaps, no duplicates). Shipping stays outbound only, over the sync channel.
- **Confidentiality**: evidence leaves are encrypted at rest and in transit to the fleet's audit key; leaf hashes and
  checkpoints commit to the encrypted leaves, so inclusion and consistency verify without decryption, and the fleet
  decrypts content for its own audits and exports.
- **Injection-safe encoding**: user-controlled fields (principal, target, banner, client version) are length-bounded
  and canonically encoded; no free-text concatenation into log lines.
- **SIEM export** from the controller only, in OCSF or syslog (RFC 5424) over TLS; the node never sends to a SIEM.
- **Alerting** at the controller: chain gap or inconsistency, `feed_stale`, rollback or lower boot count, break-glass
  use, auth-failure spikes, time unauthenticated; each within one sync after reconnect.
- **Flash wear**: batched writes; daily write volume measured and bounded against the board's endurance.

Cases: L1-L8.
