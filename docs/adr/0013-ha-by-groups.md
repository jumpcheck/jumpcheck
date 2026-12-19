# ADR-0013: High availability by groups, not by shared state
Status: accepted (operator, 2026-12-05). Date: 2026-12-05.

## Decision
- **Jump nodes**: each hop is a group of active nodes with no shared state (each keeps its own high-water and Merkle
  log). A ticket path names hop groups; the predecessor check accepts the previous group's pinned egress addresses.
  The client tools emit fallbacks across group members (OpenSSH `ProxyJump` does not fail over); a live session does
  not move to a sibling, the client reconnects.
- **Limits**: counted per node, so a group's effective limits are N times looser; stated, not hidden.
- **Single-use objects** (break-glass) bind to one named node, never to a group, since single use across a group would
  need shared state.
- **Issuer**: two or more issuers, each with its own user-CA key in its own hardware, all listed in the manifest; no key
  sharing; revoking one leaves the others valid.
- **Signer**: cold standby with the escrowed second hardware key (ADR-0008); bundles valid for 7 days make signer
  outages harmless for that long. The operator view rebuilds from git and heartbeats.
- **Witnesses**: several, k-of-n cosignatures.
- **Approvers**: already k-of-n. Keycloak and the mesh bring their own HA; the node depends on neither (I2).

## Why
Nodes decide alone from signed data, so availability comes from redundancy rather than replication; no consensus
protocol enters the trust base. HA must be in the formats before the freeze (phase 1b). Cases: H1-H6.
