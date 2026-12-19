# ADR-0008: No self-update in v1; offline-rooted release keys; a single-maintainer key ceremony
Status: proposed. Date: 2026-12-05. Red team round 4: H8.

## Decision
v1 ships as OS packages or an image, signed with release keys rooted offline; the bundle names a minimum version. No
A/B self-update in the node (it would break "inputs are flags, host key, bundles" and the sandbox). The fleet root and
release root are held on two hardware keys in two places with a documented escrow and succession procedure, since the
project has one maintainer. Cases: U1-U2.

## Amendment 1 (operator, 2026-12-08, D1 and D8)
The node never installs binaries: OS packages, or a separate root-owned updater unit without network that verifies
the signed release manifest (R3). A release that contains the gate and the keep keeps one release signature (`k` = 1)
with build guards: fixed-shape keep records, reproducible builds, and the gate and keep digests in every heartbeat
with an alert on mismatch (R21). Policy may raise the release threshold to 2 once there is a second maintainer.
