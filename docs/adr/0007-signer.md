# ADR-0007: The bundle signer runs outside CI and verifies signed commits
Status: proposed. Date: 2026-12-05. Red team round 4: C6.

## Decision
The signer is a separate small host with its key in hardware. It signs a policy change only from a commit signed by a
maintainer key listed in the fleet manifest, never from an automation or CI token. A routine re-sign extends validity
only, on an unchanged policy hash. The bundle window is configurable (7 days by default for small fleets) with a
`feed_stale` alarm, so a short absence does not fail every node closed. The controller's inbound parsers (enrolment,
heartbeats) are fuzzed. In a ReliKey deployment, the ReliKey agent's local signer takes this role for its node. Cases: C1-C4.
