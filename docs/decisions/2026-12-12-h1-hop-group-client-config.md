# Decision: the client configuration for hop groups, and failover (H1)
Status: decided (operator, 2026-12-12): D1 A, D2 A, D3 A, as recommended. Case: H1 (docs/acceptance-criteria.md): with one node of a hop group
killed, new opens succeed through a sibling within 10 s using the generated client configuration.

What exists: the signed topology (SPEC-formats 4.2) lists each group's members with their `listen` addresses (1 to
4) and the fingerprint of each member's host key. The first design said a generator writes `ProxyJump` chains so users run
plain OpenSSH. Nothing generates a configuration yet, and plain `ProxyJump` has no failover: it names one host.

## D1: which binary generates the configuration
- A. `jumpcheck-verify config` (recommended). The verifier already ships for Linux, Windows and macOS in v0.1.0
  (v0.1.0 scope, operator 2026-12-11: node, verifier, controller), and it already verifies the topology chain from an
  auditor bundle. No new binary.
- B. A separate `hop` client binary, as the first design named it: a fourth artefact in v0.1.0.
- C. The controller serves a generated file: no verification on the user's machine, and the controller becomes a
  source of configuration.

## D2: how a client fails over to a sibling
- A. A connect helper as `ProxyCommand` (recommended): `jumpcheck-verify connect <group>` dials the group's pinned
  `listen` addresses in a fixed order with a 3 s connect timeout each and splices the first that answers to stdin and
  stdout. Plain OpenSSH does the SSH; the helper only picks the TCP path. Works with the pinned IP addresses and
  needs no DNS. Within 10 s while a group has at most 3 dead members ahead of a live one.
- B. One DNS name per group with every member's address, `ConnectTimeout 3`: OpenSSH tries each address it gets
  from DNS. Pure OpenSSH, but each fleet must run DNS records that match the topology, and they are not signed.
- C. One host alias per member and the user picks another by hand: does not meet H1.

## D3: how the client knows the members' host keys
The topology pins fingerprints; OpenSSH's known_hosts needs the full public key.
- A. The generator collects the keys once (an SSH key exchange with each member, as `ssh-keyscan` does), keeps only
  keys whose fingerprint the verified topology pins, and writes them under the group's `HostKeyAlias`
  (recommended for v0.1.0: no format change, and a key the topology does not pin is never written).
- B. The topology carries each member's full host public key: one source, no network step, but a change to a format
  that W1 to W3 freeze, with new vectors.
- C. Host certificates under a fleet host CA and `@cert-authority` lines: a new key role and ceremony.

## Common to every option
The configuration is fixed strings built from validated ids and addresses only (CVE-2023-51385: no host name or user
text reaches a `ProxyCommand` or `%` token). The topology must verify (chain, threshold, window) before anything is
written. One `Host` block per group, one per node for direct use, and the `ProxyJump` chain of each route.
