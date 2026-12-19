# Roadmap

The order of work. Once the public tracker has issues, every line links its issue and milestone; until then this page
follows the phases in `docs/acceptance-criteria.md`, whose case ids are given.

## Done
- Formats frozen for the preview (W1 to W3), with conformance vectors and an offline verifier.
- Node core (phase 2): monitor and worker split with a sandbox, tickets and paths, the sealed node log, flood and clock
  protections.
- Evidence slice (phase 3): adapters for OpenSSH, Warpgate and Teleport logs, witnesses, per-customer export with
  inclusion proofs, retention by checkpoint epoch.

## Next: 0.1.0 (preview)
1. A deterministic build with published hashes and bills of materials, and a signed tag.
2. This public repository, its security policy and the data-protection templates.

## Then: the first supported release
1. An outside security review.
2. A 72-hour soak on the release build, and reproducibility across two builders.
3. Signer, issuer, enrolment and updates (phase 4).

## Later
- Federation across fleets (phase 5).
- After v1: DNSSEC and SSHFP target checks, post-quantum TLS on the sync, a GUI wrapper and SOCKS, break-glass.
