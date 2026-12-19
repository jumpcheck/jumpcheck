# Security model: what it covers and which cases guard it

This is the public summary of Jumpcheck's threat model. It names what must stay safe, who might attack it, the
boundaries between them, and for each the control and the test cases (`docs/acceptance-criteria.md`,
`data/cases.toml`) that show it holds. The full model, the review reports and the accepted residual risks are kept
with the maintainer; `SECURITY.md` says how to report a weakness.

## What must stay safe
| Asset | Why it matters |
|---|---|
| Fleet root key | signs which keys are current |
| Bundle, ticket and federation signing keys | decide who reaches what |
| User certificate authority (issuer) | mints identities |
| Node host keys and node log keys | node identity, heartbeats, the node's log |
| Audit log and cosigned checkpoints | the evidence itself |
| Bundle serial high-water and time floor | protection against rollback and replay |
| Pinned egress | what a compromised node can reach |
| Approval records | who approved which path |
| The audit key | opens the sealed records of a fleet (held by the opener, the customer's by default) |

## Who might attack
- Anyone on the internet or mesh before authentication.
- An authenticated user trying to go beyond their rule (lateral movement, path composition).
- A compromised target host (hostile banners, reverse attacks on the client).
- A compromised node in the middle of a route.
- A compromised or coerced controller (split view, rollback, withholding).
- A compromised issuer (can mint users, cannot change policy).
- A federated partner fleet, curious or malicious.
- An insider with repository or CI access (supply chain).
- A local user on a shared client machine.
- Hostile input to the verifiers: auditor bundles and record lines are parsed as untrusted.

## Boundaries, controls and the cases that guard them
| Boundary | Threat | Control | Cases |
|---|---|---|---|
| Network to the node before authentication | resource exhaustion; parser bugs | limits before authentication, counted per source prefix; fuzzing of packets, certificates and tickets; a per-connection worker without keys | X3, X4, P3, P4 |
| Authenticated session to channel | permissions from the wrong credential; sessions outliving their certificate or policy | permissions only from the final authenticated certificate; expiry reaper; re-evaluation on every bundle load | Z1, Z2, Z3 |
| Path through several nodes | going further than the approval allows | route tickets bound to the path; successor checks; egress limited to ticketed successors | T1 to T7, H1 |
| Monitor to worker (on the node) | a compromised worker reaching keys, other sessions or unlisted targets | monitor and worker split with a sandbox per connection (namespaces, Landlock, seccomp); the worker never holds a signing key and cannot dial | P3, P5, P6, P7 |
| Node to controller | rollback, freeze, mix-and-match of bundles; split view | signed bundles over an untrusted transport; persisted high-water serial; outside witnesses for bundle serials and checkpoints | S1, O3, V3, H5, H7 |
| Clock | moving time to extend or replay | persisted time floor; refusal on regression; authenticated time source | S2, S6, S7, M5 |
| Audit | records dropped, truncated or flooded | no record, no access; reserved space; suppression counts; cosigned checkpoints; uploaded log with resume | O1 to O6, L1, L2 |
| Evidence readers | over-reading, re-identification | read tiers T0, T1, T2; every read above T0 recorded; re-identification needs a reason | V4, Q1; Q4 (phase 4, not built yet) |
| Verifiers | hostile auditor bundles | strict canonical parsing with size caps; fuzz target for the bundle verifier; an independent second verifier | V1, X3 |
| Release | malicious dependency or build | dependency budget with a reason per module; reproducible builds; SBOM, CBOM and AIBOM; signed tag | P1 |

## Stated limits
These are part of the design and are said wherever they matter:
- The evidence proves authentication, the approval and each forwarded connection; it does not show what was done
  inside a session.
- A filtered auditor bundle shows inclusion, not completeness: a withheld record cannot be told apart from someone
  else's.
- T1 records are pseudonymous towards one reader, not anonymous.
- The controller cannot open or forge records, but it can refuse service or withhold, inside the limits the witnesses
  and the persisted serials set.
- Whoever runs the opener holds the audit key and can open the fleet's sealed records; it cannot forge records or
  checkpoints, and by default it runs at the customer.
- Erasure by epoch does not reach a record key that already left in an auditor bundle or an identified export
  (`docs/data-protection/README.md`).
- Version 0.1.0 is a preview without an outside review (ADR-0020); one comes before the first supported release.

## Not in scope (v1)
Inspecting session content on nodes; UDP; network access control; an MCP gate; a browser gateway; nodes holding
target credentials.
