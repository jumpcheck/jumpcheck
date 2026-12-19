# Multi-path tickets: red team before the decision (2026-12-08)

Status: red team done; decided 2026-12-08 as D9 of `docs/decisions/2026-12-08-gate-multipath-local-approval.md`.

## The proposal under review
Site survivability in a mesh (operator, 2026-12-08): a site must stay reachable when another node or the link to it
is down, with no node that counts as central. Proposed shape:

- A ticket carries a short set of alternative paths instead of one `path`, for example `[edge, site-b]` and
  `[site-b]`. The approvers sign the ticket once and so approve every listed path.
- Each node accepts the ticket when one listed path puts it at a valid position with a valid predecessor (6.1 steps
  9 to 11 for that path). A direct path is an entry like `[site-b]`, allowed only where the site rule's `pred` holds
  `client`.
- The client tries the paths in order and uses the first it can reach. Reachability is the client's routing choice,
  not a security decision: every path was approved before, and every node enforces its own rules.

Rejected before this red team: a site node that admits direct logins when "central is down". The node can see only
its own link, the originator's view is a claim by the party asking to bypass, and a mesh has no centre to watch.

## Prior art
- SCION (IETF drafts, draft-dekater-scion-dataplane): end hosts choose among authorized path segments; each hop field
  carries a MAC under an AS-local key, so an end host cannot craft, modify or splice hop fields. Its threat analysis
  names path splicing; our per-node predecessor check plays the role of the hop-field MAC (M4 below).
- Australian Signals Directorate, remote access to OT: at least two jumps, a DMZ jump host then an in-OT one, each in
  its own security domain. A direct path to the site gives that up for the tickets that use it (M6).
- CISA, internet exposure reduction for OT: route needed remote access through a managed gateway, never directly to a
  PLC, HMI or RTU. A direct path still ends at a node, never at the target.
- Our own: hop groups give survivability inside one hop (ADR-0013, up to 16 members); multi-path adds it across hops.

## Findings
| # | Attack or failure | Guard (for the decision) |
|---|---|---|
| M1 | Weakest-path downgrade: an attacker disrupts the strong paths (a DoS of one node, a cut link) so the client falls back to the weakest, usually the direct one | each path must be acceptable on its own, so the weakest path sets the level: that is stated to approvers (M2) and checked by each node's own rule (`k`, `min`, `pred`). The client records each fallback; the node records the path used (M8); a heartbeat counter of direct-path logins lets the operator alert on a sudden rise |
| M2 | Approver confusion: one signature covers N paths, and the approver does not notice that one of them is direct | at most 4 paths; the approval screen lists every path in full and labels a direct one as such; templates (6.3) produce path sets, so an approver rarely sees a hand-made one |
| M3 | Position ambiguity: a group appears in two paths at different positions, and the node must guess which; an attacker steers it to the position with the weaker predecessor rule | the client declares the path index in the SSH user name (`<name>+p<digit>`), which the user's publickey signature covers and `auth_ok.user_raw` records; the node checks that path only, and the keep and the verifier read the same index. No group twice within one path. (Superseded 2026-12-08, R39: the earlier guard refusing a group at two positions across paths ruled out every direct fallback, including this note's own example) |
| M4 | Path splicing: a prefix of one path joined to the suffix of another, giving a route nobody approved | each node checks the predecessor of the declared path, by address (T5), so a splice is refused wherever the previous element differs. Where two paths share a node at the same position, the splice is a route that is approved anyway. The verifier flags a session whose hops record different path indices |
| M5 | Cost: a login makes the node verify N paths | only the declared path is checked (M3); N is at most 4 |
| M6 | Exposure: a direct path means the site node accepts connections from client networks all the time, not only during an outage; T5 no longer protects those rules | stated as the price. Recommend direct entries only towards nodes on a mesh VPN or behind a source allow-list, and only for rules marked for it (`pred` holds `client`) |
| M7 | Reuse: a ticket is reusable inside its window (ADR-0005); more paths widen where it can be used | holder binding unchanged; a deny entry by ticket id ends every path at once |
| M8 | Hidden downgrades: without a record of the path used, an auditor cannot see that fallbacks happened | `auth_ok` gains the path index; the verifier report counts logins per path and per ticket |
| M9 | The approval path is not survivable: during a partition the client still needs a ticket, and approvers or the issuer may be unreachable | stated plainly: multi-path makes the data path survive, not the approval path. Tickets issued before an outage keep working inside their window; longer outages need break-glass (N7). A site that must survive days needs approvers that can reach the issuer over another route |
| M10 | Old nodes: a node that does not know `paths` must refuse, never fall back to reading `path` | the field is critical (`crit`, 1.4), so an old node refuses the ticket |
| M11 | Second round (R40 to R44): the index must be in signed data (R40, folded into M3); a direct path to a box that holds target secrets needs its own marker (R41); `paths` with two segments, route descriptors, templates and size caps (R42); the audit join is per ticket and path, and fallback alerts arrive only after reconnect (R43); a direct path may need fewer approvals than the long one (R44) | `paths` only when `segs` is 1 in v1; gate rules never direct unless rule and sealed entry both say so; the approval screen shows each path's effective `k`; the compiler warns `path_approvals_uneven` |

## Verdict
Proceed, with the guards above as requirements. No finding blocks the idea. The real costs are M6 (a standing direct
entry where one is allowed) and M9 (approvals do not survive a partition); both belong in the operator documentation,
not hidden in the format.

## Questions put to the operator (answered in D9)
1. Path index: declared by the client in the SSH user name (recommended, M3, R40), or inferred by the node from the
   source address?
2. Direct entries: allowed per rule through `pred` holding `client` (recommended), or never in a path set?
3. Maximum paths per ticket: 4 (recommended)?

## Changelog
- 2026-12-08: red team written; decision open.
- 2026-12-08: second round (R39 to R44): M3 corrected, M11 added.
