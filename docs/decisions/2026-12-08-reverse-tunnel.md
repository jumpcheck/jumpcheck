# Decision: reverse tunnels and predecessor by key (R-D1 to R-D12)
Status: decided (operator, 2026-12-08). R-D1 and R-D2 by the operator; R-D3 to R-D12 defaulted by precedent or as
cheap and inward-facing, stated as such in the loop. IDs appear below without the hyphen (RD1 = R-D1).
Paper: an internal proposal (RT-1 to RT-24).

## What follows from it
- v1 ships no tunnel: a tunnel-only site uses a customer mesh, documented. `jumpcheck-link` (site dials a pinned
  upstream group, own `link_key`) is built after v1.
- The predecessor is proven by a signed hop statement (`jumpcheck-hop-v1`), checked at step 11 in addition to the
  address on direct hops; this also closes N13. A two-day lab spike of the statement comes before the draft 7 freeze.
- Draft 7 freezes `via` with `front` and `tunnel`, topology `upstream`, `link_key`, `link`, policy `pred_auth`, the
  new step 11 text, `auth_ok` `hop` and `pred_node`, and renames `island.via` to `island.preds`.
- The node's SSH listener keeps H14 (`SSH-2.0-` first); the pre-banner statement exists only on the link listener.

Source: the decision table of an internal proposal (2026-12-08).

| # | Decision | Outcome | Status |
|---|---|---|---|
| RD1 | Transport: A (site dials a pinned upstream), B (through the front), or C (mesh only)? | A: site dials a pinned upstream group, after v1; mesh documented until then; B only as a 443 TCP-mode wrap | resolved |
| RD2 | Predecessor by key: signed hop statement (K2) or hop-to-hop SSH (K1)? | K2: signed hop statement jumpcheck-hop-v1, checked at step 11 | resolved |
| RD3 | Where does the tunnel end: a separate `jumpcheck-link` with its own `link_key` (A2), or the node with host keys both ways (A1)? | A2: separate jumpcheck-link with its own link_key | resolved |
| RD4 | Under `pred_auth` `key`, does the address check stay for direct hops? | Yes: under pred_auth key the address check stays for direct hops; statement adds to it, same member | resolved |
| RD5 | Freeze these members now without having built them, or run a short lab spike of the statement first? | Two-day lab spike of the hop statement on direct hops before the draft 7 freeze | resolved |
| RD6 | Must a tunnel-only site with island rules have two upstream groups? | One or two upstream groups allowed; compiler warning and survival report when one | resolved |
| RD7 | Break-glass for tunnel-only sites: site LAN only? | Break-glass for tunnel-only sites: site LAN only in v1 | resolved |
| RD8 | Reserve `peer_exit_keys` in the acceptance now, so a fleet border can be by key later? | Reserve optional peer_exit_keys in the acceptance; absent is draft 6 behaviour | resolved |
| RD9 | Rename `island.via` (pass 2) to `island.preds`? | Rename island.via to island.preds before the freeze | resolved |
| RD10 | Verify the statement before the SSH banner on tunnel arrivals (RT-17)? | Yes, verify the statement before the SSH banner, on the link listener only (node SSH listener keeps H14) | resolved |
| RD11 | Does a statement cover only the previous hop, or the whole chain so far? | Previous hop only; the verifier joins the chain | resolved |
| RD12 | May the tunnel also leave the site through a 443-only proxy (TLS-wrapped, shape C) in its first build? | Yes, TLS wrap through a 443-only proxy in the first build, no WebSocket | resolved |

### RD1: Transport: A (site dials a pinned upstream), B (through the front), or C (mesh only)?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: A, with C documented as the answer until A exists. B only as composition (the tunnel may pass a TCP-mode proxy on 443).; counter: C costs no code and customers already run a mesh. A is a new long-lived network role in a product whose first ADR says small, and every tunnel product has a history of exactly the failures in section 2.
- Considered options: Transport: A (site dials a pinned upstream), B (through the front), / C (mesh only)?
- Decision outcome: "A: site dials a pinned upstream group, after v1; mesh documented until then; B only as a 443 TCP-mode wrap", because Operator 2026-12-08.

### RD2: Predecessor by key: signed hop statement (K2) or hop-to-hop SSH (K1)?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: K2. Transport-independent, closes N13 on direct hops too, self-proving leaf, no second encryption.; counter: N13's own note asked for mutual SSH. K1 needs no new signed object, no pre-banner exchange and no new signing operation in the monitor, and it hides hop metadata on the wire, which K2 does not.
- Considered options: Predecessor by key: signed hop statement (K2) / hop-to-hop SSH (K1)?
- Decision outcome: "K2: signed hop statement jumpcheck-hop-v1, checked at step 11", because Operator 2026-12-08.

### RD3: Where does the tunnel end: a separate `jumpcheck-link` with its own `link_key` (A2), or the node with host keys both ways (A1)?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: A2, by the precedent of I-D10 and ADR-0001 amendment 1: no second authentication path and no SSH client role in the process that holds the host key.; counter: A fourth program on the host, one more key per node to enrol, rotate and lose, and one more local socket protocol. A1 is one key and one binary, and the brief assumed it.
- Considered options: Where does the tunnel end: a separate `jumpcheck-link` with its own `link_key` (A2), / the node with host keys both ways (A1)?
- Decision outcome: "A2: separate jumpcheck-link with its own link_key", because Defaulted by precedent I-D10 and ADR-0001 amendment 1.

### RD4: Under `pred_auth` `key`, does the address check stay for direct hops?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: Yes: the statement adds to the address and must come from the same member. Approvals and checks are never relaxed (D4 precedent).; counter: It keeps the NAT trouble (`-egress-bind`) for a check that adds little once a key is verified, and it leaves two rules for one fact.
- Decision outcome: "Yes: under pred_auth key the address check stays for direct hops; statement adds to it, same member", because Defaulted: secure by default, defence in depth.
- Unblocked: RD5, RD6

### RD5: Freeze these members now without having built them, or run a short lab spike of the statement first?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: A two-day spike of the statement on direct hops before the freeze, lab only, no tunnel. N15 was found only by running code.; counter: It delays the freeze again for a feature outside v1; the members are few and the extension rule (`crit`) covers later additions, except the enum.
- Considered options: Freeze these members now without having built them, / run a short lab spike / the statement first?
- Decision outcome: "Two-day lab spike of the hop statement on direct hops before the draft 7 freeze", because Defaulted: inward, cheap; the pre-banner line needs a lab test.
- Unblocked: RD12, RD8

### RD6: Must a tunnel-only site with island rules have two upstream groups?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: Allow one or two; warn at compile time and print it in the survival report; do not refuse. The format cannot verify failure domains anyway.; counter: A warning is ignored; the fleet is then described as island-capable and is not, which is the worst outcome for an evidence product. Refusing is honest.
- Decision outcome: "One or two upstream groups allowed; compiler warning and survival report when one", because Defaulted: reversible, mirrors I-D5 warning style.
- Unblocked: RD10, RD7

### RD7: Break-glass for tunnel-only sites: site LAN only?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: Yes in v1. The remote bad-day path is the island path through an edge.; counter: A one-person site at 03:00 with the issuer down and nobody on site has no remote path at all; some customers will read that as a regression against a port forward.
- Decision outcome: "Break-glass for tunnel-only sites: site LAN only in v1", because Defaulted: P3-D1 keeps break-glass narrow; can widen later.

### RD8: Reserve `peer_exit_keys` in the acceptance now, so a fleet border can be by key later?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: Yes, optional, absent means draft 6 behaviour. Acceptances are long-lived two-party objects; adding the member later needs both parties again.; counter: It couples the acceptance to the peer's node keys: every exit-node key change at the peer needs a new acceptance. Addresses change less often.
- Decision outcome: "Reserve optional peer_exit_keys in the acceptance; absent is draft 6 behaviour", because Defaulted: optional member, no cost.

### RD9: Rename `island.via` (pass 2) to `island.preds`?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: Yes, before the freeze.; counter: It touches text decided this morning (P2, P3) and three places in the island proposal for a cosmetic gain.
- Decision outcome: "Rename island.via to island.preds before the freeze", because Defaulted: naming, inward, avoids the via clash.

### RD10: Verify the statement before the SSH banner on tunnel arrivals (RT-17)?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: Yes. It is the property that lets us say "reachable only by pinned upstream nodes, by key".; counter: It is signature verification before user authentication in the node, which N14 measured as a cost; and it makes the tunnel path behave differently from the direct path.
- Decision outcome: "Yes, verify the statement before the SSH banner, on the link listener only (node SSH listener keeps H14)", because Defaulted: consistent with H14.

### RD11: Does a statement cover only the previous hop, or the whole chain so far?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: Previous hop only; the verifier joins the chain afterwards.; counter: A compromised middle hop can hide that an earlier hop was skipped until someone audits; a chained statement would let the last node refuse at once, at about 150 bytes and one verification per hop.
- Considered options: Does a statement cover only the previous hop, / the whole chain so far?
- Decision outcome: "Previous hop only; the verifier joins the chain", because Defaulted: technical; chain is already joined by the verifier.

### RD12: May the tunnel also leave the site through a 443-only proxy (TLS-wrapped, shape C) in its first build?

- Status: resolved (2026-12-08 12:55)
- Context: recommendation: Yes, TLS wrap only, no WebSocket. OT outbound rules are often 443 through a proxy, and without it the feature misses its own audience.; counter: One more transport in the matrix before the plain one has field experience.
- Decision outcome: "Yes, TLS wrap through a 443-only proxy in the first build, no WebSocket", because Defaulted by precedent H-D2 (TLS first).


## Changelog
- 2026-12-08: decided by the operator.
