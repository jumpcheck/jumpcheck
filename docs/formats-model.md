# Formats model: how the signed objects fit together

A reading guide to `SPEC-formats.md` (draft 4). The spec is normative; this page is not. It answers three questions
the spec answers only section by section: which object vouches for which, what a node holds, and in what order it
checks an incoming connection.

## 1. Trust chain

Every arrow reads "is signed by keys pinned in". Trust starts at one place per fleet: the genesis manifest, pinned by
its fleet id and genesis digest at enrolment.

```mermaid
flowchart TD
  P["Pin at enrolment<br/>fleet id + genesis digest"] --> M["Manifest (4.1)<br/>roots k-of-n, roles, issuers,<br/>approvers, log keys, witnesses"]
  M -->|root k-of-n signs the next serial| M
  M -->|topology role| T["Topology (4.2)<br/>groups, members, listen,<br/>egress, host and log keys"]
  M -->|bundle role, or the node's agent| B["Bundle (5)<br/>wrapper + policy bytes:<br/>rules, deny, limits"]
  M -->|federation role| A["Acceptance (7)<br/>which users of a peer fleet,<br/>where, how long"]
  M -->|enrolment role, k-of-n| H["Holder (18)<br/>this key belongs to<br/>this person"]
  A -->|peer_enrolment| H
  B -->|carries| A
  B -->|carries| H
  M -->|approvers in the bundle's approver_set| S["Ticket segment (6)<br/>one person, one path,<br/>one target, one window"]
  A -->|peer_approvers, with a template| S
  M -->|issuer CA| C["User certificate (13)<br/>one principal, short-lived"]
  A -->|peer_cas| C
  C -->|ticket-v1 extension| K["Ticket container (6)<br/>1 or 2 segments + route"]
  K --> S
```

What the chain buys:
- **No single key opens a path.** A connection needs a certificate (issuer), a ticket signed by approvers (asset
  owner), a holder registration (enrolment quorum) and a policy (bundle key) that contains the rule. These are
  different roles in the manifest, and one raw key may sit in only one slot (SF-31).
- **The issuer cannot mint access.** It certifies a key; it cannot approve a ticket or register a holder. The one
  exception is break-glass (section 13): an issuer-signed certificate with the break-glass extension opens only the
  bundle's break-glass rules, only after the bundle expired, for `max_after_s`, on one node, once.
- **A compromised bundle key can shrink access, not grow it.** Approver keys and holder registrations come from the
  root-signed manifest and the enrolment quorum, not from the bundle (OD-1, OD-2).
- **Federation is per fleet.** Fleet B trusts fleet A's users only through B's own acceptance, signed by B's
  federation key; A's keys never enter B's manifest (OD-7).

## 2. What a node holds

| State | Comes from | Persisted high-water |
|---|---|---|
| Manifest chain | genesis pin, then each serial signed by the previous root set | manifest serial |
| Topology | signed by the manifest's topology role | topology serial |
| Bundle (own node only) | signed by the bundle role or the node's agent | bundle serial |
| Acceptances in force | inside the bundle, each signed by the federation role | per (fleet, peer): serial and digest |
| Holders | inside the bundle, each signed by an enrolment quorum | none (window only) |
| Time floor | `max(F, bundle issued, last synced clock)` | the floor |
| Seen session ids | authentications | per node |

Rollback protection lives in the high-water column: an older manifest, topology, bundle or acceptance serial is
refused even when correctly signed.

## 3. One connection, in order

```mermaid
sequenceDiagram
  participant U as Person (SSH client)
  participant N as Node (group G)
  participant D as Next hop or target
  U->>N: certificate (with ticket) + publickey signature
  Note over N: 13.1 certificate: size, type string, strict parse,<br/>CA known, CA signature, user signature,<br/>serial, principal, validity, options, deny
  Note over N: 6.1 ticket: own segment, chain and route,<br/>certificate relation, principal, holder,<br/>position, rule, approvals, predecessor, deny
  N-->>U: authenticated (or generic SSH failure)
  U->>N: open host:port
  Note over N: 6.1 step 13: the literal is a pinned listen<br/>of the next group, a peer_entry, or to.target;<br/>bundle time policy (stale, unsynced, floor)
  N->>D: TCP forward (no session content)
  Note over N: audit leaf, Merkle log, witnesses (10, 11)
```

Two properties of the order matter for security:
- **No JSON before signatures.** Nothing inside a certificate is parsed as JSON until the CA signature and the user's
  signature have verified (13.1 step 9).
- **A node never parses another fleet's segment.** It hashes the bytes of the other segment for the chain; only its
  own fleet's segment is decoded (6.1 step 3).

Every refusal has exactly one reason code from the registry (section 16), so two implementations either agree on
the code or one of them is wrong. That is what the vectors enforce.

## 4. Canonical bytes

All signed objects are JCS-S (section 1.1): one byte sequence per value, checked by a single-pass acceptor that never
re-serialises. Signatures are SSHSIG (Ed25519 or sk-Ed25519, SHA-512) inside a small envelope, so `ssh-keygen -Y
verify` can check any object without Jumpcheck code. Ed25519 edge cases (small-order points, non-canonical
encodings, S at or above L) are fixed by section 3.1 and each has a vector.

## 5. Where the vectors stand

`spec/vectors/` is generated by `cmd/vecgen` from `internal/vecgen`, deterministic and checked byte for byte in
`go test`. Per-object counts and what is not generated yet are in `spec/vectors/COVERAGE.md`; the readings the
generator chose where the spec was ambiguous, and the operator's decisions on them, are in
`docs/decisions/2026-12-06-vector-questions.md`. The Go library in `formats/` is judged against the vectors it can
read today (`go run ./cmd/vecharness`).
