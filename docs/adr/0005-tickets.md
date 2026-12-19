# ADR-0005: Route tickets are approver-signed, holder-bound and segmented
Status: proposed. Date: 2026-12-05. Red team round 4: C1, C2, C3.

## Decision
A ticket is `{v, ticket_id, holder_key_fp, principal, segments: [{fleet, path, sig}], not_after, approvals}`. Each
segment is approved by that fleet's approver types (own FIDO keys, KeyClerk proofs) and signed (FIDO-backed, listed in that fleet's bundle, k-of-n per rule), or, in a ReliKey deployment, by the ReliKey agent's local signer acting on KeyClerk approvals. The issuer embeds the ticket opaquely and can never create one; no online ticket key exists. Across fleets, B
signs B's segment, or pre-signs path templates in the acceptance. Node k admits a ticketed open only from node k-1's
pinned egress address; dialling is done by the monitor process. The path is fixed up to the target, not beyond it.
Cases: T1-T7, J2, F7.

## Consequences
An issuer compromise mints identities but no paths. Approvals become the scarce, hardware-held step. Ticket reuse
within validity remains (bounded by `not_after` and revocation by id).
