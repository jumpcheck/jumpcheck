# ADR-0006: Evidence format: per-node Merkle log, C2SP checkpoints, outside witnesses
Status: proposed. Date: 2026-12-05. Red team round 4: C4.

## Decision
Each node keeps an RFC 6962 Merkle log from day one, with C2SP signed-note checkpoints. An `auth_ok` leaf stores the
session id, the host key's signature over the exchange, the user's publickey-auth signature, and the certificate with
its ticket: proof that the key holder presented that ticket to that node. Witnesses are parties other than the
operator: the customer, the federation peer (mutual), optionally a public witness network; daily checkpoints get a
qualified timestamp (RFC 3161). `jumpcheck-verify` verifies an export standalone, and a documented procedure works with
stock tools. Retention by checkpoint epoch (ADR-0009). Stated limit: the log proves authentication and the ticket, not
the bytes that crossed. In a ReliKey deployment, node checkpoints may use the same witness as KeyClerk's revision heads. Cases: V1-V4, O3, D1.
