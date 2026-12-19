# ADR-0001: Scope of Jumpcheck v1
Status: accepted (operator, 2026-12-05). Date: 2026-12-05.

## Decision
Jumpcheck v1 is a jump-only SSH node fleet: user certificates from a fleet issuer, signed bundles pulled by nodes,
mandatory route tickets for every path, federation acceptances between separately rooted fleets, a hash-chained audit
with cosigned checkpoints, pull-only sync. TCP forwarding only.

Not in v1, and never in the node: NAC (RADIUS, TACACS+), the MCP gate, gate nodes holding target credentials, a
browser gateway, UDP, HTTP listeners. Each of those is a separate product or role with its own keys and host.

## Why
Small and secure is the product. Three red teams (2026-12-05) found the main risk is scope creep and one shared key
across roles. See `docs/research-five-properties.md`.

## Amendment 1 (operator, 2026-12-08, D1)
The node process stays as decided: no termination, no target credentials, no HTTP listener. A last-mile gate and a
key keeper may run beside it on the same host, each as its own program and OS user with its own keys, without
network (the node dials the target and passes the connected socket), reached only over local sockets that check the
peer's user, and managed only through the node. "Separate product or role with its own keys and host" becomes "its
own keys and process" for these two. Record: `docs/decisions/2026-12-08-gate-multipath-local-approval.md`.

## Amendment 2 (operator, 2026-12-08, H-D1 to H-D10)
The node still has no HTTP listener. It may have a separate front listener that accepts strict PROXY protocol v2
only from pinned front addresses (local node configuration) or a unix socket with a peer user check; the claimed
address carries no authority. HTTPS on 443 is provided by a standard TCP-mode proxy, later by a separate WebSocket
front program that makes no decisions and holds no keys. Record: `docs/decisions/2026-12-08-island-termination-front.md`.
