# ADR-0003: NetBird as a complement, never inside the node
Status: accepted (operator, 2026-12-05). Date: 2026-12-05.

## Decision
The node is mesh-agnostic: it binds an interface (Z5); NetBird or any other mesh runs beside it as a separate process.
An embedded mesh peer is allowed only in the optional client `jumpcheck-connect`, built on NetBird's BSD-3 embed
package; a build without it stays supported. Survivability never depends on the mesh's management server.

## Why
Dependency budget and trust base of the node; the embed package is pre-v1; NetBird management outages degrade new
connections (2026-04-20 incident).
