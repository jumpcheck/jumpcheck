# Decision: three open items of the node red team (P2, N10, N7)
Status: decided (operator, 2026-12-07). Source: an internal review, open table.

## P2: PLC protocols get a read-only Modbus/TCP rule kind
Operator: "Read-only OK for plc".

- New rule `kind` `modbus` (SPEC-formats 5). A `modbus` rule has `scope: view` and the new `view_enforced` value
  `node`: the node itself enforces view. `node` is allowed only on `modbus` rules, and a `modbus` rule allows no
  other `scope` or `view_enforced` (writes through the node stay a later decision, with its own red team).
- The node reads the client-to-target byte stream as Modbus/TCP frames (MBAP header: protocol id 0, length 6, that
  is the unit id and a five-byte read request) and passes only the read function codes 1, 2, 3 and 4 (coils,
  discrete inputs, holding registers, input registers), with quantities inside the protocol's limits (1 to 2000 for
  1 and 2, 1 to 125 for 3 and 4). Any other function code, or a frame that breaks the header rules, closes the channel before the frame
  reaches the target, with `close` reason `view_violation`. Target-to-client bytes pass unchanged.
- Why: Modbus has no authentication of its own, so a raw TCP rule would pass writes (IEC 62443-3-3 SR 2.1). OT
  remote-access products with protocol awareness filter function codes at this point.
- Not covered: S7, EtherNet/IP, DNP3 and other PLC protocols (no rule kind; refused by the compiler as before).
- Consequence 1, found while building (2026-12-07): SPEC-formats 6.1 step 9 required the ticket's `scope` to equal
  the rule's at every position, hops included, so a view ticket could not cross a control `hop` rule. Reading chosen:
  a `hop` or `exit` rule with scope `control` also carries a `view` ticket (it grants transit only); a `view` hop rule
  carries view tickets only; the final rule still needs the same scope. The alternative, separate view hop rules
  matched by scope, doubles the hop rules for every principal with both kinds of ticket. Confirmed by the operator
  2026-12-08 ("It's OK as built"); vectors `scope-view-through-control-hop`, `scope-view-through-view-hop`, `scope-control-through-view-hop`.

## N10: `host_sig` proves the node admitted the login
Operator: "N10 add".

- `host_sig` becomes an SSHSIG by the node's host key, namespace `jumpcheck-auth-ok-v1`, hash `sha512`, over the
  JCS-S encoding of the `auth_ok` record with the `host_sig` member left out. Limit: 256 bytes.
- Before, `host_sig` was the host key's signature over the session id. Ed25519 is deterministic, so that was
  exactly the signature every connecting client already received in the key exchange, refused clients included:
  it proved the node held the session, not that it admitted the login.
- Now the signature covers the whole record: session id, certificate, user signature, predecessor, source and time.
  A signed `auth_ok` exists only for an admitted login. V2 checks it, then still re-runs the authentication on the
  record's own data.

## N7: break-glass is finished, not cut
Operator: "N7 finish".

- `Open` admits a break-glass session to the target of the rule the certificate names (a rule in
  `break_glass.rules` of this node's policy), only while the break-glass window holds (`not_after` + skew to
  `not_after` + `max_after_s`). A `hop` or `exit` rule is `break_glass_scope`: break-glass is one node only.
  `bundle_stale` does not apply to it, because break-glass is the stale case.
- A break-glass session ends at the end of its window, or at the certificate's `valid_before` if that comes first.
- The node writes the `break_glass` record (SPEC-formats 10.3) at the login.
- The node keeps its state across restarts: spent break-glass nonces (until the certificate that spent each one has
  expired) and the time floor are in a state file written atomically (temp file, fsync, rename) before the login is
  admitted. A restart can no longer reuse a nonce or roll the floor back.
- Session ids are kept per connection only; a session id is a key-exchange hash and cannot repeat in practice.

## Changelog
- 2026-12-07: decided; built the same day (N10, N7, P2), P2 consequence 1 recorded.
- 2026-12-08: P2 consequence 1 (a control hop or exit rule carries a view ticket) confirmed by the operator.
