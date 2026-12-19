# ADR-0015: Data surfaces: one event model, read tiers, exports, signals, MCP and reports
Status: proposed, trimmed 2026-12-06 (v1 carries only what the core claim needs). Date: 2026-12-06.
Builds on ADR-0006 (evidence), ADR-0009 (data protection), ADR-0012 (identity), ADR-0014 (telemetry).

## Decision

1. **One event model.** The controller derives every outward record from the evidence log, shaped as OCSF 1.10
   (Authentication 3002, Authorize Session 3003, SSH Activity 4007, Tunnel Activity 4014, Detection Finding) plus a
   `jumpcheck` extension: leaf index, checkpoint reference, ticket id hash, bundle digest, fleet id. The log stays the
   only integrity source; each export record can be checked against it with `jumpcheck-verify`.
2. **The node stays silent.** Nodes ship evidence and metrics over the sync channel only (ADR-0014). No SIEM client,
   MCP server, SSF endpoint or report generator ever runs on a node.
3. **Read tiers**, enforced by the controller for every surface (API, export, report, MCP):
   - T0 public proofs: checkpoints, inclusion and consistency proofs. Verifiable by anyone holding the fleet's
     public keys.
   - T1 metadata, pseudonymous: per-reader salted pseudonyms for principals, target, time, ticket reference, outcome.
   - T2 identified metadata: re-identification needs a stated reason, is limited in time and is itself an evidence
     leaf; a reader cannot re-identify records about themselves without a second approver.
   - T3 content: none in v1 (no session content is recorded). If recording is ever added, replay is four-eyes, the
     subject is excluded as approver, and it is never reachable through MCP.
   Every read above T0 is written to the evidence log within one sync ("access to the access log").
4. **Exports from the controller**: v1 has one transport, RFC 5424 over TLS (RFC 5425) carrying OCSF JSON, and a
   pull API returning JSON Lines with the leaf index as cursor. An export outage buffers at the controller and resumes
   by leaf index. After v1: OTLP logs (mTLS) with collector recipes for Splunk HEC, Sentinel DCR, Google SecOps,
   Elastic and Wazuh, as configuration, not product code.
5. **Identity visibility: feed, don't become.** A JSON Lines effective-access export, one record per grant: principal
   (issuer, subject), holder key fingerprint, target and account, path (hop groups), approver and approval reference,
   ticket id, validity, standing or time-bound, last used, use count, evidence reference. Metrics: share of standing
   grants, ticket TTL median and p95, grants unused for N days, principals reaching more than N targets, break-glass
   and self-approval counts, orphans (principals no longer at the IdP, by a read-only Keycloak join). A read-only
   NetBird audit-API join adds peer and route changes (works on the open-source edition). Adapters to Veza OAA and an
   AuthZEN search endpoint come after v1.
6. **Identity threat detections** at the controller, each an OCSF Detection Finding with evidence references. v1 has
   the detections only holder-bound tickets make possible: ticket use from a non-holder key, use outside window or
   target set, use of a ticket after a deny (`ticket_after_deny`, SPEC-formats 6.5), self-approval,
   break-glass. After v1: behavioural ones (first-seen target, approval and denial bursts,
   off-hours outliers), which every PAM product has.
7. **Shared signals (after v1).** The controller receives SSF/CAEP (session-revoked, credential-change,
   device-compliance-change): a mapped subject's sessions end via push, and a signed revocation lands in the next
   bundle. It transmits session-established and session-revoked. SET signature, issuer, audience and `jti` replay are
   checked; subject mapping is explicit configuration, never guessed.
8. **MCP (after v1)**: a separate, read-only resource server over the controller API, T0 and T1 only. It follows the
   current MCP authorization rules (OAuth 2.1 resource server, own audience, no token passthrough, its own service
   identity toward the controller); a static, signed tool list (verify inclusion and consistency, ticket summary,
   access grants, node status, metadata query, control evidence); page caps and rate limits; free text returned only
   as escaped structured values marked untrusted; every call an evidence leaf. Never: content, keys, tokens, issue,
   revoke or any write, raw export, T2 without step-up and a human. This is a reporting surface, distinct from the MCP
   gate ADR-0001 rejected.
9. **Reports.** v1: an auditor bundle (checkpoints, proofs, access inventory, ticket ledger, verification procedure)
   that verifies offline with `jumpcheck-verify` and standard tools (`ssh-keygen -Y verify`, `sha256sum`), plus a
   human-readable rendering of the same bundle. After v1: OSCAL 1.2.x assessment results whose observations link proof
   hashes. Control mappings (IEC 62443-3-3 SR 2.8-2.12 and 6.1, NIS2 Art. 21, DORA) are published only after checking
   the standard texts.

## Consequences
- The core claim gets an operational form: a SIEM row, an identity-graph grant and an MCP answer can each be proven
  against the log.
- Scope stays bounded (trim 2026-12-06): v1 adds what carries the core claim and nothing else: the event model,
  verifiable exports (Q1), the auditor bundle (Q2), read tiers with reads logged (Q4, Q5), the effective-access export
  (Q6), binding detections (Q7), one syslog transport (Q3) and injection safety (Q8). OTLP and collector recipes,
  behavioural detections, SSF, MCP, OAA, AuthZEN and OSCAL are on the cut list (Q9-Q15). Rule: a data feature enters
  v1 only if it depends on signed, holder-bound tickets or the verifiable log; the rest waits.
- The read tiers need the ADR-0009 agreement template and deployment-guide text on employee monitoring (DPIA,
  works councils).

Cases: Q1-Q15.
