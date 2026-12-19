# ADR-0018: API resource model and versioning
Status: accepted (operator, 2026-12-06; R6 2026-12-07); R1, R3, R4 and R6 decided by the operator, R2 and R5 taken
as defaults. Partly built (`controller/apiserver`).
Builds on ADR-0010 (tenancy), ADR-0012 (identity), ADR-0015 (data surfaces), ADR-0017 (one API, untrusted
frontend), SPEC-formats 10.6 (read receipt) and the resource list of `docs/ux/operator-and-auditor-screens.md` 8.

## Context
ADR-0017 left the API's resource model and versioning policy open. The operator console is the first client that
needs most of it, and ADR-0017 point 1 makes every screen need an API feature first. Four constraints come from
decisions already taken:
- Signed objects must reach the client as their exact signed bytes, or the browser cannot verify them (ADR-0017
  point 2). The API never re-encodes a manifest, bundle, checkpoint, leaf or receipt into its own JSON shape.
- Every read above T0 follows the order of SPEC 10.6: query, request id, the reader's signed receipt, then the
  answer (receipt first since ADR-0019 OP0: nothing is opened before the receipt).
  The API has to carry that handshake for every T1 and T2 resource, not only for exports.
- One control plane hosts several independently rooted fleets (ADR-0010); nothing may let one fleet's token or key
  act on another.
- T1 is pseudonymous (ADR-0015). A T1 answer cannot carry leaf keys, because an opened leaf names the principal.

## Proposal
1. **Shape.** `https://<controller>/api/v1/fleets/{fleet}/...`, one OpenAPI 3.1 document in the repo
   (`api/openapi.json`; JSON is YAML 1.2, and the repository's gates parse it with standard libraries) as the
   source of truth; the server and the frontend's client are generated from it or checked against it in CI
   (`api/openapi_test.go` checks refs, tiers, scopes and reason codes).
   Every request carries a sender-constrained OAuth access token for that fleet (ADR-0012, R6); scopes as in
   ADR-0015 (`read:t0`, `read:t1`, `read:t2`, plus write scopes per object kind).
2. **Signed objects travel as bytes.** Fields holding a signed object (`envelope`, `leaf`, `checkpoint`, `receipt`)
   are base64 of the exact stored bytes. Anything else the API returns about them (an index, a serial, a node name)
   is a convenience the client must not trust; the client derives what it shows from the verified bytes.
3. **T0 resources** (token with `read:t0`, no receipt):
   - `GET logs`, `GET logs/{log}/checkpoints?from_size=` (cosigned notes), `GET logs/{log}/consistency?from=&to=`,
     `GET logs/{log}/leaves?from=&to=` (stored, encrypted leaves, never keys), `GET logs/{log}/inclusion?index=&size=`;
   - `GET manifests`, `GET topologies` (the chains, in serial order), `GET witnesses`.
   Pagination is by log index or serial: a page ends at a stated index and the next request starts there.
4. **The read handshake** (SPEC 10.6) for every resource above T0, shape per R2:
   `POST reads` with the query (resource, filters, logs, index range, tier, and for T2 the reason) returns `201` with
   a request: `request_id`, `query` (digest of the body as received), `expires` (300 s); nothing is opened.
   `POST reads/{id}/receipt` with the reader's envelope (carrying its per-read `answer_key`) returns the answer,
   sealed to that key, with the `ctl` index of the reader's `evidence_read` leaf (ADR-0019 OP0, OP2).
   `GET reads/{id}/evidence` returns that leaf, its leaf key and, once covered, the inclusion proof (My reads).
   A receipt that fails is answered with its reason code (`receipt_mismatch`, `expired`, ...) and no answer.
   SPEC-formats 16 keeps codes from SSH clients (SF-19); an API reader is an operator's tool, which is where
   codes go, and it gets them only for its own receipt.
5. **Resources behind the handshake** (from the design note, section 8): `accesses` (ticket uses grouped per
   ticket), `sessions` (open now), `requests` (pending and decided approvals), `bundles` (per node and serial),
   `heartbeats` (per node), `readers` (holders in force), `bundle-requests` (auditor bundle requests and stages) and
   the bundle download, which is itself a read with `surface` `export` and `result` = digest of the bundle's
   SHA256SUMS. The answer's form per tier is R1.
6. **Writes** carry signed objects where the formats define one (an approval segment, a holder enrolment, a
   bundle) and are logged; an operator action without a signature (a deny, a session close) is logged in `ctl` as an
   operator statement, which is how the console labels it. Writes are listed for completeness; the console's first
   build is read-only apart from bundle requests.
7. **Errors** are RFC 9457 problem details with the reason code, the plain sentence of the design note's copy table,
   the next step and who can take it (the house rule: a failure says why and what completes the intent).
8. **No push channel in v1.** The console polls (SQ2: every 5 minutes while visible); each poll above T0 is a read.

## Choices (decided 2026-12-06)
- **R1. What a T1 answer carries.** (a) A projection (pseudonymised rows) plus, for every row, the `ctl` or node
  log index of the record it was derived from and an inclusion proof under a cosigned checkpoint: the browser
  verifies that the records exist and how many there are, the row content is labelled "Operator statement, records
  verified present"; T2 answers carry the stored leaves with their keys and are verified in full. (b) T1 carries only
  counts and time buckets from T0 leaves, so everything shown is verified, and any row-level view is T2. (c) T1
  projections with no references. **Decided: (a).** Row content is labelled "Operator statement, records verified
  present" in every client.
- **R2. Shape of the handshake.** (a) One generic `reads` resource with a typed query, as above; (b) every resource
  answers its `GET` with `402`-style offer headers and takes the receipt on a second request. Recommendation: (a):
  one place to enforce SPEC 10.6, and the query bytes the receipt digests are explicit.
  **Default: (a)** (not asked: it is the only shape with a
  single enforcement point).
- **R3. Tiers of bundles and heartbeats.** (a) Bundle envelopes T1 (they name principals, holders and deny entries),
  signed heartbeats T0 (node flags, clock, spool, serials; no personal data); (b) both T1; (c) both T0.
  **Decided: (a).** A heartbeat tells a T0 token holder node versions, the binary digest and flags such as
  `audit_low`; accepted because T0 stays behind a token (R5).
- **R4. Versioning.** (a) Major version in the path (`/api/v1`), additive changes only within a major, a removed or
  changed field announced in the release notes and kept for at least 12 months after its replacement ships; (b) date
  versions in a header, as some public APIs do. **Decided: (a).**
- **R5. T0 without a token.** (a) A token is always required, T0 included; witnesses and auditors get a `read:t0`
  token; (b) T0 endpoints are anonymous so anyone with the genesis can monitor the logs, as Certificate
  Transparency logs are. **Default: (a)** for v1 (not asked: conservative, and anonymous T0 can be added later
  without breaking a client).
- **R6. Token binding (decided by the operator 2026-12-07).** A plain bearer token works for whoever copies it: a
  TLS-inspecting proxy at a customer site, a browser extension, a log line. Read receipts already keep T1 and T2
  answers from a stolen token, but T0, offers and writes would rest on it alone. Decided:
  (1) every access token is sender-constrained: DPoP (RFC 9449) for every client, the browser's DPoP key a
  non-extractable WebCrypto key (EdDSA or ES256) kept apart from the reader key; mTLS-bound tokens (RFC 8705) as
  the alternative for machine clients (witnesses, monitors, exporters); the controller refuses an unbound token;
  (2) access tokens are short-lived (5 minutes or less) and their audience is one controller and one fleet;
  (3) the auditor bundle request is signed with the reader key, like a receipt, so no write rests on a token alone
  (needs a SPEC-formats object with vectors; not built);
  (4) a plain bearer token is accepted only by the development and test configuration.
  DPoP stops a copied token from working elsewhere; it does not stop script running inside the page from using
  the key while the page is open. Against that stay the static, digest-named frontend with its strict CSP (ADR-0017)
  and the receipt key. Considered and kept rejected: a backend-for-frontend that keeps tokens out of JavaScript, the
  browser-apps guidance's strongest pattern; it would let the API side alter the code that checks its answers
  (ADR-0017).

## Consequences
- The console and every integration see the same resources; a screen that needs something new adds it here first.
- Verification stays in the client: the API's own fields are hints, the signed bytes are the truth.
- Every T1 and T2 view costs a round trip and a `ctl` leaf (SQ2 sized the refresh for that).
