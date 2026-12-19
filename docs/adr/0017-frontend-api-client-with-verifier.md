# ADR-0017: The frontend is an untrusted client of the public API, and it carries a verifier
Status: accepted (operator, 2026-12-06); NOT built. Date: 2026-12-06.
Builds on ADR-0005 (tickets), ADR-0006 (evidence), ADR-0012 (identity), ADR-0015 (data surfaces), ADR-0016 (browser
access).

## Context
Jumpcheck needs screens for three roles: the approver (decide on a request), the fleet operator (fleet, topology,
bundles, grants, node health) and the auditor (evidence, proofs, the access inventory). The question was whether the
web frontend gets its own backend (a server layer shaped for the screens, with its own session) or is an ordinary
client of the public API.

Three existing decisions constrain the answer:
- The controller never creates a ticket (ADR-0005): approvals are signed with the approver's key on the approver's
  device. A screen that shows a server-made summary and signs something else would undo that.
- The core claim is that customer, vendor and auditor each verify the evidence without trusting each other or the
  vendor (ADR-0006). An evidence view whose only source of truth is the controller's rendering contradicts it.
- ADR-0015 enforces read tiers for every surface and logs every read above T0. A private UI channel would be a second
  door around those rules.

## Decision
1. **One API.** The web frontend uses the same public, versioned API (described in OpenAPI), the same OAuth scopes and
   the same read tiers as any integration. There are no private or UI-only endpoints; anything a screen needs is an
   API feature first. Every UI read above T0 is an evidence leaf like any other read.
2. **The browser is untrusted, and it verifies.** The frontend embeds the format checks (`formats/`) as WebAssembly
   and verifies what it shows: checkpoints with inclusion and consistency proofs, bundles, tickets, holders and
   acceptances against the fleet's pinned genesis. A value that fails verification is shown as failed with its reason
   code, never as data. The size budget of ADR-0002 applies (the Rust variant if Go's WebAssembly is too large).
3. **What you see is what you sign.** The approval screen is drawn from the decoded segment payload that will be
   signed (target, path, window, holder, route), not from a server-provided description. Signing happens on the
   approver's device. A browser cannot make an `sk-ssh-ed25519` SSHSIG (WebAuthn signs over its own client data), so
   in the browser approvals go through KeyClerk or the reserved `webauthn` signature type; FIDO approvers keep a native
   path (`ssh-keygen -Y sign`, or a small signing tool that shows the same decoded payload).
4. **Static delivery.** The frontend is a static, content-addressed bundle with a strict CSP, served apart from the
   API, so a compromised API server cannot alter the code that verifies its answers. Its digest is published with
   each release (ADR-0008).
5. **Design follows tasks.** Screens start from a task analysis per role and the brand record (`brand/BRAND.md`), not
   from a component kit.

## Consequences
- The API is complete by construction: every screen exercises it, and integrators get every capability the UI has.
- The frontend costs more up front than a server-rendered one (WebAssembly build, client-side verification, a
  decoded-payload approval view), and it needs its own size and performance budget.
- A compromised controller can still withhold data or lie about what it has not shown, but it cannot make the UI
  display a forged proof or ticket as valid, nor get a signature over bytes other than the ones displayed.
- Decided 2026-12-06 (`docs/decisions/2026-12-06-approver-flow.md`): the browser gets the fleet's genesis pin from
  the operator at approver onboarding (a link or QR, out of band from the controller); trust on first use is refused
  and a changed genesis is a hard stop (AQ4). WebAuthn approvers come after v1 with a spec section and vectors;
  browser approvals in v1 go through KeyClerk (AQ5). Notifications carry only a waiting notice, the request code and
  a link (AQ6).
- The API's resource model and versioning policy: ADR-0018 (accepted 2026-12-06).
- Open: the signing tool for FIDO approvers (`jumpcheck-sign`, as
  sketched in `docs/ux/approver-flow.md`).

Rejected: a dedicated frontend backend (fastest screens, but the API becomes second-class and the read tiers must be
enforced twice); a plain API client that trusts the controller's answers (smaller, but the UI would be the one surface
where trust in the vendor returns).
