# Approver flow decisions AQ1 to AQ6 (2026-12-06)

Source: the open questions of `docs/ux/approver-flow.md` section 8 and the KeyClerk `shown` gap found in review,
walked one at a time with the operator. AQ2 and AQ5 were settled without a question (precedent, and a cheap
reversible default); the operator answered AQ1, AQ3, AQ4 and AQ6, each time choosing the recommendation.

| # | Question | Considered | Decision | Lands in |
|---|---|---|---|---|
| AQ1 | Is the request's reason signed? | signed change reference; signed free text (256 bytes); unsigned | **Signed change reference**: optional `reason_ref`, up to 64 characters from `[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}`; free text stays unsigned context in its own box | SPEC-formats 2, 6, 10.3 (draft 5) |
| AQ2 | What must KeyClerk show? | (precedent) | **Target, path, window, scope and holder**; a proof lacking one does not count | SPEC-formats 6.4 |
| AQ3 | What does one deny do? | veto; close when k is unreachable; record only | **Veto**: one deny from any eligible approver closes the request; sign-in, no key touch; leaf with optional `reason_ref` | SPEC-formats 6.5, 10.3 |
| AQ4 | How does the browser get the genesis pin? | operator pin at onboarding; first use with fingerprint; per-fleet bundle | **Operator pin at onboarding**: link or QR with the genesis digest, out of band from the controller; first use refused; a changed genesis is a hard stop | ADR-0017 |
| AQ5 | WebAuthn approvers in v1? | (default) | **After v1**, with a spec section and vectors; browser approvals in v1 go through KeyClerk | ADR-0017 |
| AQ6 | What may a notification say? | minimal; fleet and urgency; person and target | **Minimal**: "An access request is waiting for you", the request code and a link | `docs/ux/approver-flow.md` |

Reasons, in short:
- AQ1: the evidence records why access was given, as a pointer into the customer's change system; personal free text
  stays out of the append-only log (ADR-0009) and nothing reaches a SIEM or report to inject. Against: sites without
  a change system must invent references.
- AQ2: ADR-0017 point 3 requires the approval to be drawn from the signed payload including holder; a control
  approval shown without its scope fails what-you-see-is-what-you-sign.
- AQ3: without a veto a requester can ask approver after approver until one says yes. Against: one approver can block
  urgent work; the way out is a new request or break-glass. A node cannot see a deny, so the service and tooling
  enforce it and the log exposes a breach (`ticket_after_deny`).
- AQ4: the pin decides what "verified" means in the browser; a pin served by the controller returns trust to it.
  Cost: one onboarding step per approver device.
- AQ5: the type is reserved and nobody has asked for it; adding it later is cheap.
- AQ6: third-party channels get no access details, and phishers get nothing to copy. Against: triage from a lock
  screen is slower.
