# Approver flow: design note (draft 1, 2026-12-06)

Design only, nothing built. Follows ADR-0017 (the frontend is an untrusted API client with an in-browser verifier;
what you see is what you sign). Sources: ADR-0017, SPEC-formats sections 1.2, 5, 6 (6.1 to 6.4), 7, 16 and 18,
ADR-0005, ADR-0012, ADR-0016, `brand/BRAND.md`, and the J, T, F and B cases in
`docs/acceptance-criteria.md`. Open questions are in section 8.

## 1. Task analysis

**Who.** An approver in the `approver_set` of the bundles on a path. Types: `fido` (sk key, signs natively),
`keyclerk` (a broker proof) and `agent` (the ReliKey signer, no human screen). Typically the asset owner's OT lead, a
plant shift lead, the MSP's duty engineer, or a second fleet's approver for a vendor's segment.

**Triggers.** A notification (mail, chat or push) that a request waits; a vendor on the phone ("I am at the cabinet,
please approve"); a planned job from a change ticket.

**Context of use.** Often a phone on the plant floor (gloves, glare), possibly with the requester waiting on the line,
which is social pressure. FIDO approvers can only sign at a computer with their key.

**Goals, in order.**
1. Decide whether this person, with this key, may take this path to this target, with this scope, in this window.
2. Be sure that what they sign is what they saw.
3. Know whether their signature completes the request, and what is still missing.
4. Refuse quickly, with a reason, when something is off.

**What they must be sure of before signing.**
- Who the person is: the principal, and `label/principal` for a peer.
- That the key belongs to that person: who enrolled it, and when.
- What the person reaches: target and kind, or the next fleet.
- Whether they may only view or also control.
- When: `not_before`, `not_after`, and the window length against the maximum allowed.
- By which route.
- That the verifier found nothing wrong.

**Failure modes to design against.**
- Push fatigue: approving without reading.
- A compromised controller showing one thing while getting a signature over another.
- An issuer swapping the holder key.
- Self-approval.
- Approving a request that changed after the notification.
- Approving where the signature does not help (wrong type for the missing `min`, or already complete).
- Missing that the scope is `control`.
- Time-zone mistakes in the window.
- A second-fleet approver who cannot tell which fleet's segment they sign.

## 2. Prior art

- **Teleport access requests** ([role requests](https://goteleport.com/docs/identity-governance/access-requests/role-requests/),
  [GitLab's reviewer runbook](https://runbooks.gitlab.com/teleport/teleport_approval_workflow/)):
  - Reviewers see a request with a free-text reason and approve or deny it, with an optional message.
  - Thresholds set how many reviews are needed, and requesters cannot approve their own request. GitLab's runbook
    adds a human checklist: the reason must link to an issue.
  - Take: the reason as decision context, an optional reviewer message, and deny as a first-class action.
  - Leave: the server-rendered summary, and the role names that hide what is reached.
- **Okta Access Requests** ([overview](https://help.okta.com/oie/en-us/content/topics/identity-governance/access-requests/ar-overview.htm)):
  - Approvers act from Slack, Teams, mail or a web app.
  - Take: meeting approvers where the notification lands.
  - Leave: approving inside a chat client. For us the chat message is a pointer, never a decision surface.
- **Duo Verified Push** ([authentication methods guide](https://duo.com/docs/authentication-methods-security-guide)):
  - The user types a code shown at the login into the phone before the approval counts, which counters push fatigue.
  - Take: a short code that ties notification, review screen and signing device to the same bytes.
- **Hardware wallet clear signing** ([Ledger glossary](https://www.ledger.com/academy/glossary/clear-signing)):
  - The device decodes raw bytes into a readable action before approval; blind signing of opaque data is the attack.
  - This is the WYSIWYS precedent: the signing tool and the KeyClerk screen decode the same payload, never sign a bare
    digest.

## 3. Flow

```
notified (code 7KQ4-M2XD-91FA)
  -> open request -> verifier runs in browser (WebAssembly)
     -> fail: Failed view (reason codes), Deny only
     -> pass: Review screen
        -> Deny -> optional reason -> Denied (evidence leaf)
        -> Approve with KeyClerk ...... KeyClerk screen -> proof -> verify -> submitted
        -> Approve with passkey ....... (reserved, hidden until specified)
        -> Sign with my security key .. native handoff -> .sig back -> verify -> submitted
     -> Confirmation + progress (k of n, per-type minimums)
```

**Opening.**
- The page fetches the request through the public API: the container, the segment envelopes and the route.
- The verifier checks against the pinned genesis, the manifest, the topology, the bundles of the path's nodes, the
  holder objects and the acceptances.
- Every field on the review screen is decoded from the segment payload bytes.
- Context from outside the payload (the requester's reason, the request's pending deadline) sits in a separate box,
  "Not part of what you sign".

**Verifier conclusions**, each a row with a text status:
- Holder: the holder object in force, who enrolled the key (names from the manifest's enrolment entries, otherwise
  short key fingerprints), when, and when it lapses.
- Rules: one per path position, with the bundle serial (hop, exit or final rule, per 6.1 step 9).
- Window against the rule's and the bundle's `ticket_ttl_max_s`.
- Approvals: existing signature entries classified per 1.2; valid ones named; uncounted ones with their reason
  (`approval_self`, `approval_proof_invalid`, `approver_type`).
- Segment 1 only: the `prev` digest matches segment 0, `ticket_id` and `home` are equal, and `from.fleet` equals
  `home` (the comparison 6.1 step 3 gives to the second fleet's approver tooling).

**Request code.** The first 80 bits of SHA-256 over the payload bytes, base32, in four groups. The notification, the
review screen, KeyClerk and the signing tool all show it. It is the same digest the KeyClerk proof's `nonce` binds.

**Paths to a signature.**
- **KeyClerk.**
  - Jumpcheck hands off to KeyClerk, which shows its own decoded view and the request code, then asks for its sign-in
    or step-up.
  - On return the verifier checks `purpose` = `jumpcheck-ticket-v1`, `nonce` = SHA-256 of the displayed bytes, the
    `subject` and `shown`, and only then submits.
  - Gap: `shown` covers target, path and window only (SPEC-formats 6.4). A `control` approval shown without its scope
    fails WYSIWYS; scope and holder should be added to what KeyClerk must display, in
    `spec/keyclerk-proof-profile.md` before the freeze (question 4).
- **Passkey (WebAuthn).** Reserved. Approver types are `fido`, `keyclerk` and `agent`; `webauthn` appears only in
  delegation envelopes. Hidden until specified, never shown as unavailable. When built: the challenge is SHA-256 of
  the payload; the OS prompt shows only the site name, so the static, content-addressed page carries the WYSIWYS
  burden.
- **Native FIDO.** The browser cannot make an sk SSHSIG, so it hands off.
  - "Download what you sign" saves the exact payload bytes as `jc-<ticket>-s<seg>.json`, with a copyable
    `ssh-keygen -Y sign -n jumpcheck-ticket-v1 -f <key> jc-...json`.
  - Recommended: `jumpcheck-sign <request-url> --expect 7KQ4-M2XD-91FA`. It fetches the bytes itself, refuses if the
    code differs, prints the same decoded view and verifier rows, then signs through ssh-keygen or libfido2 (touch,
    plus PIN when `uv` is set).
  - The result comes back by uploading the `.sig`, or the tool submits it with the approver's own OAuth device grant.
  - On a phone: a QR with the request URL and the code, "Continue on a computer"; the person compares the code the
    tool shows with the phone.
  - Before submitting, the browser classifies the native signature per 1.2: class `valid`, by this approver's key,
    with the presence flag.

**Deny.** Same screen, same button size, no key touch, an optional reason (up to 500 characters). Recorded as an
evidence leaf through the API; the requester sees the reason.

**Confirmation and progress.** "Your approval is recorded." Then the progress line derived from the verified envelope
("2 of 3 approvals. Still needed: 1 from a security key.") and a link back to the queue.

**States.**

| State | Detection | Behaviour |
|---|---|---|
| Verifier failure | any check fails | Failed view: what failed in words, the reason code, "Do not approve". Only Deny and "Tell the fleet operator"; no override |
| Expired | now >= `not_after` | No sign actions. "This request ended at 18:00. Ask for a new one if access is still needed." |
| Window already running | now > `not_before` | Shown honestly: "Started 25 min ago; 3 h 35 min left." |
| Enough approvals | verified count reaches `k` and every `min` | No sign actions: "Approved by enough people. Your signature is not needed." If something looks wrong: "Report a problem", which reaches the operator for a revocation by ticket id |
| Self-approval | approver subject equals `principal` | No sign actions: "This is your own request. You cannot approve it." Existing self-signatures listed as "Not counted: own request" |
| Not an approver | signed-in subject not in the `approver_set` on the path | "You are not an approver for this route." Actions absent, not disabled |
| Wrong type for what is missing | the remaining `min` needs another type | Allowed and stated: "Your approval will be recorded but will not complete this request: the last one must come from a security key." |
| Changed since notified | digest differs from the code in the notification | "This request changed after you were notified." A field-by-field diff when the old bytes are available and match the old code; earlier signatures do not carry over |
| Loading | | "Checking this request on your device..." with step names; fields stay hidden until the checks finish |
| Empty queue | | "No requests are waiting for you." |

**Two fleets.**
- The header names the fleet: "You are signing for fleet Plant Gent (segment 2 of 2)."
- The route strip shows both fleets; the other fleet's part is "Approved separately by Vendor NV", never presented as
  checked by you.
- Template segments: "Signed under template `t-plc-maint` of the acceptance from Plant Gent (serial 4, valid to
  2027-02-01). You sign as a Vendor NV approver." The verifier shows that `path` and `to` equal the template member by
  member.

**Break-glass** has no approval (B1 to B3). A use appears in the queue as a read-only notice in its own section,
"Break-glass used on node n3, rule r-plc, 14:02. No approval was involved.", linked to the evidence, without buttons.

## 4. Wireframes

Review screen, desktop:
```
+----------------------------------------------------------------------------+
| jumpcheck   Requests (3)                         Anna Peeters (FIDO) [v]    |
+----------------------------------------------------------------------------+
| Access request for jdoe                       Request code 7KQ4-M2XD-91FA   |
| Fleet Plant Gent, segment 1 of 1           Ticket b3b95ebf...d5b9 [copy]   |
|                                                                            |
| What you sign                         | Checked on your device             |
| Person     jdoe                       | [ok] Key enrolled for jdoe on      |
| Key        SHA256:ab12...9f (sk)      |      2026-10-02 by J. Maes and     |
| Reaches    10.0.3.10:502 (gnmi)       |      K. Wouters; valid to 2027-11  |
|            rule r-plc-maint           | [ok] Rules match at all 3 hops     |
| Scope      [!] Control: can change    |      (bundles 112, 112, 87)        |
|            settings, not only view    | [ok] Window within 8 h allowed     |
| Window     Tue 9 Dec 14:00 to 18:00   | [ok] Signatures: 1 valid           |
|            (4 h of 8 h allowed)       |                                    |
|            UTC 13:00 to 17:00         | Approvals: 1 of 2                  |
| Route      client > dmz > ot-core >   |  - K. Wouters (KeyClerk), counted  |
|            line2                      | Needed: 1 more, any type           |
| Origin     native                     |                                    |
|---------------------------------------+------------------------------------|
| Not part of what you sign: reason from requester                          |
| "CHG-4411 firmware update line 2"  (unverified)                            |
|----------------------------------------------------------------------------|
| [ Deny ]   [ Sign with my security key ]   [ Approve with KeyClerk ]        |
+----------------------------------------------------------------------------+
```
"Control" carries an icon and a bold border; the label stays sentence case.

Review screen, phone (360 px, 16 px gutter):
```
+------------------------------+
| < Requests                   |
| Access request for jdoe      |
| Plant Gent, segment 1 of 1   |
| Code 7KQ4-M2XD-91FA          |
|------------------------------|
| Reaches                      |
|  10.0.3.10:502 (gnmi)        |
| Scope                        |
|  [!] Control: can change     |
|  settings                    |
| Window                       |
|  Today 14:00 to 18:00 (4 h)  |
| Key                          |
|  Enrolled for jdoe 2 Oct by  |
|  J. Maes, K. Wouters         |
| Route  4 hops [show]         |
|------------------------------|
| Checked on this phone        |
|  All 4 checks passed [show]  |
| Approvals 1 of 2             |
|  K. Wouters, counted         |
|------------------------------|
| Reason (not signed)          |
|  CHG-4411 firmware update    |
|==============================|  sticky bar
| [  Deny  ]  [ Approve...  ]  |  equal size and style
+------------------------------+
```
"Approve..." opens a sheet with only this approver's methods: "Approve with KeyClerk", and "Sign on a computer" for
FIDO approvers.

Native signing handoff, desktop:
```
+----------------------------------------------------------------+
| Sign with your security key                                    |
| You sign segment 1 of 1 for fleet Plant Gent.                  |
| Request code  7KQ4-M2XD-91FA                                   |
|                                                                |
| Recommended                                                    |
|  jumpcheck-sign https://.../r/b3b95ebf... --expect 7KQ4-M2XD-91FA |
|                                                [Copy command]  |
|  The tool shows the same details and this code. If the code    |
|  differs, stop.                                                |
|                                                                |
| Or with ssh-keygen                                             |
|  1 [Download what you sign] (jc-b3b95ebf-s0.json, 612 bytes)   |
|  2 ssh-keygen -Y sign -n jumpcheck-ticket-v1 -f KEY jc-...json |
|                                                [Copy command]  |
|  3 [Upload signature (.sig)]                                   |
|                                                                |
| Waiting for your signature...         [ Cancel ]  [ Deny ]     |
+----------------------------------------------------------------+
```

Native signing handoff, phone:
```
+------------------------------+
| Sign on a computer           |
| Your security key signs on a |
| computer with jumpcheck-sign.|
|        [ QR code ]           |
| Code 7KQ4-M2XD-91FA          |
| Check that the computer      |
| shows the same code.         |
| [Copy link]                  |
| [  Deny  ]   [ Done ]        |
+------------------------------+
```
The QR duplicates the link; the link and the code are text.

## 5. Copy

| Key | Text |
|---|---|
| Queue heading | Requests waiting for you |
| Empty queue | No requests are waiting for you. |
| Review heading | Access request for {principal} |
| Fleet line | Fleet {fleet}, segment {n} of {m} |
| Payload section | What you sign |
| Verifier section | Checked on your device |
| Unsigned box | Not part of what you sign |
| Scope view | View: can see the screen, cannot change anything |
| Scope control | Control: can change settings, not only view |
| View by client | View is enforced by the page, not the target. A modified page could control. Two approvals are required. |
| Buttons | Deny / Approve with KeyClerk / Sign with my security key / Sign on a computer |
| Deny dialog | Deny this request? / Change reference (optional, recorded) / Note to {principal} (optional, not recorded) / Deny request / Back |
| Denied | You denied this request. {principal} has been told. |
| Approved | Your approval is recorded. |
| Progress | {have} of {k} approvals. Still needed: {list}. |
| Complete | Approved by enough people. Your signature is not needed. |
| Self | This is your own request. You cannot approve it. Another approver must decide. |
| Not counted | Not counted: own request / Not counted: proof does not match this request |
| Expired | This request ended at {time}. Ask {principal} to request again if access is still needed. |
| Changed | This request changed after you were notified. Review it again; earlier approvals do not carry over. |
| Verifier fail heading | This request did not pass the checks on your device |
| Holder fail | The key is not registered to {principal}. Do not approve. Tell the fleet operator. (holder_unregistered) |
| Rule fail | No rule allows {principal} at {group}. (rule_no_match) |
| Window fail | The window is longer than the rule allows: {len} of {max}. (lifetime_exceeded) |
| Chain fail | This segment does not follow segment 1 of {fleet}. (ticket_chain) |
| Code mismatch | The code on your security key tool does not match. Stop and do not sign. |
| Signature refused | That signature is not from your registered key, or it was made without a touch. Sign again. ({class}) |
| Network error | Could not reach the server. Nothing was signed or sent. Try again. |
| Loading | Checking this request on your device... |
| Break-glass | Break-glass used on {node}, rule {rule}, at {time}. No approval was involved. |

Every refusal states the reason and the next step, with its reason code on a smaller monospace line.

## 6. Accessibility and dark mode

- **Contrast.** Text uses the brand ink and green in both themes (14.3:1 and 6.8:1 light, 13.7:1 and 7.6:1 dark).
  Tag yellow is never text on light paper (1.7:1): a fill ringed in green only. On dark paper it may be text (8.5:1).
- **Status** uses words plus an icon ("Passed", "Failed", "Not counted"), never a check-in-a-circle badge (brand).
- **Control scope**: icon, bold border and the word "Control", never colour alone.
- **Focus.** On load, focus goes to the h1. Order: payload, checks, unsigned box, Deny, then the approve actions.
  Nothing pre-focused on an action, nothing pre-selected. No single-key shortcuts for approve or deny (WCAG 2.1.4).
  The deny dialog traps focus and returns it on close.
- **Keyboard and screen readers.** Every disclosure ("show route") is a real button with `aria-expanded`; the route
  strip has a list equivalent; k-of-n progress is text, not only a bar.
- **Touch.** Targets at least 44 by 44 px. Deny and Approve have equal size and style; neither is a filled primary.
- **Time.** Device local time with the zone named, UTC under it; relative time in words ("starts in 20 min"), no
  animated countdown; status changes through an `aria-live` polite region.
- **Codes and fingerprints** in a monospace face; copy buttons labelled ("Copy request code").
- **Reflow and theme.** No horizontal scroll at 320 px (long host names wrap at dots). `prefers-color-scheme` sets the
  theme, with a manual toggle; dark uses the brand's dark values.

## 7. Other roles: tasks to design next

Fleet operator:
1. See fleet health: node bundle and manifest serials, staleness (`warn_after`), clock and audit-volume state.
2. Edit and compile policy, then review the diff of the policy bytes before the bundle signs.
3. Enrol holders in a ceremony with a quorum of enrolment keys; revoke them (drop the holder plus a key deny entry).
4. Revoke a ticket, certificate or key through the deny list, and watch live channels close within one sync.
5. Manage federation: create, suspend or withdraw acceptances, templates and peer approvers.
6. Handle requests stuck on missing approver types, and approvers who left.
7. Review break-glass uses and unused rules (J3).
8. Pin the fleet's genesis for new approvers' devices.

Auditor:
1. Pin a fleet's genesis and verify checkpoints, inclusion and consistency proofs offline.
2. Find every access by a person, a target or a time range, with its ticket and approvals.
3. Inspect one access end to end: decoded segment, approvers with `shown`, holder enrolment, per-hop evidence.
4. Spot exceptions: self-approval attempts, refused proofs, break-glass, deny-list hits, long or standing windows.
5. Export an evidence package that `jumpcheck-verify` and stock tools can check.
6. Request a T2 read with a reason; it is recorded as a read receipt.
7. Compare the access inventory with what was approved.

## 8. Open questions (decided 2026-12-06)

All six are decided; the record is `docs/decisions/2026-12-06-approver-flow.md`. In short: AQ1 a signed change
reference `reason_ref` (up to 64 characters, no free text) instead of a signed reason; AQ2 KeyClerk shows scope and
holder too; AQ3 one deny closes the request; AQ4 the genesis pin comes from the operator at onboarding; AQ5 WebAuthn
approvers after v1; AQ6 minimal notifications. Where this note says otherwise below, the decisions win: the
requester's free-text reason stays in the unsigned box, and the "Reason" line under "What you sign" shows
`reason_ref` when present. The questions as asked:

1. **Should the requester's reason be signed?** The segment has no reason field, so the approver decides on
   unverified context and the evidence lacks the "why". Recommendation: an optional, non-critical `reason` (up to 256
   bytes, for example a change id) in the segment payload, bound by the signature, shown under "What you sign".
2. **What does a deny do?** Recommendation: one deny from any eligible approver closes the request; sign-in but no key
   touch; an evidence leaf; the reason goes to the requester. Approval needs the touch because it grants access; deny
   never needs more effort than approve.
3. **How does the browser pin the genesis?** Recommendation: an operator-supplied pin at approver onboarding (a link
   or QR with the genesis digest), kept in device storage; pinning on first use is refused; a changed genesis is a
   hard stop with "Tell the fleet operator".
4. **WebAuthn approvers.** Recommendation: not in v1; approver type `webauthn` and its sig type for tickets come with a
   spec section and vectors. Meanwhile require `scope` and `holder` in KeyClerk's `shown` set (profile document) so
   the KeyClerk path is fully WYSIWYS.
5. **What may a notification say?** Recommendation: chat and mail carry only "An access request is waiting for you",
   the request code and a link; no principal, target or fleet names in third-party channels.

## Acceptance checks a test can verify

- Every value under "What you sign" equals a field decoded from the segment payload bytes; a test serves a disagreeing
  server summary and the page ignores it.
- An unregistered holder, a wrong `prev`, an over-long window or no rule match renders the Failed view with the right
  reason code and no sign actions.
- Approver subject equal to principal: no sign actions, and the self text.
- Deny and Approve have equal size and style, neither has initial focus, no checkbox starts checked.
- The request code equals the first 80 bits of SHA-256 over the payload bytes; `jumpcheck-sign --expect` with another
  code exits non-zero without signing.
- A KeyClerk proof whose nonce differs from the displayed digest is refused before submission.
- axe finds no WCAG 2.2 AA violation in light and dark; no horizontal scroll at 320 px; the whole flow works by
  keyboard.

## Review notes (2026-12-06)
- Checked against the spec: the `shown` set of 6.4 is target, path and window only, so question 4's gap is real; the
  approver types and the reserved `webauthn` type match sections 4.1 and 12; the segment-1 comparisons match 6.1
  step 3. Brand facts match `brand/BRAND.md` (B612, tag-yellow limits, no check-in-a-circle badge); the brand names no
  monospace face yet (B612 Mono is the family's own mono, to be confirmed in the brand record).
- Fixed in this copy: ticket ids are 32 hex characters (section 2), not ULIDs; section labels in sentence case;
  wireframe targets use the vector address range.
- Assumption to settle with the API design: the approver's browser can fetch the bundles of every node on the path
  (needed for "Rules match at all hops").
