# SPEC-formats operator decisions OD-1 to OD-12 (2026-12-06)

Source: SPEC-formats.md draft 2, section 0 (decided by the operator 2026-12-06)

| # | Decision | Outcome | Status |
|---|---|---|---|
| OD-1 | A holder registry: every holder key (native key or passkey) is enrolled in a `jumpcheck-holder-v1` object signed by `k` keys of a new manifest role `enrolment`, never by the issuer | Enrolment quorum: holder registry signed by k keys of a manifest role 'enrolment', never the issuer; node checks it | resolved |
| OD-2 | Approver keys live only in the root-signed manifest; the bundle selects from them (`approver_set`) | Approver keys only in the root-signed manifest; bundle approver_set selects (removal fast, adding is a root ceremony) | resolved |
| OD-3 | Control-plane events go to one `ctl` log per fleet, written by the controller, witnessed, labelled operator-vouched; its key is pinned in the manifest | ctl log per fleet (controller-written, witnessed, key pinned in manifest) plus reader-signed read receipts for every read above T0 | resolved |
| OD-4 | One principal per certificate, one person per principal | One principal per certificate, one person per principal; no role or group certificates | resolved |
| OD-5 | Every open needs an approved ticket; standing access is a long-lived approved ticket and the label is derived from the window (`standing_after_s`, default 86400) | Every open needs an approved ticket; standing access is a long-lived approved ticket, label derived from the window (standing_after_s default 86400, a parameter) | resolved |
| OD-6 | Session keys and certificates are Ed25519 only; P-256 exists only as the passkey signature inside the delegation, verified after authentication | Ed25519 session keys and certificates; P-256 session certificates allowed only for browser-origin sessions (fallback for browsers without WebCrypto Ed25519); passkey P-256 inside the delegation as before | resolved |
| OD-7 | `EXTDOM`: the DNS name used in certificate extension names and as the checkpoint origin prefix | Split: extension names use a project-owned Jumpcheck domain (registered after the name check; EXTDOM placeholder until then, freeze waits); checkpoint origin is set per fleet under a domain the fleet owns, pinned in its manifest, unique via fleet id, amended: Operator raised enterprise PKI: trust stays per fleet (own roots/CA/approvers/witnesses, HSM/KMS-held keys; X.509-certified manifest root possible as a seam, never a dependency); only the extension namespace is global | resolved |
| OD-8 | Hop groups, members and pinned addresses move from the manifest to a `topology` object signed by a new manifest role `topology` | topology object signed by a new offline manifest role 'topology' below the root, ranked above the bundle key | resolved |
| OD-9 | v1 tickets cross at most two fleets; browser origin is local-fleet only; a fleet's exit addresses are pinned in an `exit` rule of its own bundle | At most two fleets per v1 ticket; browser origin local-fleet only; exit addresses pinned in an exit rule of the fleet's own bundle | resolved |
| OD-10 | The `timereset` role holds hardware (sk) keys only, `k` 1 or 2, never on the controller | timereset role may hold software Ed25519 keys as well as sk keys, kept offline by policy and never on the controller; k of 1 or 2 | resolved |
| OD-11 | Erasure of an epoch means deleting its key file (the wrapped epoch key), which sits outside the hashed log | Erasure by deleting every copy of the epoch key file, which sits outside the hashed log; the leaf holds only a commitment | resolved |
| OD-12 | A witness quorum must be a strict majority (`k` > n/2) | Operator-chosen witness quorum k (1..n) set in the manifest | resolved |

### OD-1: A holder registry: every holder key (native key or passkey) is enrolled in a `jumpcheck-holder-v1` object signed by `k` keys of a new manifest role `enrolment`, never by the issuer

- Status: resolved (2026-12-06 12:41)
- Context: where: 18, 6.1; cost: an enrolment ceremony per key; native holder keys become long-lived enrolled keys (no fresh key per session); the quorum `k` and who holds enrolment keys are open
- Considered options: A holder registry: every holder key (native key / passkey) is enrolled in a `jumpcheck-holder-v1` object signed by `k` keys / a new manifest role `enrolment`, never by the issuer
- Decision outcome: "Enrolment quorum: holder registry signed by k keys of a manifest role 'enrolment', never the issuer; node checks it", because Only option that keeps issuer compromise from minting paths (SF-2); evidence promise depends on it; ceremony cost accepted
- Unblocked: OD-5, OD-6

### OD-2: Approver keys live only in the root-signed manifest; the bundle selects from them (`approver_set`)

- Status: resolved (2026-12-06 12:43)
- Context: where: 4.1, 5; cost: adding or removing an approver is a root ceremony
- Decision outcome: "Approver keys only in the root-signed manifest; bundle approver_set selects (removal fast, adding is a root ceremony)", because Online controller can never add an approver, so controller compromise cannot create a self-approver
- Unblocked: OD-8

### OD-3: Control-plane events go to one `ctl` log per fleet, written by the controller, witnessed, labelled operator-vouched; its key is pinned in the manifest

- Status: resolved (2026-12-06 12:48)
- Context: where: 4.1, 10, 11; cost: approvals are self-proving inside it, deny decisions and evidence reads are not
- Decision outcome: "ctl log per fleet (controller-written, witnessed, key pinned in manifest) plus reader-signed read receipts for every read above T0", because Reads become self-proving; receipt is the reader's signed statement and the reader keeps a copy, so an omitted read is provable by the reader (the operator alone can still omit, but not deny a receipt the reader holds). Needs reader keys (enrolment, OD-1 registry can hold them) and a receipt object; denials remain operator-vouched

### OD-4: One principal per certificate, one person per principal

- Status: resolved (2026-12-06 12:55)
- Context: where: 13; cost: no role or group certificates, ever
- Decision outcome: "One principal per certificate, one person per principal; no role or group certificates", because Defaulted by precedent (not asked): ADR-0005 holder-bound tickets and the README's 'a key that belongs to that person'; group certificates would break per-person evidence

### OD-5: Every open needs an approved ticket; standing access is a long-lived approved ticket and the label is derived from the window (`standing_after_s`, default 86400)

- Status: resolved (2026-12-06 12:49)
- Context: where: 6, 15; cost: no rule grants access without an approval
- Decision outcome: "Every open needs an approved ticket; standing access is a long-lived approved ticket, label derived from the window (standing_after_s default 86400, a parameter)", because Every session in the evidence has an approver; standing grants exactly countable in the effective-access export

### OD-6: Session keys and certificates are Ed25519 only; P-256 exists only as the passkey signature inside the delegation, verified after authentication

- Status: resolved (2026-12-06 12:43)
- Context: where: 3, 12, 13; cost: X3 and M8 need new wording (section 23); browsers without WebCrypto Ed25519 cannot use browser origin
- Decision outcome: "Ed25519 session keys and certificates; P-256 session certificates allowed only for browser-origin sessions (fallback for browsers without WebCrypto Ed25519); passkey P-256 inside the delegation as before", because Operator chose wider browser reach over a single hot-path algorithm; costs a second algorithm in verifiers, needs normative ECDSA rules (SF-6), low-S/fixed r||s, edge vectors in both implementations; X3/M8 wording: Ed25519 everywhere except browser-origin certs
- Unblocked: OD-7

### OD-7: `EXTDOM`: the DNS name used in certificate extension names and as the checkpoint origin prefix

- Status: resolved (2026-12-06 12:52)
- Context: where: 11, 12.2, 13; cost: must be owned and kept for the life of the format; one name for both uses unless the operator wants two
- Decision outcome: "Split: extension names use a project-owned Jumpcheck domain (registered after the name check; EXTDOM placeholder until then, freeze waits); checkpoint origin is set per fleet under a domain the fleet owns, pinned in its manifest, unique via fleet id", amended: Operator raised enterprise PKI: trust stays per fleet (own roots/CA/approvers/witnesses, HSM/KMS-held keys; X.509-certified manifest root possible as a seam, never a dependency); only the extension namespace is global, because Extension names are a global identifier with no trust; origins identify the fleet's own log and fit enterprises that want their own names and PKI
- Unblocked: OD-12

### OD-8: Hop groups, members and pinned addresses move from the manifest to a `topology` object signed by a new manifest role `topology`

- Status: resolved (2026-12-06 12:55)
- Context: where: 4.2; cost: adding a node no longer needs the root; the topology key can add a rogue member, so it ranks above the bundle key and is held offline
- Decision outcome: "topology object signed by a new offline manifest role 'topology' below the root, ranked above the bundle key", because Node changes are frequent; keeps the root offline; controller still cannot add members
- Unblocked: OD-9

### OD-9: v1 tickets cross at most two fleets; browser origin is local-fleet only; a fleet's exit addresses are pinned in an `exit` rule of its own bundle

- Status: resolved (2026-12-06 12:56)
- Context: where: 5, 6; cost: three-fleet paths and browser federation wait for a later version
- Considered options: v1 tickets cross at most two fleets; browser origin is local-fleet only; a fleet's exit addresses are pinned in an `exit` rule / its own bundle
- Decision outcome: "At most two fleets per v1 ticket; browser origin local-fleet only; exit addresses pinned in an exit rule of the fleet's own bundle", because Keeps multi-fleet rules small and testable (SF-4); three-party chains wait for a later format version

### OD-10: The `timereset` role holds hardware (sk) keys only, `k` 1 or 2, never on the controller

- Status: resolved (2026-12-06 12:56)
- Context: where: 4.1, 9; cost: a clock repair needs a person with a token
- Considered options: The `timereset` role holds hardware (sk) keys only, `k` 1 / 2, never on the controller
- Decision outcome: "timereset role may hold software Ed25519 keys as well as sk keys, kept offline by policy and never on the controller; k of 1 or 2", because Operator chose remote/automatable clock repair at islanded sites over requiring a person with a token. Residual: a compromised host holding the key can roll time back; recorded in the threat model; the existing guards stay (max_issued, reset only lowers the floor F, every reset is a leaf and alerts)

### OD-11: Erasure of an epoch means deleting its key file (the wrapped epoch key), which sits outside the hashed log

- Status: resolved (2026-12-06 12:58)
- Context: where: 10; cost: erasure holds only when every copy of that file is deleted; exported leaf keys cannot be recalled
- Considered options: Erasure / an epoch means deleting its key file (the wrapped epoch key), which sits outside the hashed log
- Decision outcome: "Erasure by deleting every copy of the epoch key file, which sits outside the hashed log; the leaf holds only a commitment", because Proofs stay valid, content unreadable; documentation states the limits (backups, leaf keys already exported to auditors cannot be recalled)

### OD-12: A witness quorum must be a strict majority (`k` > n/2)

- Status: resolved (2026-12-06 13:00)
- Context: where: 4.1, 11; cost: a fleet with two witnesses needs both; H5 needs at least three
- Decision outcome: "Operator-chosen witness quorum k (1..n) set in the manifest", because Operator chose flexibility for small fleets over a format-level split-view guarantee. Consequence: a quorum below a strict majority is allowed but must be visible: the manifest, checkpoints and auditor bundle label k and n, jumpcheck-verify warns when k <= n/2 (split view possible), and the auditor bundle states it

