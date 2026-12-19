# Operator and auditor screen decisions SQ1 to SQ8 (2026-12-06)

Source: the open questions of `docs/ux/operator-and-auditor-screens.md` section 9, walked one at a time with the
operator after reviewing the static mockups (`docs/ux/mockups/`). The operator answered all eight, each time choosing
the recommendation; SQ4 carries a condition.

| # | Question | Considered | Decision | Lands in |
|---|---|---|---|---|
| SQ1 | How does the operator console sign read receipts? | device WebCrypto key for T1; KeyClerk for every read; native key for every read | **Device key for T1**: a per-device `ssh-ed25519` reader key, non-extractable WebCrypto (the OD-6 mechanism), enrolled once as a reader, signs T1 reads on navigation; T2 always through the explicit dialog, where KeyClerk is offered | design note 5.10; SPEC 18 (reader holders) |
| SQ2 | How often does the access view refresh? | 5 min while visible; manual only; 60 s | **Every 5 minutes while the tab is visible**, plus manual refresh | design note 5.3 |
| SQ3 | Who releases an auditor bundle? | automatic by policy; operator confirms each; second person for T2 | **Automatic** once the reader's receipt verifies and the reader policy allows that reader, tier and scope | design note 5.7; SPEC 10.7 |
| SQ4 | How is the auditor page delivered offline? | single file by digest; hosted offline-capable page; CLI only | **One self-contained HTML file named by its sha256**, verifier embedded, CSP with no network; **condition**: a test in current Chrome, Edge and Firefox from `file://` first, else the hosted offline-capable page | ADR-0017 |
| SQ5 | What does the verifier report? | steps, location and states; final verdict only | **Step events and progress; on refusal the step, file path, log and index; receipts as logged, pending or unlogged**; the CLI prints the same | SPEC (new section next to 17.3); `jumpcheck-verify` |
| SQ6 | What does `genesis_mismatch` show of the bundle's genesis? | first 8 hex of both; nothing; both in full | **The first 8 hex characters of both** the pin and the bundle's genesis | design note 6.7 |
| SQ7 | The operator console's default tier? | T1 with names by T2 read; T2 by default | **T1 pseudonyms**; names only after an explicit T2 read with a signed reason | design note 5, 5.10 |
| SQ8 | A brand failure colour? | measured red token; no colour | **Failure token** `#A3332B` (light) and `#F08A80` (dark), always with the word and a non-round shape | `brand/BRAND.md` |

Reasons, in short:
- SQ1: reuses a key mechanism the spec already has; T1 browsing stays usable and every receipt is still logged in
  `ctl`. Against: a compromised page or device can sign T1 reads in the person's name; the log shows them but does not
  stop them.
- SQ2: about 96 `ctl` leaves per open tab per 8-hour day; a hidden tab adds none. Against: a view up to 5 minutes old
  during an incident; the manual button covers it.
- SQ3: an operator gate is a silent withholding point that adds no proof; a refusal reaches the reader with a reason.
  Against: correctness rests on the reader policy's scope, with no human in the loop for T2.
- SQ4: the auditor trusts only the file whose digest they checked; nothing is fetched at load. From `file://`, the
  verifier is instantiated from embedded bytes and the worker started from a Blob URL. Against: locked-down browsers
  may restrict `file://`, and updates mean handing out a new file.
- SQ5: the step list and the refusal location on the page need it, and it removes the ambiguity of `accept` for a
  receipt too recent to judge. Conformance vectors still judge reason codes only. Against: a wider interface that
  every implementation must report the same way.
- SQ6: enough to spot a wrong-fleet mix-up, too short to paste as a pin; the copy says to get the full pin again by
  another channel. Against: a prefix can be "confirmed" on a call instead of all 64 characters.
- SQ7: ADR-0015 makes T2 time-limited and reason-bound, and the second-approver flow for reads about oneself is not
  designed yet. A time-boxed T2 reason (one signed reason covering the operator's reads for a short period) is a
  possible later amendment. Against: friction during incidents.
- SQ8: a refusal must be unmissable at a glance. Contrast 5.9:1 (light paper) and 6.8:1 (dark paper); only 1.14:1
  against brand green, so colour never carries meaning alone.

SQ4 condition met 2026-12-06: the real verifier, embedded in one HTML file and opened from disk, passed all six
checks in Chrome, Edge and Firefox (`tools/sq4probe/README.md`). Follow-ups: the SQ5 spec section and CLI output; the SQ1 reader-key enrolment ceremony in the
design note; BRAND.md palette entry (done with this record).
