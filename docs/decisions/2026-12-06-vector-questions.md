# Vector generator spec questions VQ1 to VQ30 (2026-12-06)

Source: spec/vectors/COVERAGE.md, open questions (decided by the operator 2026-12-06). VQ4, VQ7, VQ10, VQ14, VQ23 and VQ28 were asked; the other 24 are vector conventions or the only coherent reading and keep the generator's reading. All 30 go into SPEC-formats draft 4.

| # | Decision | Outcome | Status |
|---|---|---|---|
| VQ1 | Encoding vectors that need a field type (b64, set, string and array caps) use the member names of context `encoding` (`arr`, `b64`, `set`, `str`); every other member is untyped; the spec fixes no schema for objectless JCS-S vectors. | keep the generator's reading | resolved |
| VQ2 | For refusals decided at the schema step (section 1.1.3) the reported offset is the first byte of the offending value (its opening quote or bracket); section 1.1.2 defines offsets for the parser only. | keep the generator's reading | resolved |
| VQ3 | Encoding vectors use op `verify`; the op enum has no parse-only operation. | keep the generator's reading | resolved |
| VQ4 | A leading whitespace byte matches two rows of section 1.1.2 (whitespace anywhere: enc_not_canonical; first byte other than `{`: enc_invalid). No vector is generated until the spec orders the two rows. | enc_not_canonical at offset 0; start-of-text row excludes whitespace | resolved |
| VQ5 | Standalone sshsig vectors use contexts `sshsig` and `sshsig-uv`, which hold the signed message, the namespace, the key list and whether the role needs user verification; the context schema of section 17.1 lists verifier state only. The edge-case keys are in the `sshsig` key list on purpose, so that rule 1 of section 3.1 is what refuses them, not the key lookup. | keep the generator's reading | resolved |
| VQ6 | An input that starts with `-----` is armor; any other input is a binary blob. | keep the generator's reading | resolved |
| VQ7 | A key in a signature blob that breaks Ed25519 rule 1 (small order, non-canonical) is given class `bad` (sig_invalid). Section 3.1 rule 4 says rule 1 is checked again for such a key but names no class. | class bad (sig_invalid) | resolved |
| VQ8 | Context members (`now`, `skew_s`, `fleet`, `genesis`, `manifests` and `topologies` as stored chains of payloads, oldest first) are the generator's names; section 17.1 lists what a context holds but not its member names. | keep the generator's reading | resolved |
| VQ9 | A `b64` member of fixed length (manifest `audit_key`, exactly 32 bytes) is read as having that length as its cap, so 33 bytes is size_exceeded (the cap check comes first in section 1.1.3) and 31 is field_invalid. | keep the generator's reading | resolved |
| VQ10 | Section 1.6 gives a string without a stated limit 128 characters, and states no limit for a vkey; a `ctl_log_vkey` under a `log_origin` near its 171-character cap is over 128. The vectors keep origins short. | vkey limit 512 characters, like key lines | resolved |
| VQ11 | With a threshold of 2 a flip in one of two signatures leaves one valid entry and gives the threshold code at step 11, so the generic `flip-sig` vector flips every signature to reach sig_invalid. | keep the generator's reading | resolved |
| VQ12 | For the manifest the step-3 key set is the stored root set, so `wrong-fleet` names fleet b in a payload signed by fleet a's roots (the keys in the context); section 17.4 says 'signed by that fleet's keys placed in context', which a manifest context cannot hold beside its own roots. | keep the generator's reading | resolved |
| VQ13 | A `produce` vector's output is the envelope (payload plus one sshsig entry), not a standalone .sig. | keep the generator's reading | resolved |
| VQ14 | Section 17.4 gives 'rotation signed by new roots only' the code sig_threshold, but the step-3 key set of a manifest is the stored root set (section 1.4), so no entry is valid and the order yields sig_key_unknown. The generator emits `rotation-new-only` as sig_key_unknown and adds `rotation-new-plus-one-old` (one stored root, below the stored k) for sig_threshold. Step 11 must also check the new roots' signatures against the payload's own root set, which step 3 cannot know; the spec should say so. | step 3 = stored roots; new-only is sig_key_unknown; step 11 also checks the payload's own root.k (sig_threshold) | resolved |
| VQ15 | Section 4.1 lists 'serial not above the stored high-water' (serial_rollback) before 'same serial, different digest' (serial_conflict), which makes the second unreachable. The generator reads rollback as strictly below the high-water and gives an equal serial with other bytes serial_conflict. | keep the generator's reading | resolved |
| VQ16 | 'The same root key twice under two encodings' is generated as one raw Ed25519 key written once as ssh-ed25519 and once as sk-ssh-ed25519 (rule 1 leaves an Ed25519 key a single encoding per type). | keep the generator's reading | resolved |
| VQ17 | A topology window over 400 days is given lifetime_exceeded (step 9), as for the other objects with a cap. | keep the generator's reading | resolved |
| VQ18 | Documentation ranges are read as 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and 3fff::/20 (RFC 9637); section 2 names the class, not the list. | keep the generator's reading | resolved |
| VQ19 | An IPv6 address with an embedded dotted quad is canonical only in the IPv4-mapped form (RFC 5952 section 5); `[fd00::10.0.0.1]` is refused as non-canonical, and `[::a00:1]` is refused as IPv4-compatible. | keep the generator's reading | resolved |
| VQ20 | Bundle contexts add `node` (this node), `version` (the running binary) and `bundle_high_water` (the persisted serial); `topologies` is the pinned topology chain, oldest first. | keep the generator's reading | resolved |
| VQ21 | A `fleet` member inside the policy ('no fleet: the wrapper carries scope') is read as field_invalid, not as an unknown non-critical member. | keep the generator's reading | resolved |
| VQ22 | The re-sign check is run with op `verify` and `args.prior` holding the predecessor bundle; the vectors assume no maintainer signature on the commit, which a vector cannot carry. | keep the generator's reading | resolved |
| VQ23 | A policy `listen` address absent from the member's topology `listen` is read as field_invalid (a member rule, step 7); target_invalid is kept for breaks of the address grammar. | field_invalid | resolved |
| VQ24 | The `templates` member of an acceptance is generated as `id`, `path` (array of node id), `to` (rule id); section 7 says 'as in section 6', which describes them only in prose. | keep the generator's reading | resolved |
| VQ25 | An acceptance whose `peer` is its own `fleet` is read as field_invalid; section 7 does not list it. | keep the generator's reading | resolved |
| VQ26 | A `peer_egress` value that breaks the address rules is given target_invalid, as for targets. | keep the generator's reading | resolved |
| VQ27 | The tombstone sequence loads acceptances directly; section 17.4 says the third step is 'a bundle with serial 3', which needs a bundle per step. The high-water rule is the same either way. | keep the generator's reading | resolved |
| VQ28 | The `enrolment` role carries no `uv` member; the generator reads section 18 ('an enrolment sk signature without user verification') as the role always requiring uv, and signs with presence and verification. | optional uv member on role objects; enrolment defaults to true; a fleet may set false deliberately | resolved |
| VQ29 | Holder contexts carry `acceptances` (envelopes in force), from which a peer holder's `peer_enrolment` is taken. | keep the generator's reading | resolved |
| VQ30 | A holder `fleet` names the person's home fleet, so a peer's holder is legitimate; the generic `wrong-fleet` vector uses a fleet with no acceptance in force, which the generator reads as wrong_fleet. | keep the generator's reading | resolved |

### VQ1: Encoding vectors that need a field type (b64, set, string and array caps) use the member names of context `encoding` (`arr`, `b64`, `set`, `str`); every other member is untyped; the spec fixes no schema for objectless JCS-S vectors.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Considered options: Encoding vectors that need a field type (b64, set, string and array caps) use the member names / context `encoding` (`arr`, `b64`, `set`, `str`); every other member is untyped; the spec fixes no schema for objectless JCS-S vectors
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md
- Unblocked: VQ3

### VQ2: For refusals decided at the schema step (section 1.1.3) the reported offset is the first byte of the offending value (its opening quote or bracket); section 1.1.2 defines offsets for the parser only.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Considered options: For refusals decided at the schema step (section 1.1.3) the reported offset is the first byte / the offending value (its opening quote / bracket); section 1.1.2 defines offsets for the parser only
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in
- Unblocked: VQ4

### VQ3: Encoding vectors use op `verify`; the op enum has no parse-only operation.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md

### VQ4: A leading whitespace byte matches two rows of section 1.1.2 (whitespace anywhere: enc_not_canonical; first byte other than `{`: enc_invalid). No vector is generated until the spec orders the two rows.

- Status: resolved (2026-12-06 15:49)
- Context: status: open
- Considered options: A leading whitespace byte matches two rows / section 1.1.2 (whitespace anywhere: enc_not_canonical; first byte other than `{`: enc_invalid). No vector is generated until the spec orders the two rows
- Decision outcome: "enc_not_canonical at offset 0; start-of-text row excludes whitespace", because symmetric with trailing whitespace (J3); tells the producer what to fix

### VQ5: Standalone sshsig vectors use contexts `sshsig` and `sshsig-uv`, which hold the signed message, the namespace, the key list and whether the role needs user verification; the context schema of section 17.1 lists verifier state only. The edge-case keys are in the `sshsig` key list on purpose, so that rule 1 of section 3.1 is what refuses them, not the key lookup.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Considered options: Standalone sshsig vectors use contexts `sshsig` and `sshsig-uv`, which hold the signed message, the namespace, the key list and whether the role needs user verification; the context schema / section 17.1 lists verifier state only. The edge-case keys are in the `sshsig` key list on purpose, so that rule 1 / section 3.1 is what refuses them, not the key lookup
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md
- Unblocked: VQ10, VQ8

### VQ6: An input that starts with `-----` is armor; any other input is a binary blob.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md

### VQ7: A key in a signature blob that breaks Ed25519 rule 1 (small order, non-canonical) is given class `bad` (sig_invalid). Section 3.1 rule 4 says rule 1 is checked again for such a key but names no class.

- Status: resolved (2026-12-06 14:49)
- Context: status: open
- Decision outcome: "class bad (sig_invalid)", because one code for every Ed25519 edge case; library and vectors already agree
- Unblocked: VQ23

### VQ8: Context members (`now`, `skew_s`, `fleet`, `genesis`, `manifests` and `topologies` as stored chains of payloads, oldest first) are the generator's names; section 17.1 lists what a context holds but not its member names.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Considered options: Context members (`now`, `skew_s`, `fleet`, `genesis`, `manifests` and `topologies` as stored chains / payloads, oldest first) are the generator's names; section 17.1 lists what a context holds but not its member names
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md
- Unblocked: VQ20, VQ9

### VQ9: A `b64` member of fixed length (manifest `audit_key`, exactly 32 bytes) is read as having that length as its cap, so 33 bytes is size_exceeded (the cap check comes first in section 1.1.3) and 31 is field_invalid.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Considered options: A `b64` member / fixed length (manifest `audit_key`, exactly 32 bytes) is read as having that length as its cap, so 33 bytes is size_exceeded (the cap check comes first in section 1.1.3) and 31 is field_invalid
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in
- Unblocked: VQ21

### VQ10: Section 1.6 gives a string without a stated limit 128 characters, and states no limit for a vkey; a `ctl_log_vkey` under a `log_origin` near its 171-character cap is over 128. The vectors keep origins short.

- Status: resolved (2026-12-06 14:52)
- Context: status: open
- Decision outcome: "vkey limit 512 characters, like key lines", because operator: one number with the key line, room for a longer future key type

### VQ11: With a threshold of 2 a flip in one of two signatures leaves one valid entry and gives the threshold code at step 11, so the generic `flip-sig` vector flips every signature to reach sig_invalid.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Considered options: With a threshold / 2 a flip in one / two signatures leaves one valid entry and gives the threshold code at step 11, so the generic `flip-sig` vector flips every signature to reach sig_invalid
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ12: For the manifest the step-3 key set is the stored root set, so `wrong-fleet` names fleet b in a payload signed by fleet a's roots (the keys in the context); section 17.4 says 'signed by that fleet's keys placed in context', which a manifest context cannot hold beside its own roots.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ13: A `produce` vector's output is the envelope (payload plus one sshsig entry), not a standalone .sig.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md

### VQ14: Section 17.4 gives 'rotation signed by new roots only' the code sig_threshold, but the step-3 key set of a manifest is the stored root set (section 1.4), so no entry is valid and the order yields sig_key_unknown. The generator emits `rotation-new-only` as sig_key_unknown and adds `rotation-new-plus-one-old` (one stored root, below the stored k) for sig_threshold. Step 11 must also check the new roots' signatures against the payload's own root set, which step 3 cannot know; the spec should say so.

- Status: resolved (2026-12-06 14:50)
- Context: status: open
- Considered options: Section 17.4 gives 'rotation signed by new roots only' the code sig_threshold, but the step-3 key set / a manifest is the stored root set (section 1.4), so no entry is valid and the order yields sig_key_unknown. The generator emits `rotation-new-only` as sig_key_unknown and adds `rotation-new-plus-one-old` (one stored root, below the stored k) for sig_threshold. Step 11 must also check the new roots' signatures against the payload's own root set, which step 3 cannot know; the spec should say so
- Decision outcome: "step 3 = stored roots; new-only is sig_key_unknown; step 11 also checks the payload's own root.k (sig_threshold)", because key set never taken from the unverified payload; 17.4 wording fixed in draft 4
- Unblocked: VQ28

### VQ15: Section 4.1 lists 'serial not above the stored high-water' (serial_rollback) before 'same serial, different digest' (serial_conflict), which makes the second unreachable. The generator reads rollback as strictly below the high-water and gives an equal serial with other bytes serial_conflict.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ16: 'The same root key twice under two encodings' is generated as one raw Ed25519 key written once as ssh-ed25519 and once as sk-ssh-ed25519 (rule 1 leaves an Ed25519 key a single encoding per type).

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ17: A topology window over 400 days is given lifetime_exceeded (step 9), as for the other objects with a cap.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ18: Documentation ranges are read as 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32 and 3fff::/20 (RFC 9637); section 2 names the class, not the list.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ19: An IPv6 address with an embedded dotted quad is canonical only in the IPv4-mapped form (RFC 5952 section 5); `[fd00::10.0.0.1]` is refused as non-canonical, and `[::a00:1]` is refused as IPv4-compatible.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ20: Bundle contexts add `node` (this node), `version` (the running binary) and `bundle_high_water` (the persisted serial); `topologies` is the pinned topology chain, oldest first.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md

### VQ21: A `fleet` member inside the policy ('no fleet: the wrapper carries scope') is read as field_invalid, not as an unknown non-critical member.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ22: The re-sign check is run with op `verify` and `args.prior` holding the predecessor bundle; the vectors assume no maintainer signature on the commit, which a vector cannot carry.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md

### VQ23: A policy `listen` address absent from the member's topology `listen` is read as field_invalid (a member rule, step 7); target_invalid is kept for breaks of the address grammar.

- Status: resolved (2026-12-06 14:51)
- Context: status: open
- Considered options: A policy `listen` address absent from the member's topology `listen` is read as field_invalid (a member rule, step 7); target_invalid is kept for breaks / the address grammar
- Decision outcome: "field_invalid", because a field limit at step 7; target_invalid stays precise for grammar breaks

### VQ24: The `templates` member of an acceptance is generated as `id`, `path` (array of node id), `to` (rule id); section 7 says 'as in section 6', which describes them only in prose.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Considered options: The `templates` member / an acceptance is generated as `id`, `path` (array / node id), `to` (rule id); section 7 says 'as in section 6', which describes them only in prose
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ25: An acceptance whose `peer` is its own `fleet` is read as field_invalid; section 7 does not list it.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ26: A `peer_egress` value that breaks the address rules is given target_invalid, as for targets.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in

### VQ27: The tombstone sequence loads acceptances directly; section 17.4 says the third step is 'a bundle with serial 3', which needs a bundle per step. The high-water rule is the same either way.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md

### VQ28: The `enrolment` role carries no `uv` member; the generator reads section 18 ('an enrolment sk signature without user verification') as the role always requiring uv, and signs with presence and verification.

- Status: resolved (2026-12-06 14:53)
- Context: status: open
- Decision outcome: "optional uv member on role objects; enrolment defaults to true; a fleet may set false deliberately", because operator: capable by policy, secure by default

### VQ29: Holder contexts carry `acceptances` (envelopes in force), from which a peer holder's `peer_enrolment` is taken.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: inward-facing vector convention, cheaply reversible; draft 4 states it as written in COVERAGE.md

### VQ30: A holder `fleet` names the person's home fleet, so a peer's holder is legitimate; the generic `wrong-fleet` vector uses a fleet with no acceptance in force, which the generator reads as wrong_fleet.

- Status: resolved (2026-12-06 14:48)
- Context: status: open
- Decision outcome: "keep the generator's reading", because default: only coherent reading of the spec text (precedent or contradiction fix); draft 4 writes it in


## Second loop: VQ31 to VQ37 (2026-12-06)

Readings made while generating the ticket, certificate and peer vectors, decided in a second review the same
day. VQ35 and VQ36 were asked; the other five are vector conventions or forced readings and keep the generator's
reading.

| # | Reading | Outcome | Where in draft 4 |
|---|---|---|---|
| VQ31 | Auth contexts carry `bundle`; op `auth` gives `sid`, `user_sig` and `source` in args; the SSH user name is the certificate's principal | keep the generator's reading | 17.5 |
| VQ32 | `ticket-v1@EXTDOM` is spelled literally until the domain is registered | keep (forced until OD-7) | 13 |
| VQ33 | Source addresses are compared as canonical literals | keep (only coherent reading) | 2 |
| VQ34 | An `auth` vector without `user_sig` is a public-key query, accepted when 13.1 steps 1 to 4 pass | keep the generator's reading | 17.5 |
| VQ35 | Who signs a break-glass certificate | operator: an issuer CA, marked by the `break-glass-v1` extension; the manifest `break_glass` role is dropped and a peer CA may not issue one (`break_glass_scope`). Accepted cost: the issuer can mint emergency access, bounded by the bundle's `break_glass` rules, `max_after_s`, one node and a single-use nonce | 4.1, 13, 16 |
| VQ36 | A peer CA known only from persisted acceptance state | operator: `acceptance_missing` (the log names the withdrawal) | 6.1 |
| VQ37 | The floor sequence uses op `set_clock`; a later `now` below the floor is `clock_regress` | keep the generator's reading | 17.5 |
