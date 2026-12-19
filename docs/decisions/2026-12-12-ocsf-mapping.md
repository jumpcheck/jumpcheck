# OCSF mapping table, version 1, and the Jumpcheck OCSF extension (J7)

Status: proposed 2026-12-12, revised the same day after a red team (12 findings, all taken; see the end). Operator
decision 2026-12-12: leaves with no OCSF core class go out through an own OCSF extension, not through `unmapped` and
not withheld. Needed for Q1 (SPEC-formats 14, `map`) and so for the format freeze (W1, W3).

## Sources (read 2026-12-12)
- OCSF 1.10.0 classes from the schema API: `https://schema.ocsf.io/api/1.10.0/classes/<name>` for authentication
  (3002), authorize_session (3003), ssh_activity (4007), tunnel_activity (4014), detection_finding (2004); objects
  `metadata`, `extension`, `evidences`, `finding_info`; class `base_event` for `type_uid`.
- Extension registry and rules: `github.com/ocsf/ocsf-schema` `extensions.md`, `CONTRIBUTING.md`,
  `extensions/README.md`; patching core classes: `github.com/ocsf/ocsf-docs` `articles/patching-core-using-extensions.md`.
- Amazon Security Lake custom sources accept OCSF 1.3 and earlier (`docs.aws.amazon.com/security-lake/latest/userguide/custom-sources.html`).

What the sources settle:
- `type_uid` = `class_uid * 100 + activity_id` (base_event: "Producers and mappers must compute this"); its type is
  Long.
- `metadata.extensions` (array of `extension`: `name`, `uid` as a string, `version` required) names the extensions a
  record uses; `metadata.extension` is deprecated since 1.1.0.
- Extension uids are registered in `extensions.md` by a pull request; vendor uids count down from 999, which is the
  registry's shared `dev` entry. No private-use range is documented.
- An extension may patch a core class or `base_event` with new attributes.

Not settled, marked [M]: the class uid of an extension class is inferred from the Windows extension (uid 2:
`registry_key_activity` = 201001, `prefetch_query` = 205019), i.e. `E * 100000 + category_uid * 1000 + n`; no document
states it. With a vendor uid near 999, `type_uid` is about 9.9e9: a Long, as the schema says, but above a 32-bit
column. The API lists `cloud` and `osint` as required on every class read; that looks profile-driven. All three are
settled by the OCSF validator and one column-store load before the freeze.

## Decisions proposed
1. **Extension** `jumpcheck`, version `1.0.0`, uid E. **The table version carries E**: `map` 1 is this table with the
   `dev` uid 999 and is a pre-release mapping (the export leaf and every statement say so; a production sink refuses
   `map` 1 unless configured as a lab sink). Registering a vendor uid (pull request to `ocsf/ocsf-schema` from a
   company address, after the name clearance) makes `map` 2 with the same shape and new numbers. No `ocsf_ext_uid`
   leaf member: the uid follows from `map`.
2. **Three patched attributes**, all optional objects on `base_event`: `jumpcheck` (the section 14 extension, as
   is), `jumpcheck_ctx` (structured Jumpcheck values with no OCSF home, typed as in section 10.3) and `jumpcheck_raw`
   (base64 values, never decoded). On Detection Finding, `jumpcheck_evidence` is an array of section 14 extensions,
   one per evidence leaf, and `jumpcheck` is absent.
3. **No `unmapped`.**
4. **One leaf, one record**, plus controller detections (Q7, Q15), which are Detection Findings derived from leaves.
5. **Strings (Q8, L4).** Leaf strings are already printable ASCII without `\` (JCS-S, section 1.1.2); raw bytes exist
   only in base64 members. A base64 member is never decoded: it goes as is into `jumpcheck_raw`. OCSF string
   attributes take only members whose spec type is an id, enum, principal, approver id, target, address,
   fingerprint, digest or time. Free text (`reason_ref`, the T2 `reason`) is not exported.
6. **Tiers.** T2: clear values. T1: per-reader pseudonyms (SPEC-opener 5) for every value that names a person, a key
   or a credential, a ticket or a session: principal, `iss`/`sub`, approver ids, `key_fp`, `holder_key_fp`,
   `tid_hash`, `sid`. Not exported at T1 at all: `src`, `src_claimed`, `serial`, `ca_fp`, `query_hash`,
   `payload_digest`, `cert`/`host_key` material, `user_raw`, `client_version`. Section 14's T1 list grows by approver
   ids and `sid` (`sn1:`), and its honest limits add `request_id` and `export_id` as reader-independent join keys.
7. **Ticket ids** leave only as `tid_hash` (T2) or its `tn1:` pseudonym (T1), never the ticket id (section 14).
8. **What by-value verification covers (Q1).** `jumpcheck-verify record` with `leaf_key` recomputes the record from
   the opened leaf and this table and compares by value every member except `metadata.product.version` and
   `metadata.logged_time` (producer context, not leaf content); everything else comes from the leaf and the table
   (severity is fixed per row). T1: the reader holds no leaf key and no salt, so a T1 record proves existence and
   position only, as section 14 already says; an altered T1 record is caught only by a holder of the leaf key and
   the salt (the opener, or an auditor bundle plus the opener's salt for that reader). **Operator 2026-12-12:** Q1 is
   met for T2 records and auditor bundles; T1 is limited as stated, and `jumpcheck-verify record` says so on every
   T1 record.

## Common members (every record)
| OCSF | From |
|---|---|
| `time` | record `t` * 1000 (OCSF time is milliseconds; every Jumpcheck time is seconds) |
| `metadata.version` | `1.10.0` |
| `metadata.product` | `name` `Jumpcheck`; `version` producer context, not compared |
| `metadata.uid` | `<log>:<leaf_index>` |
| `metadata.extensions` | `[{"name":"jumpcheck","uid":"<E>","version":"1.0.0"}]` |
| `class_uid`, `category_uid`, `activity_id`, `type_uid` | per row; `type_uid` computed |
| `severity_id` | per row |
| `status_id`, `status_code` | from `ok` and `reason` where the leaf has them: 1 Success, 2 Failure |
| `device.uid` | the node id for node logs (the log id), absent for `ctl` and opener logs |
| `jumpcheck` | section 14 |

## Rows: every member placed or marked "not exported"
Notation: `X` = not exported; T1 values pseudonymised per decision 6.

**`auth_ok` -> 3002 Authentication, 1 Logon, Success, severity 1.** `sid` -> `session.uid`; `principal` ->
`user.name`; `key_fp` -> `user.credential_uid`; `serial` -> `certificate.serial_number` (T2); `alg`, `kex`, `pred`,
`via`, `front`, `hop` -> `jumpcheck_ctx`; `src` -> `src_endpoint.ip` (T2); `src_claimed`, `user_raw`,
`client_version` -> `jumpcheck_raw` (T2); `ca_fp` -> `jumpcheck_ctx` (T2); `cert`, `user_sig`, `host_sig`,
`host_key` X; `is_remote` true; `auth_protocol` `SSH certificate`, `auth_protocol_id` 99.

**`ticket_use` -> 3003 Authorize Session, 1 Assign Privileges, status from `ok`, severity 1 (2 if refused).**
`sid` -> `session.uid`; `holder_key_fp` -> `user.credential_uid`; `scope` -> `privileges[0]`; `reason` ->
`status_code`; `ticket_id` -> `jumpcheck_ctx.tid_hash` (hashed per section 14); `seg`, `origin` -> `jumpcheck_ctx`;
`approvers` -> `jumpcheck_ctx.approvers` (approver ids, pseudonymised at T1).

**`open_ok` -> 4014 Tunnel Activity, 1 Open, Success, severity 1.** `sid` -> `session.uid`; `ch` ->
`connection_info.uid`; `target` -> `dst_endpoint` (`ip` and `port`, or `hostname` and `port`); `rule`, `rule_kind`,
`scope`, `origin`, `view_enforced` -> `jumpcheck_ctx`; `ticket_id` -> `jumpcheck_ctx.tid_hash`; `tunnel_type`
`SSH direct-tcpip`, `tunnel_type_id` 99.

**`open_refused` -> 4014 Tunnel Activity, 1 Open, Failure, severity 2.** (Was 4007 in the first draft: an open and
its refusal belong in one class.) `sid` -> `session.uid`; `reason` -> `status_code`; `target_raw` ->
`jumpcheck_raw` (T2); `rule` -> `jumpcheck_ctx`.

**`close` -> 4014 Tunnel Activity, 2 Close, Success, severity 1.** `sid`, `ch` as in `open_ok`; `bytes_in`,
`bytes_out` -> `traffic`; `dur_ms` -> `duration` (milliseconds); `reason` -> `status_detail`.

**`break_glass` -> 2004 Detection Finding, 1 Create, severity 4.** `finding_info.uid` = `<log>:<leaf_index>`,
`finding_info.title` `break-glass session`; `sid`, `rule`, `after_s` -> `jumpcheck_ctx`; `key_fp` -> `jumpcheck_ctx` (T1 pseudonym); `ca_fp`, `serial` ->
`jumpcheck_ctx` (T2); `jumpcheck_evidence` = this leaf.

**Controller detections (Q7, Q15) -> 2004 Detection Finding, 1 Create, severity 4 for binding detections, 3 for
behavioural ones.** `finding_info.uid` = the detection id, `finding_info.title` the detection code (non-holder key,
outside window or target set, self-approval, break-glass, first-seen target, approval or denial burst, off-hours);
`jumpcheck_evidence` = one section 14 extension per evidence leaf. By-value check: each evidence entry verifies
against its leaf; the finding's own members are controller assertions and say so.

**`suppressed` -> extension Refusal Summary (category 1, n 3), 1 Summarize, severity 2.** `reason` ->
`status_code`; `count` -> `count`; `from`, `to` -> `start_time`, `end_time` (* 1000); `sid` -> `session.uid`.

**`bundle_apply` -> extension Policy Bundle Apply (1, 1), 1 Apply, status from `ok`.** `serial`, `digest`,
`policy_hash`, `manifest_serial`, `topology_serial`, `prev_serial`, `approval_seq`, `grant`, `deny_hw` ->
`jumpcheck_ctx`; `reason` -> `status_code`.

**`node_event` -> extension Node Event (1, 2): 1 Start, 2 Clock Regress, 3 Time Reset, 4 Listen Retry, 5 Audit Low,
6 Epoch.** `detail` -> `jumpcheck_ctx.detail` (uint and id values only, as in the leaf).

**`approval` -> extension Access Approval (3, 1): 1 Approve, 2 Deny.** `approver` -> `actor.user.uid`; `type` ->
`jumpcheck_ctx`; `principal` -> `user.name`; `ticket_id` -> `jumpcheck_ctx.tid_hash`; `seg`, `rule`, `request_id` ->
`jumpcheck_ctx`; `payload_digest` -> `jumpcheck_ctx` (T2); `reason_ref`, `payload`, `sig` X.

**`evidence_read` -> extension Evidence Read (6, 1), 1 Read.** `principal` -> `actor.user.name`; `reader.iss`,
`reader.sub` -> `jumpcheck_raw` (base64, T2; pseudonyms at T1); `tier`, `surface`, `logs`, `from_idx`, `to_idx`,
`request_id` -> `jumpcheck_ctx`; `second` -> `jumpcheck_ctx` (approver id); `query_hash` -> `jumpcheck_ctx` (T2);
`receipt`, `reason`, `second_approval` X.

**`export` -> extension Evidence Export (6, 2), 1 Export.** All members -> `jumpcheck_ctx`.

**`opening` and `answer` -> extension Evidence Opening (6, 3): 1 Open, 2 Answer.** All members -> `jumpcheck_ctx`
(`receipt` is a digest here and is exported).

Not leaves, not exported: epoch key files, read receipts, read approvals, certificates and signatures. They are proof
material for `jumpcheck-verify`, reachable through the leaf.

## Open before acceptance
- OCSF validator run on one record per row with the extension loaded; one Parquet load with `type_uid` as Long.
- Security Lake takes only OCSF 1.3 and earlier for custom sources: a 1.3 profile is cut from v1 unless a user needs
  it.
- Register the uid after the name clearance (operator 2026-12-12); that is `map` 2. Until then `map` 1, uid 999.
- Done 2026-12-12: SPEC-formats 14.1, `jumpcheck-verify record`, and 53 vectors over every row of the table (valid
  at t2 by value and at t1, T1 leaks refused, by-value mismatches, a base64 member decoded into a string refused,
  clear opener-log leaves compared by value without a key, a controller detection over two leaves).

## Red team 2026-12-12 (12 findings) and where each went
1 T1 leaks of `src`, approver ids, `serial`, `ca_fp`: decision 6. 2 ticket id against section 14: decision 7.
3 `query_hash`, `payload_digest` dictionary-able; `request_id` joins: decision 6. 4 base64 and free text into
strings: decision 5. 5 values needing outside state; T1 cannot detect alteration: decision 8 and the common table
(no hostname). 6 `ocsf_ext_uid` not a leaf member: dropped (decision 1). 7 `dev` uid and `map` 1: decision 1.
8 `type_uid` width: sources, validator and Parquet check. 9 `certificate.fingerprints` misuse, `user.uid` = key:
`user.credential_uid`, `ca_fp` in `jumpcheck_ctx`. 10 refused opens in another class: 4014 Failure. 11 the three
attributes and Detection Finding evidence: decision 2 and the detections row. 12 incomplete table, missing `ch`,
time units: every member placed, units stated.
