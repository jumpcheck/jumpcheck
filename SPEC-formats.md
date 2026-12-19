# Wire formats (draft 6, 2026-12-06): for the phase 1b freeze, ready for the outside paper review

Rule (W1): no code reads or writes an object that is not specified here with committed vectors. Formats are
Jumpcheck's own; KeyClerk's edge protocol is prior art only. Draft 2 replaced draft 1 completely: it
applied the 18 must-change items of an internal review (findings SF-1 to SF-37) and recorded
each answer in section 19. Draft 3 applies the operator decisions OD-1 to OD-12 of 2026-12-06 (section 0); every
change is listed in section 24. Draft 4 states what the conformance vectors had to decide (VQ1 to VQ37) and fixes the
spec text the red team of 2026-12-06 found ambiguous; every change is listed in section 25. Draft 5 folds in
generator readings 38 to 40 and the approver-flow decisions AQ1 to AQ6 of 2026-12-06
(`docs/decisions/2026-12-06-approver-flow.md`); every change is listed in section 26. Draft 6 folds in generator
readings 41 to 49 and the fixes F8 to F10 found while building the leaf, auditor-bundle and read-receipt verifiers
and the scripted demo; every change is listed in section 27. Marks: [M] = from memory, to be confirmed by a test before the freeze; "reserved" =
specified now, built only when its ADR is accepted (ADR-0016 for everything about browser origin); `EXTDOM` = the
project-owned DNS name of the global extension namespace, registered after the name check (OD-7); the freeze waits
for it.

Contents: 0 operator decisions, 1 conventions, 2 identifiers, 3 algorithms and agility, 4 fleet manifest and
topology, 5 bundle, 6 ticket, 7 acceptance, 8 heartbeat, 9 time reset, 10 audit leaf and read receipt, 11 checkpoint
and cosignature, 12 delegation, 13 user certificate profile, 14 export record extension, 15 effective-access record,
16 reason-code registry, 17 vectors, 18 holder registry, 19 decisions after review, 20 deferred findings, 21 changes
to JCS-S since draft 1, 22 follow-ups outside this file, 23 implied acceptance-criteria changes, 24 changes since
draft 2, 25 changes since draft 3.

## 0. Operator decisions (2026-12-06)

The operator decided OD-1 to OD-12 on 2026-12-06. Outcomes and rationale are in the record,
[`docs/decisions/2026-12-06-formats-od.md`](docs/decisions/2026-12-06-formats-od.md); each row links it. Seven choices were confirmed as drafted,
five changed the format (section 24 lists every change).

| # | Result | Outcome | Where |
|---|---|---|---|
| [OD-1](docs/decisions/2026-12-06-formats-od.md) | confirmed | a holder registry: every holder key is enrolled in a `jumpcheck-holder-v1` object signed by `k` keys of the manifest role `enrolment`, never by the issuer; the node checks it | 18, 6.1 |
| [OD-2](docs/decisions/2026-12-06-formats-od.md) | confirmed | approver keys live only in the root-signed manifest; the bundle's `approver_set` selects from them (removal is fast, adding is a root ceremony) | 4.1, 5 |
| [OD-3](docs/decisions/2026-12-06-formats-od.md) | changed | one `ctl` log per fleet (controller-written, witnessed, key pinned in the manifest), plus a reader-signed read receipt for every read above T0 | 10, 10.6, 18 |
| [OD-4](docs/decisions/2026-12-06-formats-od.md) | confirmed | one principal per certificate, one person per principal; no role or group certificates | 13 |
| [OD-5](docs/decisions/2026-12-06-formats-od.md) | confirmed | every open needs an approved ticket; standing access is a long-lived approved ticket, and the label is derived from the window (`standing_after_s`, default 86400, a parameter) | 6, 15 |
| [OD-6](docs/decisions/2026-12-06-formats-od.md) | changed | Ed25519 session keys and certificates; a P-256 session certificate is allowed only for a browser-origin session (fallback for browsers without WebCrypto Ed25519); passkey P-256 inside the delegation as before | 3, 3.1, 12, 13 |
| [OD-7](docs/decisions/2026-12-06-formats-od.md) | changed, split | `EXTDOM` names only the global extension namespace (a project-owned domain, registered after the name check; the freeze waits). The checkpoint origin is per fleet, under a domain the fleet owns, pinned in its manifest and unique through the fleet id. Trust stays per fleet | 4.1, 4.3, 11, 12.2, 13 |
| [OD-8](docs/decisions/2026-12-06-formats-od.md) | confirmed | hop groups, members and pinned addresses live in a `topology` object signed by an offline manifest role `topology`, below the root and ranked above the bundle key | 4.2 |
| [OD-9](docs/decisions/2026-12-06-formats-od.md) | confirmed | a v1 ticket crosses at most two fleets; browser origin is local-fleet only; a fleet's exit addresses are pinned in an `exit` rule of its own bundle | 5, 6 |
| [OD-10](docs/decisions/2026-12-06-formats-od.md) | changed | the `timereset` role may hold software Ed25519 keys as well as sk keys, kept offline by policy and never on the controller; `k` 1 or 2 | 4.1, 9 |
| [OD-11](docs/decisions/2026-12-06-formats-od.md) | confirmed | erasure of an epoch is deleting every copy of its key file, which sits outside the hashed log; the leaf holds only a commitment | 10 |
| [OD-12](docs/decisions/2026-12-06-formats-od.md) | changed | the witness quorum `k` is the operator's choice (1 to n), set in the manifest; `k` <= n/2 is allowed, labelled, and reported as the warning `quorum_below_majority` | 4.1, 11, 16 |

## 1. Conventions

### 1.1 One canonical encoding: JCS-S
Every Jumpcheck-defined object is a JSON text in **JCS-S**: the output of RFC 8785 (JCS), restricted further. The
table is unchanged from draft 1; sections 1.1.1 to 1.1.3 are new and make it testable (every change is listed in
section 21).

| Rule | JCS-S |
|---|---|
| Text | UTF-8 bytes, all in the range 0x20-0x7E; no BOM, no trailing newline, no whitespace between tokens |
| Strings | no `"`, no `\`, no control characters, so no escape sequence ever appears; other limits per field |
| Numbers | unsigned integers only, 0 to 2^53-1, decimal, no sign, no leading zero, no fraction, no exponent |
| Literals | `true`, `false`; `null` is never used (an absent optional member is omitted) |
| Objects | member names match `[a-z][a-z0-9_]{0,31}`, unique, sorted by byte order; at most 64 members |
| Arrays | order is significant and signed; a set-valued array is sorted ascending and unique where its field says "set" |
| Depth | at most 6 levels of nesting |
| Binary | `b64`: RFC 4648 section 4 base64 with padding, canonical (no stray bits); never base64url, never hex |

Consequences. A JCS-S text is its own canonical form: an acceptor checks canonicity while parsing and never
serialises. **The signed bytes are the stored blob.** A verifier checks the signature over the bytes as received,
then parses those same bytes; it never re-serialises before or after verification. Every identifier of an object
(digest, `prev`, `grant_id`, `policy_hash`) is taken over payload bytes, never over envelope bytes: envelopes are
unsigned and malleable (SF-34). Text that comes from the network or from another system (SSH user name, client
version, a refused target string, identity-provider subject, target account) is never stored as a string: it is
stored as `b64` of at most the stated number of raw bytes (L4, Q8, SF-10).

Why JCS-S and not SSH wire encoding or a TLV (confirmed by the review, section 19 answer 1):
- Third parties must verify evidence with their own code and stock tools (V1, Q2). A JSON text signed with SSHSIG is
  checked with `ssh-keygen -Y verify`, `sha256sum` and any JSON reader; a private TLV needs our parser.
- Every producer that has a JCS library emits valid objects; every acceptor needs only a strict subset parser (about
  300 lines, no floats, no escapes, no Unicode tables), small enough to fuzz and to audit inside the monitor (X3).
- The known JSON traps are closed by the restriction, each with a vector: duplicate keys, key order, whitespace,
  number forms, escapes and non-ASCII (section 17).
- Cost accepted: base64 overhead on binary members, and a JSON acceptor in the trust base. Objects fixed by other
  standards keep their own encoding and are carried as opaque `b64`: OpenSSH certificates and signatures (SSH wire),
  the C2SP checkpoint (note text), WebAuthn authenticator data and client data (as the browser emitted them).

#### 1.1.1 Grammar (ABNF, RFC 5234; all literals are case-sensitive)

```
text    = object
value   = object / array / string / number / %s"true" / %s"false"
object  = "{" [ member *( "," member ) ] "}"
member  = name ":" value
name    = DQUOTE lower *31( lower / DIGIT / "_" ) DQUOTE
array   = "[" [ value *( "," value ) ] "]"
string  = DQUOTE *char DQUOTE
char    = %x20-21 / %x23-5B / %x5D-7E
number  = "0" / ( %x31-39 *DIGIT )
lower   = %x61-7A
```

Beyond the grammar: a number is at most 9007199254740991 (a longer run of digits is out of range, not malformed);
the names of one object are unique and strictly ascending in byte order; an object has at most 64 members; depth is
at most 6. The top level is an object. An empty object, an empty array and an empty string are valid JCS-S; whether
a field accepts them is a schema rule (step 7).

#### 1.1.2 The single-pass acceptor (normative)
An acceptor reads the bytes once, left to right, and stops at the **first offending byte**. The code depends only on
that byte and its position in the grammar, so a streaming parser and a two-pass parser give the same verdict. The
offset of that byte (from 0) is reported with the code; `encoding` vectors compare it (section 17.3).

| Position | Offending byte or condition | Code | Offset reported |
|---|---|---|---|
| outside a string, anywhere (also after the final `}`) | 0x20, 0x09, 0x0A or 0x0D (JSON whitespace) | `enc_not_canonical` | that byte |
| anywhere | any other byte below 0x20, 0x7F, or a byte at or above 0x80 | `enc_invalid` | that byte |
| inside a string or a name | `\` | `enc_not_canonical` | that byte |
| start of text | empty input, or a first byte that is neither `{` nor whitespace (a leading whitespace byte is the whitespace row: `enc_not_canonical` at 0, VQ4) | `enc_invalid` | 0 |
| after the final `}` | any byte that is not whitespace | `enc_invalid` | that byte |
| start of a value | `-` (a sign: JSON, but not JCS-S) | `enc_not_canonical` | that byte |
| start of a value | `+`; `n` (as in `null`); any other byte that starts no value | `enc_invalid` | that byte |
| inside `true` or `false` | a byte that does not continue the literal | `enc_invalid` | that byte |
| number | a digit after a leading `0` | `enc_not_canonical` | that digit |
| number | `.`, `e` or `E` after the digits | `enc_not_canonical` | that byte |
| number | a value above 9007199254740991 (well-formed digits, out of range) | `field_invalid` | first digit of the number |
| member name | not matching `name` (upper case, empty, longer than 32, first character not a letter) | `enc_invalid` | first byte that breaks `name` |
| member name | the 65th member of one object | `size_exceeded` | opening quote of the name |
| member name | equal to **any** earlier name of the same object | `enc_duplicate_key` | opening quote of the name |
| member name | not greater than the previous name (and not a duplicate) | `enc_not_canonical` | opening quote of the name |
| `{` or `[` | it would be the 7th open container; the top-level object counts as the first | `enc_too_deep` | that byte |
| anywhere else | any other break of the grammar (missing `:` or `,`, trailing comma, end of input inside a value) | `enc_invalid` | that byte, or the input length at end of input |

The four name checks run in the order of the table: grammar, count, duplicate, order. So the names `"a","b","a"` give
`enc_duplicate_key`, not `enc_not_canonical`. The acceptor never looks at what a string holds: base64, identifiers
and limits belong to the schema step.

#### 1.1.3 Schema-level checks on values (step 7 of section 1.4)
The parser cannot know which strings are base64, so these checks run per field type at step 7. This is the one place
where `enc_*` codes are produced after step 4 (SF-11):

| Type | Check, in this order | Code |
|---|---|---|
| `b64` | a character outside `A-Z a-z 0-9 + / =`; `=` anywhere except as the last one or two characters; a count of data characters that is 1 modulo 4; more `=` than the data characters need | `enc_invalid` |
| `b64` | fewer `=` than needed (unpadded); non-zero stray bits in the last data character | `enc_not_canonical` |
| `b64` | decoded length above the field's cap | `size_exceeded` |
| `b64` | decoded length not the fixed length the field states, or zero where the field needs content | `field_invalid` |
| string | longer than its limit (default 128 characters; the default never applies to `b64`) | `size_exceeded` |
| string | outside the field's grammar (section 2) | `field_invalid` |
| set | not strictly ascending in byte order (so also: an element twice); `crit` alone reports `crit_invalid`, at step 6 | `enc_not_canonical` |
| array | more elements than its cap (default 1024 where the field states none) | `size_exceeded` |

Every `b64` member in this document states a cap in **decoded bytes**, never in base64 characters (SF-9); a string
limit counts characters, which in JCS-S are bytes. Examples: `QQ==` is accepted, `QR==`
(stray bits) and `QQ` (unpadded) are `enc_not_canonical`, `Q===` is `enc_invalid`.

### 1.2 Signature envelope
All signatures on JCS-S objects are SSHSIG (OpenSSH PROTOCOL.sshsig) with a per-object namespace and hash `sha512`,
except the passkey signature of a delegation (type `webauthn`, section 12) and a KeyClerk approval proof (type
`keyclerk`, section 6.4).

- **At rest, standalone**: `<name>.json` holds the payload bytes; `<name>.json.sig` (and `.sig.2` ...) holds one
  armored SSHSIG each. `ssh-keygen -Y verify -n <namespace> -f allowed_signers -I <role>@<fleet> -s x.json.sig < x.json`
  verifies it; `jumpcheck-verify signers` derives `allowed_signers` from a manifest. That stock `ssh-keygen` accepts
  `sk-ssh-ed25519` SSHSIG signatures is [M] and is tested before the freeze (section 22).
- **In transit and embedded**: the envelope, itself JCS-S and unsigned:

| Field | Type | Req | Limits |
|---|---|---|---|
| `payload` | b64 | yes | the exact payload bytes; cap per object (section 1.6) |
| `sigs` | array of sig | yes | 1 to 16; order free |
| sig.`t` | enum | yes | `sshsig`, `keyclerk`, `webauthn` |
| sig.`sig` | b64 | for `sshsig` | binary SSHSIG blob (the armor's content), at most 512 bytes |
| sig.`proof` | b64 | for `keyclerk` | KeyClerk approval proof, at most 2048 bytes (section 6.4) |
| sig.`key`, `authdata`, `cdj`, `sig` | b64 | for `webauthn` | section 12.1; only in a delegation envelope |

The envelope carries no key hint that the verifier trusts: the key inside the signature must be byte-equal to a key
in the verifier's context. Envelope errors (not JCS-S, an unknown or missing member, a member that does not belong
to the entry's `t`, an unknown `t`) are refused at step 2. An envelope is unsigned, so it is parsed before any
signature check: it and the ticket container are the whole pre-signature JSON surface, and their schemas are fixed
here for that reason.

**Signature entries are classified, never trusted one by one (SF-7).** Each entry falls into exactly one class, tested
in this order:

| Class | Condition | Code when no entry is valid |
|---|---|---|
| `malformed` | framing: the blob does not parse as its type (SSHSIG magic, version other than 1, non-empty reserved field, a bad length, trailing bytes, a public key that does not parse or has trailing bytes) | `enc_invalid` |
| `algorithm` | key type not allowed for this object (section 3), signature format not the one of the key type, or hash not `sha512`. A key type the verifier does not know at all is `algorithm`, not `malformed`: its layout is unknown, so it cannot be judged malformed | `sig_algorithm` |
| `namespace` | the SSHSIG namespace is not the object's | `sig_namespace` |
| `unknown` | the key is not in the union key set of this namespace in the verifier's context (section 1.4 step 3) | `sig_key_unknown` |
| `presence` | an sk signature without the user-presence flag, or without user verification where the role needs it; read from the flags before any signature math | `sig_no_presence` |
| `bad` | the signature does not verify over the payload bytes (section 3.1) | `sig_invalid` |
| `valid` | everything above passes | |

Rules: an entry that is not `valid` is ignored and counted in a diagnostic; it never refuses an object that has
enough valid signatures (an appended RSA or junk signature is not a denial of service). Two valid entries by one key
count once. If no entry is `valid`, the object is refused with the code of the furthest class that any entry
reached, the table read from the bottom: `bad`, then `presence`, `unknown`, `namespace`, `algorithm`, `malformed`.
Thresholds and "the right key for this content" are bindings, checked at step 11. The hash is `sha512` only;
`sha256`, which SSHSIG also allows, is class `algorithm`.

Armor is used only for standalone `.sig` files, never inside an envelope. It is read strictly: LF line ends only,
the exact lines `-----BEGIN SSH SIGNATURE-----` and `-----END SSH SIGNATURE-----`, base64 lines that are not empty
and at most 76 characters, every line ended by one LF (the footer's too), nothing before the header and nothing after
the footer's LF; anything else (a CR anywhere, a missing final LF) is `enc_invalid`. The decoded blob has the cap of
`sig.sig` (512 bytes, `size_exceeded`). A reader that accepts both forms tells them apart by the first five bytes:
`-----` is armor, anything else a binary blob (VQ6).

### 1.3 Common members and the critical-field rule (W3)
Every payload has `v` (uint, the object version, 1), `typ` (string, equal to its namespace) and `fleet`.
- `typ` repeats the namespace inside the signed bytes: a signature moved to another namespace fails at the SSHSIG
  layer, and a payload presented as another object fails at `typ` (W2, two layers; the third is the per-role key set).
- A member defined in this document is **known**. Its "Crit" column says what a receiver does when it cannot enforce
  the member's value: `C` = refuse the object; `-` = informational, may be ignored.
- A member not defined here is **unknown**. An unknown member whose name is listed in `crit` causes refusal with
  `unknown_critical`; any other unknown member is ignored but stays in the signed bytes.
- `crit` (optional, set of member names, at most 16) lists member names of the same JSON object only; nested objects
  (rules, members, deny entries) carry their own `crit`. Every name in `crit` must be present as a member and must
  not be a v1-known name, else `crit_invalid`. v1 producers emit `crit` only for extensions.
- An unknown enum value in a `C` member is refused with `field_invalid`.

### 1.4 Fixed verification order
Reason codes are deterministic because checks run in this order and stop at the first failure. Draft 1's step 3
needed the payload before it was parsed; the order below does not (SF-7).

1. Size cap of the outer blob (`size_exceeded`).
2. Envelope parse and envelope schema (`enc_*`, `size_exceeded`).
3. Signatures over the payload bytes: classify every entry against the **union key set** of the object's namespace in
   the verifier's own state (table below); at least one entry must be `valid` (codes per section 1.2).
4. Payload parse as JCS-S (`enc_*`).
5. `typ`, then `v`, then the manifest's `min_ns` (`type_mismatch`, `version_unsupported`).
6. `crit` (`crit_invalid`, `unknown_critical`).
7. Members: the members present, in order of appearance (nested objects depth first), each for type, base64, limits
   and grammar; then absent required members; then the cross-member rules that need no state, in the order of the
   object's table (`field_invalid`, `enc_*` for base64 and sets only, `size_exceeded`, `field_missing`,
   `target_invalid`).
8. Scope: `fleet`, then node or group (`wrong_fleet`, `wrong_node`).
9. Time (`not_yet_valid`, `expired`, `lifetime_exceeded`).
10. State: serials, high-water marks, nonces (`serial_*`, `manifest_chain`, `reset_*`).
11. Bindings and object rules, in the order of the object's refusal table. Signer bindings come first: the valid
    signers must be the right keys for this content (`sig_key_binding`) and reach the required count (`sig_threshold`,
    or the approval codes for a ticket).

No state changes (high-water mark, floor, nonce, replay set) before step 11 has passed. The payload parser sees only
bytes that at least one key of the expected set signed. The key set comes from the verifier's own state (pinned
genesis, manifest, topology, bundle), never from the object under test.

| Namespace | Union key set at step 3 | Signer binding at step 11 |
|---|---|---|
| manifest | root keys of the stored manifest; for the genesis manifest step 3 is replaced by the genesis digest pin (section 4.1) | `root.k` of the stored roots and `root.k` of its own roots |
| topology | manifest role `topology` | `k` distinct keys |
| bundle | manifest role `bundle`, plus the keys of approvers of type `agent` | a `bundle` role key, or the agent whose subject is this node |
| ticket segment | keys of the bundle's `approver_set`, the manifest's KeyClerk keys, and `peer_approvers` of acceptances in force | the rule at this position (section 6.1) |
| acceptance | manifest role `federation` | one key |
| holder | manifest role `enrolment`, plus `peer_enrolment` of acceptances in force | `k` distinct keys of the role of the holder's `fleet` |
| heartbeat | host keys of all members in the stored topology | the host key of `node` |
| auth_ok record (`host_sig`, a record member, not an envelope; section 10.3) | the host key in the record, whose fingerprint the stored topology pins for the log's node | that key (N10) |
| time reset | manifest role `timereset` | `k` distinct keys |
| read receipt | the keys whose fingerprint a holder object in force registers with kind `reader` (section 18) | the key registered for the payload's `reader` (section 10.6) |
| delegation | the one `webauthn` entry; its key is bound at step 11 (section 12.3) | the registered passkey of the ticket's holder |

### 1.5 Time
- `time` is an unsigned integer, seconds since the Unix epoch, UTC, in the range 1700000000 to 4102444800.
- Skew: `skew_s` from the bundle (0 to 300, default 60). A lower bound `nb` holds when `now + skew_s >= nb`; an upper
  bound `na` holds when `now < na + skew_s`. Live channels are reaped on the monotonic clock at `na + skew_s` (Z1, S7).
- Time floor: a persisted value `F`. It starts at the build time. Applying a bundle sets `F = max(F, issued)`. While
  the host reports an authenticated, synchronised clock (heartbeat flags `time_unauthenticated` and `time_unsynced`
  both clear), the node also raises `F` to `min(now - skew_s, not_after of the bundle in force)` and persists it at
  least every 300 seconds (SF-18). The cap at `not_after` keeps a year-2099 glitch inside what a time reset repairs
  (S6). Audit timestamps and peer-supplied times never raise `F`. Only a time reset lowers it (section 9).
- Holdover floor (H13): while the node runs, `F` also follows elapsed time on a clock nobody can set and that counts
  suspend (Linux `CLOCK_BOOTTIME`), whatever the sync state: `F = max(F, F_b + (boot - boot_b))`, where `F_b` and
  `boot_b` are the floor and the boot reading at most `floorEvery` (60) seconds ago. This component is not capped at
  `not_after`: elapsed time cannot glitch forward. A restart counts no time and charges nothing (island red team I9);
  time while the box is off is not counted. The node persists `F` and `t_auth`, the later of the last authenticated
  clock reading and the newest applied bundle's `issued` (I22), at most every 60 seconds.
- When `now < F - skew_s` the node refuses every open with `clock_regress` (S2). A bundle may also say
  `on_unsynced: refuse`: opens are then refused with `time_unsynced` while the host reports an unsynchronised clock.
- Windows are refused when they exceed a cap, never truncated (F2).
- The node runs no time protocol; it reads the host's synchronised flag and reports it (M5). On Linux that is the
  kernel's clock state (adjtimex without modes: `TIME_ERROR` or `STA_UNSYNC` is unsynchronised); elsewhere the clock
  counts as unsynchronised. Whether the time source is authenticated the node cannot see: the operator declares it
  (`jumpcheck-node -time-authenticated`, for example for chrony with NTS). Without that declaration the wall clock
  never raises `F`; bundles still do (N8).

### 1.6 Size caps (outer blob, bytes)

| Object | Cap | Object | Cap |
|---|---|---|---|
| Manifest payload | 262144 | Heartbeat payload | 8192 |
| Topology payload | 262144 | Time reset payload | 1024 |
| Bundle payload (the wrapper) | 2232320 | Audit leaf (stored) | 36864 |
| Bundle `policy` (decoded) | 1572864 | Checkpoint with cosignatures | 65536 (J8; was 4096) |
| Ticket container | 12288 | Delegation payload | 1024 |
| Ticket segment payload | 1536 | Delegation envelope | 3072 |
| Ticket route descriptor | 1024 | Holder payload | 1024 |
| Acceptance payload | 65536 | Export record extension | 1024 |
| User certificate blob | 16384 | Epoch key file | 1024 |
| Read receipt payload | 4096 | Read receipt envelope | 8192 |
| Answer statement payload | 1024 | Answer statement envelope | 2048 |
| Opener request payload | 1024 | Opener request envelope | 2048 |
| Approval payload | 8192 | Approval envelope (decoded, in the wrapper) | 76716 |
| Read approval payload | 1024 | Read approval envelope | 4096 |

A string without a stated limit is at most 128 characters; a vkey is at most 512 characters, like a key line (VQ10), except an ML-DSA-44 witness vkey, at most 2048 (J8);
a `b64` member always states its own cap (SF-9), and a `b64` member of fixed length has that length as its cap, so
one byte more is `size_exceeded` and one fewer `field_invalid` (VQ9). All of these are schema checks (step 7),
never applied while parsing, so a cap never masks an encoding refusal later in the same value.
Derived, not guessed (SF-30): a certificate holds one ticket container (12288), one delegation envelope (3072) and
at most 1024 bytes of its own fields, 16384 together. A one-segment ticket therefore carries its payload (2048
base64 characters) and up to 8 `sshsig` approvals (712 characters each) or up to 3 KeyClerk proofs of full size
(2760 characters each); a two-segment ticket shares the same 12288 bytes. A rule whose approvals cannot fit is
refused by the compiler. For the bundle and the acceptance the array caps are ceilings and the byte cap decides: the
compiler refuses to emit an object over its cap.
The bundle wrapper (draft 7) holds the policy's 2097152 base64 characters, the approval envelope's 102288, and the
approval entry (at most 64 `deny_removed` identities) with a proof of at most 10 digests, inside 32768 more.

## 2. Identifiers

| Identifier | Format | Notes |
|---|---|---|
| Fleet id | `[0-9a-f]{32}` | first 16 bytes of SHA-256 over: SSH string `jumpcheck-fleet-v1`, uint32 `k`, uint32 `n`, then the `n` genesis root key blobs, each as an SSH string, sorted by byte order of the blob. `k` and the keys are the genesis manifest's `root`. Self-certifying for the whole root set and threshold (SF-1), never reused, not a display name |
| Genesis digest | digest | SHA-256 of the genesis manifest's payload bytes; pinned beside the fleet id at enrolment, in every acceptance (`peer_genesis`) and in every auditor bundle; `jumpcheck-verify` requires it (`--genesis`) |
| Node id, group id, log id | `[a-z][a-z0-9-]{0,30}[a-z0-9]` | unique per fleet; reserved: `ctl`, `client`, `target`, `entry`, `peer`, `node`, and from draft 7 `front` (the front listener, H15) and `link` (the reverse-tunnel link). `opn` and ids that start with `opn-` name an opener and its log (section 4.1) and nothing else; ids that start with `bst-` name a bastion adapter and its log (sections 4.2 and 10.9, J13) and nothing else |
| Rule id, template id, issuer id, approver id, sink id, export id | same grammar as node id | unique per fleet |
| Ticket id, request id | `[0-9a-f]{32}` | 128 random bits, generated by the approval service (for a read: by the controller, section 10.6), never by the requester; an id already present in the `ctl` log is refused there (SF-28) |
| Change reference | `[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}` | a pointer into the customer's own change or incident system (`CHG-4411`, `INC0012345`, a URL path); no space and no `@`, so neither a sentence nor a mail address fits (AQ1) |
| Ticket id hash (`tid_hash`) | `sha256:` + 64 hex | SHA-256 over the ASCII text `jumpcheck-tid-v1:<fleet>:<ticket id>` |
| Key fingerprint (`fp`) | `SHA256:` + 43 base64 characters, no padding | SHA-256 over the SSH wire public key blob, exactly as `ssh-keygen -l` prints; for a certificate it is the fingerprint of the certified key, not of the certificate |
| Public key (`key`) | `<type> <base64>` | OpenSSH public key line without comment, at most 512 characters; canonical per section 3.1 |
| Digest | `sha256:` + 64 lowercase hex | over the exact stored bytes (payload bytes for signed objects), as `sha256sum` prints |
| Principal | `[a-z0-9][a-z0-9._-]{0,62}` | one person; never contains `/` or `:`; the issuer refuses an identity mapping that is not injective, for example two identity-provider names that differ only by case or diacritics (SF-10, I3) |
| Party label | 1 to 64 ASCII characters: letters, digits, space and `. , & ' ( ) / -`; starts with a letter or digit; no trailing or double space | an organisation's name as people read it (`Certa Audit B.V.`); `witness_parties` (draft 7) |
| Approver subject | a principal, or `node:` + node id for type `agent` | people and agents never share a string (SF-31) |
| Peer label | `[a-z][a-z0-9-]{0,14}[a-z0-9]` | names a federated fleet locally |
| Federated principal | `<peer label>/<principal>` | the only form a peer's user ever has in rules, tickets and leaves (F1, F8) |
| Host name | LDH labels, A-labels for internationalised names, at most 253 characters, lower case | `name`, `webauthn.rp`; an origin is `https://` + host name, with `:` + port only when it is not 443 |
| Address | IPv4 as four decimal octets without leading zeros, or IPv6 in RFC 5952 form inside `[ ]` | canonical form is checked by parsing, rendering again and comparing bytes. Refused classes (SF-22, M2): unspecified (`0.0.0.0/8`, `::`), loopback, link-local, multicast, broadcast, documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`; RFC 9637, VQ18), IPv4-mapped and IPv4-compatible IPv6, any zone id. An embedded dotted quad is canonical only in the IPv4-mapped form (RFC 5952 section 5), so `[fd00::10.0.0.1]` is non-canonical (VQ19). Addresses are compared as canonical literals: a node renders a socket address canonically before comparing it (`[fd00:0:0:0:0:0:0:110]` never matches a pinned `[fd00::110]`) |
| Prefix | `<address>/<length>` | the address as above with its host bits zero; length decimal without a leading zero, 8 to 32 for IPv4 and 32 to 128 for IPv6 (so no `0.0.0.0/0`); `break_glass.sources` (draft 7) |
| Target | `<address>:<port>` | port 1 to 65535, decimal, no leading zero; compared as a literal string; a break of the address or port rules is `target_invalid` |
| Serial | uint, 1 to 2^53-1 | strictly increasing per object stream; certificate serials have the same range (SF-12) |
| Session id (`sid`) | b64 of the SSH exchange hash H, exactly 32 or 64 bytes | joins the leaves of one connection; computed by the monitor (section 10.5) |
| Pseudonym | `pn1:` + 32 hex | first 16 bytes of HMAC-SHA-256(per-reader salt, value); the salt is a secret of the opener that builds the answer (section 4.1), so the controller holds it only in custody `single_party`, where the operator runs the opener; it is never given to the reader (SF-21, ADR-0019); T1 reads only (Q4) |

## 3. Algorithms and agility

| Use | v1 | Notes |
|---|---|---|
| Object signatures | SSHSIG, hash `sha512`, key `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` | every other key type, signature type or hash is class `algorithm`, decided before any signature math |
| sk signatures | user-presence flag required; user-verification flag required where the role says `uv` | `sig_no_presence` (Z4) |
| Delegation (reserved) | WebAuthn assertion, ES256 (ECDSA P-256, SHA-256), envelope type `webauthn` | the passkey signature; verified in the monitor after authentication (section 12, SF-14) |
| User certificates and session keys | `ssh-ed25519-cert-v01@openssh.com`, `sk-ssh-ed25519-cert-v01@openssh.com`; CA key `ssh-ed25519` | Ed25519 everywhere, with one exception (next row) |
| Browser-origin session certificate (reserved, OD-6) | also `ecdsa-sha2-nistp256-cert-v01@openssh.com`: certified key `ecdsa-sha2-nistp256`, authentication signature `ecdsa-sha2-nistp256` with SHA-256; the CA stays `ssh-ed25519` | only with the browser-origin marker of section 13, for browsers without WebCrypto Ed25519; the issuer prefers Ed25519. No other ECDSA type, curve or hash; a P-256 certificate without browser origin is `cert_alg_origin` |
| Checkpoints | C2SP signed note, Ed25519 (type 0x01); witness cosignatures Ed25519 cosignature/v1 (type 0x04) or ML-DSA-44 (type 0x06, J8) | section 11 |
| Hashes | SHA-256 for digests, Merkle trees and fingerprints | |
| Leaf confidentiality | HKDF-SHA256, HMAC-SHA-256, AES-256-GCM; the epoch key is wrapped with HPKE (RFC 9180) base mode, HKDF-SHA256, AES-256-GCM, with the manifest's audit KEM: MLKEM768-X25519 (draft-ietf-hpke-pq, KEM id 0x647a; the default for new fleets, J11) or DHKEM(X25519, HKDF-SHA256) | sections 4.1, 10 |

### 3.1 Verification rules (normative, SF-6)
Both variants and every third-party verifier must reach the same verdict on every signature, so the edge cases are
fixed here and each has a vector. A library that is laxer needs explicit checks in front of it: Go's
`crypto/ed25519` and the common Rust crates differ on exactly these points [M].

Ed25519 (object signatures, sk signatures, certificates, checkpoints, cosignatures):
1. Public key A: 32 bytes, a canonical encoding (the y coordinate is below the field prime), a point on the curve,
   and not one of the eight points of small order.
2. Signature: 64 bytes R || S. S is below the group order L. R is a canonical encoding of a point on the curve.
3. Equation: RFC 8032 section 5.1.7 without the cofactor: `[S]B = R + [k]A` with `k = SHA-512(R || A || M) mod L`.
   An implementation computes `R' = [S]B - [k]A` and compares its encoding with the bytes of R.
4. Rule 1 is checked when a key enters state (manifest, topology, bundle and acceptance load: `field_invalid`) and
   again for a key taken from a signature blob, where a break is class `bad` (`sig_invalid`, VQ7). A signature that breaks rule 2 or 3 is class `bad`. Where a
   library enforces a rule itself (some sk verifiers check user presence, most key parsers refuse trailing bytes),
   the implementation still checks first, so that the code is the one this document names.

sk Ed25519: the signed message is SHA-256(application) || flags || counter || SHA-256(data) per PROTOCOL.u2f, then
the rules above. Approver, enrolment, time-reset and reader sk keys must have an application that starts with
`ssh:`, so a web passkey can never be registered in such a role (`field_invalid`, SF-31). A reader key enters state
only as a fingerprint, so for it the check is made on the key inside the signature blob (class `algorithm`).

ECDSA P-256 is accepted in two places only: the passkey signature of a delegation (section 12), and the session key
of a browser-origin certificate (section 13, OD-6). The rules are the same in both and are normative. They are
checked in front of the library: Go's `crypto/ecdsa` accepts high-S, and SSH libraries read mpints leniently [M].
1. Public key. Curve P-256 only: in an SSH key blob the type string (`ecdsa-sha2-nistp256`, or
   `sk-ecdsa-sha2-nistp256@openssh.com` for a passkey) and the curve identifier string `nistp256` are both present
   and agree; another curve is refused on the type string. The point Q is exactly 65 bytes, 0x04 || X || Y:
   uncompressed only. The compressed forms (0x02, 0x03), the hybrid forms (0x06, 0x07) and the point at infinity (a
   single 0x00) are refused; v1 accepts no compressed point anywhere. X and Y are below the field prime p, and
   (X, Y) satisfies y^2 = x^3 - 3x + b mod p. The curve has cofactor 1, so a point on the curve needs no subgroup
   check. No trailing bytes.
2. Signature value. Integers r and s with `0 < r < n` and `0 < s <= (n-1)/2` (low-S). High-S is refused, never
   normalised by a verifier.
3. Signature encoding, one accepted form per place:
   - Delegation: 64 bytes r || s, each 32 bytes, big-endian, fixed width. The issuer converts the authenticator's
     DER signature and replaces a high `s` by `n - s` before it builds the envelope. No DER and no SSH mpint reaches
     the node there.
   - SSH user authentication with a P-256 certificate: the signature of RFC 5656: the string `ecdsa-sha2-nistp256`,
     then one string that holds mpint r, mpint s and nothing else. Each mpint is in the minimal form of RFC 4251:
     not negative, no leading 0x00 byte unless the next byte has its high bit set, that 0x00 present when it is
     needed, at most 33 bytes. No byte follows s, none follows the blob. The page's SSH client converts the
     WebCrypto output (r || s, possibly high-S) and replaces a high `s` by `n - s` before it sends the signature.
4. Hash. SHA-256 over the whole message and nothing else; the 256-bit digest is used whole as e.
5. Equation (FIPS 186-5 section 6.4.2). With `w = s^-1 mod n`, `u1 = e*w mod n`, `u2 = r*w mod n` and
   `R = [u1]G + [u2]Q`: refuse when R is the point at infinity; accept exactly when `r = R.x mod n`. The reduction
   is required: an R.x at or above n is rare and valid.
6. Codes. A key that breaks rule 1 is `field_invalid` in a delegation envelope and `cert_malformed` as the certified
   key of a certificate (the same holds for an Ed25519 certified key that breaks Ed25519 rule 1). A signature that
   breaks rules 2 to 5, in either encoding, is `sig_invalid` (class `bad`); a delegation `sig` that is not 64 bytes
   is `field_invalid` at the schema step. Every rule has a vector in both places (section 17.4).

Key encodings: a `key` line is the type, one space, and the canonical padded base64 of the wire blob; the type
string inside the blob equals the type; no trailing bytes. Two keys are equal when their blobs are byte-equal, and
only then. With rule 1 an Ed25519 key has exactly one accepted encoding, so a set cannot hold one key twice.

### 3.2 Agility
- The version lives in three places that must agree: the namespace suffix, `typ` and `v`. A breaking change, a new
  signature scheme (post-quantum) or a new hash is a new namespace (`...-v2`) with its own vectors; `v` never changes
  inside one namespace.
- A non-breaking addition is a new optional member; if old verifiers must not ignore it, the producer lists it in `crit`.
- The manifest's `min_ns` is the lowest accepted namespace version, fleet-wide (draft 1 called it `min_v`, which
  contradicted the first rule, SF-27). In v1 it is 1.
- During a migration a role may hold keys of two schemes and an object may carry signatures of both. A rule that
  demands signatures of every scheme ("no stripping") is deferred to the first namespace that has a second scheme
  (section 20).
- A node refuses to run below the bundle's `min_version` (U1), which is how a format retirement reaches old binaries.

## 4. Fleet manifest and topology

### 4.1 Fleet manifest
Purpose: the root-signed statement of which keys are current per role, the issuers, the approvers, the witnesses and
the fleet-wide constants. Everything else is verified against it. One per fleet (ADR-0010).
Namespace: `jumpcheck-manifest-v1`. Signed by: the fleet root keys, threshold `root.k`. Cases: W1-W3, U2, H3, H5,
F5, C1, J4, E2, H7, S8.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | section 1.3 |
| `serial` | serial | yes | C | genesis is 1 |
| `prev` | digest | from serial 2 | C | digest of the manifest with `serial - 1`; absent in the genesis manifest |
| `issued`, `not_after` | time | yes | C | window at most 400 days |
| `min_ns` | uint | yes | C | lowest accepted namespace version, 1 |
| `root` | role | yes | C | 1 to 5 keys, `k` 1 to the number of keys |
| `bundle`, `federation`, `release` | role | yes | C | 1 to 8 keys each, `k` = 1 |
| `topology`, `enrolment` | role | yes | C | 1 to 5 keys each, `k` 1 to the number of keys (sections 4.2, 18) |
| `timereset` | role | yes | C | 1 to 4 keys, `k` 1 or 2; `ssh-ed25519` or sk keys, offline by policy and never on the controller (section 9, OD-10) |
| `maintainer` | role | yes (draft 7) | C | 1 to 8 keys, `k` 1 or 2: approves policy changes (policy approval, section 5.1). A manifest without it is `field_missing`; a fleet moving from draft 6 adds it at its next root ceremony, and its first draft 7 bundle needs one fleet-wide approval. The ceremony tool also refuses `k` equal to the number of keys and one person holding two keys (PA-14) |
| `host_ca` | role | optional | C | 1 to 8 keys, `k` = 1 (there is no `break_glass` role: break-glass certificates come from an issuer CA, section 13, VQ35) |
| `issuers` | array of issuer | yes | C | 1 to 8 (H3) |
| `approvers` | array of approver | yes | C | 1 to 64 |
| `read_approvers` | array of read approver | optional (draft 8 J2) | C | 1 to 8: who gives the second signature of a T2 read (section 10.6.1); absent, the fleet makes no T2 read unless `read_approval_waived` |
| `read_approval_waived` | bool | optional (draft 8 J2) | C | `true`: a T2 read needs no read approver (section 10.6.1); every verdict over this fleet states the waiver. Absent or `false`: the second person is required |
| `keyclerk` | object | optional | C | `broker_keys`, `records_keys` (sets of key, 1 to 4 each), `profile` (digest of the committed proof profile, section 6.4) |
| `webauthn` | object | optional, reserved | C | `rp` (host name): one relying party id per fleet, shared by all issuers, so a passkey works at every issuer (SF-13, H3) |
| `audit_key` | b64 | yes | C | at most 1216 bytes: the public key to which epoch keys are wrapped (L5), of the size its `audit_kem` has: 1216 bytes for `mlkem768x25519` (the ML-KEM-768 encapsulation key, then the X25519 point), 32 for `x25519`; another size is `field_invalid` |
| `audit_kem` | enum | no | C | `mlkem768x25519` (HPKE MLKEM768-X25519, draft-ietf-hpke-pq) or `x25519` (DHKEM(X25519, HKDF-SHA256)); absent means `x25519`, so manifests before J11 keep their meaning. The ceremony writes `mlkem768x25519`: epoch keys protect leaf contents for as long as logs are kept, and a log copied today must not open to a quantum computer later (J11) |
| `custody` | enum | yes | C | who holds the `audit_key` private key: `opener` (the customer's opener, the default), `single_party` (the operator, on the customer's opt-in), `keyless` (nobody online). A declaration by the fleet root, not an attestation: a format cannot show where a private key lives, so every tool and the auditor bundle show it as "declared by the fleet root" (ADR-0019 OP5, RO1, RO2) |
| `openers` | array of opener | unless `custody` is `keyless` | C | 1 to 4; absent when `custody` is `keyless`. The instances that open records, each with its own log (sections 10.1, 10.6). One opener may serve several fleets; each fleet's manifest names its own keys for it |
| `log_origin` | string | yes | C | at most 171 characters: `<host name>/jumpcheck/<fleet id>`, the prefix of every checkpoint origin of this fleet (section 11, OD-7). The host name has at least two labels and at most 128 characters and is under a domain the fleet owns; the fleet id equals `fleet`. Fixed at genesis |
| `ctl_log_vkey` | vkey | yes | C | the key of the `ctl` log (section 11, SF-16); its name is `log_origin` + `/ctl` |
| `checkpoint_interval_s` | uint | yes | C | 60 to 86400: a log with no cosigned checkpoint for longer is an alert (L7) |
| `standing_after_s` | uint | yes | - | 3600 to 2592000, default 86400: a grant whose window is longer is reported as `standing` (section 15) |
| `witnesses` | object | yes | C | `k` (uint), `keys`: set of vkey, 1 to 8. `k` is the operator's choice, 1 to n, where n is the number of keys (no separate member, so the two cannot disagree). `k` <= n/2 is accepted with the warning `quorum_below_majority` (section 11, OD-12) |
| `witness_parties` | array of object | optional (draft 7) | - | 1 to 8 objects `{key, party, trust}`: `key` a vkey of `witnesses.keys`, `party` a party label (section 2), `trust` `internal` or `independent`. Each witness key appears exactly once, else `field_invalid`. A declaration by the fleet root, like `custody`: a format cannot show who runs a key, so tools show it as "declared by the fleet root" and never use it to count trust |

Nested objects:

| Object | Members |
|---|---|
| role | `k` (uint), `keys` (set of key), `uv` (bool, optional): the role's sk signatures need user verification. Absent means false, except for `enrolment`, where absent means true; a fleet may set `enrolment.uv` false deliberately (VQ28) |
| issuer | `id`, `ca` (key, the user CA; one per issuer, never shared), `webauthn_origin` (origin, at most 128, optional, reserved) |
| approver | `id`, `type` (`fido`, `keyclerk`, `agent`), `subject` (approver subject, section 2), `key` (key; absent for `keyclerk`), `uv` (bool) |
| read approver | `id`, `subject` (principal: the person, compared with the reader), `key` (key, `sk-ssh-ed25519` only; user verification is always required) |
| opener | `id` (`opn`, or `opn-` and the rest of a log id: the opener's id and its log id), `key` (key, `ssh-ed25519` only: signs the answer statements of section 10.6), `log_vkey` (vkey: the key of its log, named `log_origin` + `/` + `id`) |

Verification order, where it differs from section 1.4:

| Step | Check | Reason |
|---|---|---|
| 3 (genesis only) | SHA-256 of the payload bytes is not the pinned genesis digest. This replaces the signature step: no root set exists yet, and bytes pinned by digest are safe to parse | `genesis_mismatch` |
| 7 | `k` of 0 or above the number of keys, for every role and for `witnesses`; a key that fails section 3.1; `log_origin` outside its grammar or with a fleet id other than `fleet`; a `ctl_log_vkey` whose name is not `log_origin` + `/ctl` | `field_invalid` |
| 7 | one key in two slots. Slots are: every role, every issuer CA, every approver key, the KeyClerk keys, the witness keys, the `ctl` log key, every opener key and every opener log key (SF-31). Keys are compared by their raw 32-byte Ed25519 public key, so an SSH key and a vkey of one key collide. This is also what refuses a `timereset` key that is a bundle key or the `ctl` log key (OD-10) | `field_invalid` |
| 7 | `openers` present with `custody` `keyless` (absent with another `custody` is `field_missing`); an opener `id` that is not `opn` and does not start with `opn-`, or that repeats; an opener `key` that is not `ssh-ed25519`; a `log_vkey` whose name is not `log_origin` + `/` + `id` | `field_invalid` |
| 10 | `serial` below the stored high-water (VQ15: an equal serial is decided by the next row) | `serial_rollback` |
| 10 | same `serial`, different digest | `serial_conflict` |
| 10 | `prev` is not the digest of the stored manifest, a serial is skipped, a genesis manifest has `serial` other than 1 or a `prev`, or `log_origin` differs from the stored manifest's | `manifest_chain` |
| 11 (genesis only) | `fleet` is not the fleet id derived from `root` (section 2) | `fleet_id_mismatch` |
| 11 | fewer than the stored manifest's `root.k` distinct stored root keys signed (not for genesis) | `sig_threshold` |
| 11 | fewer than its own `root.k` of its own root keys signed | `sig_threshold` |

A rotation is signed by enough stored roots (step 3 and the first step-11 row) and by enough of its own new roots
(the second row, which step 3 cannot judge because the new set is not yet state). A rotation signed by the new roots
alone has no valid entry at step 3 and is `sig_key_unknown`; one with fewer than the stored `root.k` stored roots is
`sig_threshold` (VQ14).

So a "genesis" built from one real root key plus an attacker key has another fleet id and another digest (SF-1). A
party that pins only a fleet id is not enrolled: enrolment, acceptances and auditor bundles always pin the pair.
Time: `issued <= now + skew_s`, `now < not_after + skew_s`. An expired manifest stops new bundles from being applied;
it does not by itself stop a node inside a valid bundle window. Rotation: a new manifest drops the key; nodes apply it
with the next bundle that pins it; no node accepts the old key afterwards (U2). Delivery: the controller serves every
manifest from the node's stored serial up to the pinned one, and the node applies them in order; a node that was
offline across several rotations needs the whole chain (SF-36).

Witness quorum (OD-12): a manifest with `witnesses.k` <= n/2 loads. Every tool that loads it (node, controller,
signer, `jumpcheck-verify`) reports the warning class `quorum_below_majority` (section 16); the warning never
refuses and never changes a verdict.

### 4.2 Topology
Purpose: the hop groups with their members, host keys, log keys and pinned addresses. Draft 1 kept them in the
manifest, so adding a node cost a root ceremony; the review moved them one rank down (section 19 answer 8, OD-8).
Namespace: `jumpcheck-topology-v1`. Signed by: `k` keys of the manifest role `topology`. Cases: H2, T5, W1-W3.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | |
| `serial` | serial | yes | C | first is 1 |
| `prev` | digest | from serial 2 | C | digest of the topology with `serial - 1` |
| `issued`, `not_after` | time | yes | C | window at most 400 days |
| `groups` | array of group | yes | C | 1 to 64, sorted by `id` |
| group | object | | | `id`, `members`: array of member, 1 to 16, sorted by `node` |
| member | object | | | `node`, `host_key` (fp), `log_vkey` (vkey), `listen` (set of target, 1 to 4), `egress` (set of address, 1 to 4) |
| `bastions` | array of bastion | optional (J13) | C | 1 to 16, sorted by `id`: the adapters that seal an existing bastion's log (section 10.9) |
| bastion | object | | | `id` (log id, starting `bst-`), `source` (`openssh`, `warpgate`; `teleport` reserved), `log_vkey` (vkey, named `log_origin` + `/` + `id`) |

Refusals, beyond section 1.4, in this order (a window over 400 days is `lifetime_exceeded` at step 9, VQ17): a node
id in two groups, a host key or log key used twice or equal to a
manifest key slot, an egress address in two groups, a `log_vkey` whose name is not the manifest's `log_origin` +
`/` + `node` (`field_invalid`, step 7); `serial_rollback`, `serial_conflict`,
`manifest_chain` as for the manifest (step 10); a member whose `node` an earlier topology of the chain gave
another `log_vkey`, also when it has left since (`field_invalid`, after step 10: a log is pinned to one key, so a
re-enrolled node with a new log key gets a new node id and a new log; J10); fewer than `topology.k` distinct role keys signed (`sig_threshold`,
step 11). A node dials every open from its own `egress` address of the target's family, and does not start
when none of its egress addresses is on its host (N13): the next node checks the source against that set. One
bundle serves IPv4-only, IPv6-only and dual-stack hosts (M1): an egress address whose family the host lacks is
reported at start and stays the source of that family, so opens to that family fail (`connect_failed`) until the
host has it; it is never replaced by another address.
Behind 1:1 NAT, where the egress address is not on the host, the node is given one local bind address per family
(`jumpcheck-node -egress-bind`); the topology keeps the public address. The
topology key can add a member with an attacker's egress address and so defeat T5: it is held offline,
on hardware, apart from the bundle key. The root ceremony stays for role changes only. Third-party verifiers get the
topology chain in the auditor bundle, because host keys and log keys of past members come from it.

### 4.3 Trust is per fleet (OD-7)
Every fleet has its own roots, issuer CAs, approvers, enrolment keys, witnesses and log origin; nothing in these
formats is shared between fleets except the extension namespace `EXTDOM`, which is a name and carries no trust: no
key, no lookup, no registry. An enterprise may hold its root and CA keys in its own HSM or KMS; the formats see only
the public keys and the signatures. An X.509-certified manifest root (an enterprise CA that certifies the root keys
of a fleet) is a possible later seam, never a dependency: no verifier in v1 needs a certificate chain (section 20).

## 5. Bundle

Purpose: the signed policy of one node: where it listens, which rules it serves, who is denied, which acceptances
and holders are in force, and the limits. The only input that changes node behaviour (ADR-0007).
Namespace: `jumpcheck-bundle-v1`. Signed by: one key of the manifest role `bundle` (in a ReliKey estate, the `agent`
key whose subject is that node). Cases: W1-W3, S1-S4, Z2, Z5, C3, U1, O1, T1, T4, F3, F6, F7, H4, K3, B2, PA.
What the policy grants is also approved by the manifest role `maintainer`, in a policy approval the wrapper carries
(section 5.1, draft 7): the bundle key alone cannot widen a policy.

The bundle is a **wrapper** around the **policy bytes** (SF-23). An expiry-only re-sign makes a new wrapper around
the same policy bytes, so "the policy did not change" is a byte comparison and nobody re-serialises.

| Wrapper field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | |
| `node`, `group` | id | yes | C | must match the pinned topology |
| `serial` | serial | yes | C | per node |
| `issued` | time | yes | C | signing time; feeds the time floor |
| `not_after` | time | yes | C | `not_after - issued` at most 2592000 (30 days); default 7 days |
| `warn_after` | time | yes | C | after it the heartbeat flags `feed_stale` (S3, H4) and `on_stale` applies |
| `policy_hash` | digest | yes | C | SHA-256 of the decoded `policy` bytes; the node checks it (C3) |
| `policy` | b64 | yes | C | at most 1572864 bytes: one JCS-S object, `typ` = `jumpcheck-policy-v1`, below |
| `approval` | b64 | if the node needs one (5.1) | C | draft 7: at most 76716 bytes: the envelope of the policy approval that covers this node; the signer attaches the newest approval naming the node |
| `approval_entry` | object | with `approval` | C | this node's entry of that approval (5.1) |
| `approval_index` | uint | with `approval` | C | 0 to 1023: the entry's position in the approval's tree |
| `approval_proof` | array of digest | with `approval` | C | 0 to 10: the entry's inclusion proof (RFC 9162 2.1.3), leaf to root. The four `approval` members come together; one without the others is `field_missing` |

| Policy field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `crit` | common | yes | C | no `fleet`: the wrapper carries scope; a `fleet` member in the policy is `field_invalid`, not an unknown member (VQ21) |
| `manifest`, `topology` | object | yes | C | each `serial`, `digest`: what this policy was compiled against |
| `min_version` | string | yes | C | `<major>.<minor>.<patch>`, each 0 to 65535 |
| `listen` | set of target | yes | C | 1 to 4; subset of the member's `listen`; no wildcard (Z5) |
| `limits` | object | yes | C | `skew_s` 0-300, `path_max` 1-8, `cert_ttl_max_s` 60-86400, `ticket_ttl_max_s` 60-2592000, `channels_max` 1-64, `conns_per_pred_max` 1-4096 |
| `on_audit_full` | enum | yes | C | `close`, `keep`: what live streams do when the audit volume is full (O1) |
| `on_stale` | enum | yes | C | `serve`, `refuse`: whether opens continue after `warn_after` (SF-17) |
| `on_unsynced` | enum | yes | C | `serve`, `refuse`: whether opens continue while the host clock is unsynchronised (SF-18) |
| `kex_min` | enum | optional | C | `classical` (absent), `pq_hybrid`: the node offers only `mlkem768x25519-sha256`, so a client without it (OpenSSH before 9.9) cannot connect (H12, T-D9) |
| `isolation_min` | object | optional | C | J12: `ns` (set of `user`, `net`, `pid`, `ipc`, opt: the node's `ns` must contain it), `landlock_abi` (uint 1 to 255, opt: a minimum), `seccomp` and `uid_separated` (opt, each only `true`); at least one member. A node whose isolation (heartbeat `isolation`) is below it, or whose `mode` is not `split`, refuses start with `isolation_below_policy` |
| `pred_auth` | enum | yes (draft 7) | C | `address` (draft 6 step 11; a draft 6 policy without the member meant this), `key`: at `p` > 0 a hop statement signed by the host key of a member of `path[p-1]` is required, and a direct arrival's source must be that same member's egress address (H16, R-D2, R-D4). A policy without it is `field_missing`; the ceremony tool refuses a policy source without it, and its example source says `key` |
| `approver_set` | set of approver id | yes | C | 0 to 64; each must exist in the pinned manifest |
| `rules` | array of rule | yes | C | 0 to 1024, sorted by `id` |
| `deny` | set of deny | yes | C | 0 to 4096, sorted by identity (below), each identity once; out of order or twice is `field_invalid` (draft 7, PA-10) |
| `acceptances` | array of envelope | yes | C | 0 to 8 (section 7) |
| `holders` | array of envelope | yes | C | 0 to 256 (section 18): the holders of the principals this policy names |
| `peers` | array of object | optional | C | draft 7 (PA-6): 0 to 8, sorted by `label`, each `label` (peer label), `peer` (fleet id), `peer_genesis` (digest), `terms` (digest of the JCS-S object of the acceptance's `peer_approvers` and `templates`, each as present). Every embedded acceptance must match the entry for its label in all four, else `acceptance_unbound`; absent means no acceptance may be carried. It is in the grant (5.1), so rebinding a label to another fleet needs an approval |
| `approval_max_age_s` | uint | optional | C | draft 7 (PA-4): 3600 to 31536000. When present a load is refused (`approval_expired`) once the approval in force was issued more than this long before max(now, F), so an owner can bound how long a signer may withhold a newer approval. An island fleet leaves it absent |
| `break_glass` | object | optional | C | `max_after_s` 0-604800, `rules`: set of rule id (B2, H6); each names a rule of this policy whose `kind` is neither `hop` nor `exit` (break-glass is one node only, N7), else `field_invalid`; `via_front` bool, optional: break-glass certificates may log in on a front listener only when true, else `front_scope` (H15, P3-D1); `sources` (draft 7, R15): set of prefix, 1 to 8, optional: when present a break-glass login must come from an address inside one of them, and never through a front listener, else `path_predecessor`; absent = any source. During an outage it is the only network bound on break-glass: set it to the site LAN |

| Rule field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `id` | id | yes | C | |
| `principal` | principal or federated principal | yes | C | exactly one; no pattern, no wildcard (I3) |
| `kind` | enum | yes | C | `hop`, `exit`, `ssh`, `rdp`, `winps`, `netconf`, `gnmi`, `https`, `k8s`, `db`, `vnc`, `spice`, `modbus` (K3; `data/refuse-list.toml` binds the compiler; `modbus`: P2, below) |
| `target` | target; a group id when `kind` is `hop`; a fleet id when `kind` is `exit` | yes | C | the node dials only this literal, the group's pinned `listen` addresses, or the rule's `peer_entry` |
| `peer_entry` | set of target | if `kind` is `exit` | C | 1 to 4: the peer fleet's entry addresses, pinned by this fleet's own policy (SF-4) |
| `pred` | set of group id or `client` | yes | C | 1 to 8; who may be the previous element (T5) |
| `approvals` | object | yes | C | `k` 1-8, `types`: set of approver type, `min`: optional object, type to count; every `min` name is in `types` and the counts sum to at most `k` (J2, J4, SF-28) |
| `ticket_ttl_max_s` | uint | optional | C | 60 to the bundle's `ticket_ttl_max_s`; absent means the bundle's |
| `scope` | enum | yes | C | `view`, `control` (a fleet without view-only targets uses `control` everywhere) |
| `origins` | set of enum | yes | C | `native`, `browser` (R5; `browser` reserved, and never on a rule for a federated principal) |
| `view_enforced` | enum | if `scope` is `view` | C | `target`, `client`, `node` (R12); with `client`, `approvals.k` must be at least 2, because a modified page turns view into control; `node` only on a `modbus` rule, and a `modbus` rule has `scope` `view` with `node` (P2) |
| `name`, `dnssec` | host name; enum `secure`, `not_required` | optional | - | what the controller resolved and validated (M3) |
| `account` | b64 | optional | - | at most 64 bytes: the declared target account as raw bytes, so `CORP\admin` fits (SF-10) |

Modbus/TCP (P2, operator 2026-12-07, `docs/decisions/2026-12-07-node-redteam-decisions.md`): Modbus has no
authentication of its own, so a `modbus` rule is read-only and the node enforces it (`view_enforced` `node`). The node
reads the client-to-target stream as MBAP frames and forwards a frame only when its protocol id is 0, its length is 6
(unit id plus a five-byte PDU) and its function code is 1 or 2 with a quantity of 1 to 2000, or 3 or 4 with a quantity
of 1 to 125 (Modbus Application Protocol 1.1b3, 6.1 to 6.4). Any other frame, a write or a malformed header included,
ends the channel before a byte of it reaches the target (`close` reason `view_violation`). Target-to-client bytes
pass unchanged. Other PLC protocols (S7, EtherNet/IP, DNP3) have no rule kind.

Draft 1's rule member `grant` is gone: standing or just-in-time is derived from the ticket window (section 15).
**Every position of a path matches a rule** (SF-4): a group that forwards to the next group matches a `hop` rule
(principal, `target` = the next group); the last group of a non-final segment matches an `exit` rule (principal,
`target` = the next fleet); the last group of the final segment matches the rule the ticket names.

| Deny field | Type | Notes |
|---|---|---|
| `t` | enum | `cert`, `key`, `ticket` |
| `ca`, `serial` | fp, uint | for `cert`: CA fingerprint and certificate serial (F6; never the key id) |
| `key` | fp | for `key`: a holder key, a session key or a passkey credential key |
| `ticket` | ticket id | for `ticket` |
| `until` | time | a hint for the compiler only. The node enforces every entry it holds, also past `until`; the compiler drops an entry only when every object it covers has expired, plus `skew_s` (SF-29) |

An entry has exactly the members of its `t` (`ca` and `serial`, `key`, or `ticket`) and an optional `until`; any other
member is `field_invalid` (draft 7). Its **identity** is the JCS-S encoding of the entry without `until`; the set is
sorted by identity bytes, so `until` and order never change what is revoked (PA-10).

Refusals, beyond section 1.4, in this order:

| Step | Check | Reason |
|---|---|---|
| 7 | `policy_hash` is not SHA-256 of the decoded `policy` bytes | `field_invalid` |
| 7 | the policy bytes fail JCS-S, `typ`, `v`, `crit` or their member rules | the code of that rule |
| 7 | `approver_set` names an id the manifest lacks; `approvals.min` breaks its rule; `view_enforced` = `client` with `k` below 2; `view_enforced` = `node` on a rule that is not `modbus`, or a `modbus` rule without `scope` `view` and `view_enforced` `node` (P2); `origins` holds `browser` for a federated principal | `field_invalid` |
| 7 | a rule target, `peer_entry`, or listen address breaks the address rules of section 2 | `target_invalid` |
| 7 | a `listen` address that the topology member named by the wrapper's `node` does not list (VQ23) | `field_invalid` |
| 8 | `node` is not this node, or `group` is not its group in the pinned topology | `wrong_node` |
| 9 | `issued > now + skew_s` | `not_yet_valid` |
| 9 | `now >= not_after + skew_s` at load; later every open | `expired`; opens get `bundle_expired` |
| 9 | `not_after - issued` above 2592000 | `lifetime_exceeded` |
| 10 | `serial` at or below the persisted high-water (start and reload) | `serial_rollback` |
| 10 | `manifest` or `topology` digest unknown, or its serial below the stored one | `manifest_mismatch` |
| 10 | a time reset is pending and `issued` is outside its bounds (section 9) | `reset_floor` |
| 11 | the valid signer is neither a `bundle` role key nor the agent whose subject is `node:` + this node | `sig_key_binding` |
| 11a | the policy approval (section 5.1): needed and absent; the approval's own checks; its entry or proof; its `seq`; its `not_after`; `approval_max_age_s` | `approval_missing`, the approval's reason, `approval_mismatch`, `approval_stale`, `approval_expired` |
| 11 | running version below `min_version` | `version_below_minimum` |
| 11 | an embedded acceptance or holder fails its own section | that object's reason; the bundle is refused whole (F7) |
| 11 | an embedded acceptance whose label, `peer`, `peer_genesis` or terms differ from the policy's `peers` entry, or has none | `acceptance_unbound` |
| signer and `jumpcheck-verify` | a re-sign whose commit carries no maintainer signature has other `policy` bytes than its predecessor; the predecessor is itself verified first (signed by the `bundle` role or this node's agent, same fleet and node, lower serial; else its own reason) | `resign_policy_changed` (C1-C3) |

Time: applying a bundle sets `F = max(F, issued)`. Past `warn_after` a policy with `on_stale: refuse` refuses opens
with `bundle_stale`. Past `not_after` only `break_glass` rules work, for at most `max_after_s` (S3, B2). A bundle
load re-evaluates every live channel; channels whose rule, certificate, ticket, holder or acceptance no longer
passes are closed within one sync (Z2, F3). How the node does it: H10 in section 27.

Freshness is per node (section 19 answer 10): a coerced controller can hold one member of a group on an older
serial, and a revoked user can then pick that member. The bound is that member's `not_after`, or `warn_after` with
`on_stale: refuse`. So that someone outside the operator can see it, every node states its bundle and manifest
serials in clear in its log (section 10.1, `state`).

### 5.1 Policy approval (draft 7, C-D8)

Designed and reviewed internally (findings PA-1 to PA-19). The node accepts what a policy grants only when the fleet's `maintainer` role approved exactly that,
for that node, in an approval newer than the newest it has applied. The bundle key alone can renew the window around
an approved policy, refresh the references, holders and acceptances that other roles sign, and add deny entries.

**Grant.** The digest of the policy bytes with the members `acceptances`, `deny`, `holders`, `manifest` and
`topology` cut out (each member's name, value and one adjacent comma). The policy is JCS-S, so this is the JCS-S
encoding of the remaining members. Everything that opens access or changes how the node behaves is inside it,
`peers` included.

**Approval object.** Namespace `jumpcheck-approval-v1`, `typ` the same. Signed by `k` keys of the manifest role
`maintainer` of the stored manifest (`uv` per the role; another key is `sig_key_unknown`, too few `sig_threshold`).
One approval covers one change across the fleet: it signs a Merkle root over per-node entries.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | `fleet` other than the pinned fleet: `wrong_fleet` |
| `seq` | serial | yes | C | fleet-wide, one per approval; `approve` takes the head from the owner's ledger or the verified `ctl` log |
| `prev` | digest | if `seq` > 1 | C | digest of the previous approval's payload (absent at `seq` > 1: `field_missing`; present at 1: `field_invalid`) |
| `issued`, `not_after` | time | yes | C | `not_after` after `issued` (else `field_invalid`), at most 7776000 (90 days) later (`lifetime_exceeded`); `issued` does not feed the time floor |
| `manifest` | object | yes | C | `serial`, `digest` of a manifest the node holds (else `manifest_mismatch`) |
| `root` | digest | yes | C | RFC 9162 tree head over the entries: leaf = SHA-256(0x00 \|\| JCS-S of the entry) |
| `size` | uint | yes | C | 1 to 1024 entries, sorted by `node`, each node once |
| `source` | digest | optional | - | the policy source, for the record |
| `commit` | string | optional | - | 40 or 64 lower-case hex: the policy repository commit, for the record; trusted for nothing |
| `note` | string | optional | - | at most 512 characters: why, in the owner's words |

| Entry field | Type | Limits |
|---|---|---|
| `node`, `group` | id | the node and its group: a group move needs an approval (PA-13) |
| `grant` | digest | the grant approved for that node |
| `deny_removed` | set of deny | 0 to 64 identities (no `until`) this approval lets the node drop |

**Node state**, persisted atomically with the bundle serial high-water: `approval_seq` (0: none), `approval_digest`,
`approved_grant`, the approval's `issued`, and `deny_hw`, the deny entries of the last bundle applied, updated on every
load (PA-1). A node that restarts judges its node file's bundle again against this state.

**Step 11a**, after the signer binding, with now = max(now, F):

1. Compute the grant. An entry of `deny_hw` is **kept** when the policy's deny set holds its identity with an `until`
   no earlier (absent is never), or its own `until` + `skew_s` is before now, or the entry being applied names it in
   `deny_removed` (PA-11, PA-12).
2. The bundle **needs** an approval when `approval_seq` is 0, or the grant differs from `approved_grant`, or an entry
   of `deny_hw` is not kept without `deny_removed`.
3. No `approval` member: `approval_missing` if needed, else go on.
4. An `approval` is always verified: envelope, signatures, members, fleet and manifest as above, then the entry's
   inclusion proof against `root` and `size` (`approval_mismatch` if it fails).
5. Its `seq` below `approval_seq`, or equal with another payload digest, or equal while an approval is needed:
   `approval_stale` (PA-2).
6. Its `seq` above `approval_seq`: the entry must name this node, its group, this grant, and keep every `deny_hw`
   entry with its `deny_removed` (`approval_mismatch`); `now > not_after + skew_s` is `approval_expired`, checked only
   here, when an approval is applied, never for continued service (PA-5). The ratchet then moves: `approval_seq`,
   `approval_digest`, `approved_grant` and `issued` take the approval's values, needed or not (PA-3).
7. `approval_max_age_s`, when the policy sets it, against the approval in force after the load.
8. On load: `deny_hw` becomes this policy's deny set.

Each `bundle_apply` record carries `approval_seq`, `grant` and the digest of `deny_hw` (section 10.3), so
`jumpcheck-verify` can match every grant a node served to an approval and compare the ratchet with the owner's ledger
(PA-15, PA-16). Cancelling approval N before delivery is signing N + 1 for the grant in force; a maintainer key
rotation re-approves every current grant at `seq` + 1 under the new key (PA-8). Left open, stated in the threat
model: a stolen maintainer key with its PIN can approve; the owner can approve a bad change; a signer host can
withhold a newer approval, unbounded unless `approval_max_age_s` is set; a holder the enrolment quorum enrols is
honoured by every rule naming its principal without a new approval.

## 6. Ticket

Purpose: the approver-signed, holder-bound, segmented proof that one person may take one path to one target in one
window (ADR-0005). The issuer embeds it opaquely and can never create one.
Namespace: `jumpcheck-ticket-v1` (each segment payload). Signed by: the approvers of the segment's fleet, `k` of `n`
per rule. Cases: T1-T7, J1, J2, J4, J5, F4, F7, H2, W1-W3, Z2; reserved fields for R3, R5, R11.

**v1 limit: a ticket crosses at most two fleets** (`segs` is 1 or 2). The review offered full multi-fleet rules as
the alternative; two fleets is the smaller cut: with two, "which acceptance" has one answer (the one whose `peer`
is `home`), and no node needs a rule about a fleet it has no acceptance with (SF-4, OD-9).

Container (unsigned, JCS-S, `typ` = `jumpcheck-ticket-container-v1`):

| Field | Type | Req | Limits |
|---|---|---|---|
| `v`, `typ` | common | yes | |
| `fleets` | array of fleet id | yes | 1 to 2, no fleet twice: a routing hint, one entry per segment, so a node finds its own segment without parsing the other |
| `segments` | array of envelope | yes | same length as `fleets`, in path order; each at most 8 signature entries |
| `route` | b64 | yes | at most 1024 bytes: the route descriptor |

Route descriptor (JCS-S, unsigned, bound by the digest in every segment): `{"hops":[...],"typ":"jumpcheck-route-v1",
"v":1}` with one hop per segment, each `fleet`, `path` and `to` exactly as in that segment. It lets the first
fleet's approvers and evidence state the final target, and stops one first segment from anchoring several second
segments (section 19 answer 11).

Each envelope's payload is one segment:

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | `fleet` = the fleet whose nodes this segment crosses |
| `ticket_id` | ticket id | yes | C | equal in all segments |
| `seg`, `segs` | uint | yes | C | index 0 or 1, count 1 or 2 |
| `prev` | digest | if `seg` is 1 | C | digest of segment 0's payload bytes |
| `route` | digest | yes | C | digest of the container's route descriptor bytes |
| `home` | fleet id | yes | C | the fleet whose issuer certifies the holder; in v1 always the fleet of segment 0 |
| `principal` | principal or federated principal | yes | C | in this segment's fleet's naming |
| `holder_key_fp` | fp | yes | C | native: the certified key; browser: the person's passkey credential key; registered per section 18 |
| `not_before`, `not_after` | time | yes | C | window at most the rule's and the bundle's `ticket_ttl_max_s` |
| `from` | `client`, or object `fleet`, `group` | yes | C | the element before `path[0]`; an object only when `seg` is 1, and then `from.fleet` = `home` |
| `path` | array of group id | yes | C | 1 to `path_max` (at most 8); no group twice (T4, T6) |
| `to` | object | yes | C | final segment: `target`, `rule`, `kind`; otherwise `fleet`, `group` (the next fleet and its entry group). No addresses: the exit rule pins them |
| `scope` | enum | yes | C | `view`, `control`; no default (SF-28) |
| `origin` | enum | yes | C | `native`, `browser`; `browser` only with `segs` = 1 (reserved) |
| `request_id` | request id | if `origin` is `browser` | C | joins approval, delegation and certificate |
| `template` | template id | optional | C | the segment rides a path template of an acceptance (section 6.3) |
| `reason_ref` | change reference | optional | - | why access is asked, as a pointer; signed, so it reaches the evidence; free text never enters the payload (AQ1) |

### 6.1 What node N in group G of fleet X verifies
In this order; any failure refuses authentication (steps 1 to 12) or the open (step 13).

1. Container: size, JCS-S, schema. Exactly one index `i` has `fleets[i]` = X (none: `ticket_segment_missing`; the
   container schema forbids two).
2. Segment `i`: section 1.4 steps 2 to 9. Its `fleet` must be X (`wrong_fleet`), so the hint cannot redirect.
3. Chain (`ticket_chain`): `segs` equals the container length and `seg` equals `i`. For `seg` 0: no `prev`, `home` =
   X, `from` = `client`. For `seg` 1: `prev` is the digest of the decoded payload bytes of envelope 0, `home` =
   `fleets[0]`, `from.fleet` = `home`. **N never parses another fleet's segment**: it only hashes its bytes. That keeps
   the rule that a payload parser sees signed bytes only. Draft 1 compared `ticket_id` and `home` across segments at
   the node; that comparison is now made by the second fleet's approver tooling before it signs, and by
   `jumpcheck-verify` when it has both fleets' contexts.
4. Route (`ticket_chain`): SHA-256 of the route bytes equals `route`; the descriptor is JCS-S with as many hops as
   `segs`; `hops[j].fleet` = `fleets[j]`; `hops[i]` equals this segment's `fleet`, `path` and `to`, member by member.
5. Certificate relation: a certificate from a local issuer CA goes with `seg` 0 (`ticket_chain`). A certificate from
   a peer CA goes with `seg` 1, and the CA must be in the acceptance whose `peer` equals `home` and which is in
   force (`acceptance_missing`, `cert_ca_unknown`); that acceptance is also the one that supplies `peer_egress`. A
   CA the node knows only from its persisted acceptance state (the acceptance was left out of the current bundle or
   withdrawn) is `acceptance_missing`, not `cert_ca_unknown` (VQ36).
6. `principal` equals the certificate's single principal, written `label/principal` for a peer
   (`ticket_principal_mismatch`).
7. Holder: `holder_key_fp` equals the fingerprint of the key that authenticated (`ticket_holder_mismatch`, T2), and
   a holder object in force registers that key for this principal in fleet `home` with kind `native`
   (`holder_unregistered`, SF-2). Browser origin: section 12 replaces the first half. Every node on the path
   authenticates the same key, so the holder is the same in both segments without a cross-segment comparison.
8. Position: G is `path[p]` (`path_not_member`, H2); path length within `path_max` (`path_too_long`).
9. Rule at this position (`rule_no_match`): `p` is not the last index: a `hop` rule for this principal with `target`
   = `path[p+1]`. `p` is the last index of a non-final segment: an `exit` rule with `target` = `to.fleet`. Otherwise
   the rule `to.rule`, which must have this principal, `to.kind` and `to.target`. Then: `scope` equals the rule's
   (`scope_mismatch`), except that a `hop` or `exit` rule with scope `control` also carries a `view` ticket (it
   grants transit only; P2); `origin` is in the rule's `origins` (`origin_refused`); the window is within the rule's
   `ticket_ttl_max_s` (`lifetime_exceeded`).
10. Approvals, counted over the `valid` signature entries: each maps to one approver of the bundle's `approver_set`
    (by key, or by the proof's subject for KeyClerk); one person counts once: approvers are counted by `subject`
    (with the peer, for a peer approver), so two approvers with one subject, such as a primary and a spare token,
    count once, and towards `min` each person counts for one of the types they signed with (H11); an approver whose
    `subject` equals `principal` is not counted. The count must reach the rule's `k` and each `min`. When it does not, the reason is
    the first that applies: `approval_self` (an uncounted self-approval exists), `approval_proof_invalid` (a KeyClerk
    proof failed section 6.4, J5), `approver_type` (approvals exist, but not of a type in the rule's `types`, J4),
    `approvals_insufficient` (J2).
11. Predecessor (`path_predecessor`, T5): `p` = 0 and `from` = `client`: the rule's `pred` contains `client`. `p` =
    0 and `from` is a peer: the source address is in the `peer_egress` of the acceptance of step 5. `p` > 0: the
    rule's `pred` contains `path[p-1]` and the source address is a pinned `egress` of a member of `path[p-1]`.
12. `ticket_id`, holder key and certificate are not on the deny list (`deny_listed`).
13. Per open (`path_successor`, T7): the requested `host:port` literal equals a pinned `listen` target of a member
    of `path[p+1]` (hop), one of the exit rule's `peer_entry` targets (exit), or `to.target` (final). Dialling is the
    monitor's. A ticket therefore never makes a node dial an address that its own signed policy does not hold.
    From the bundle's `not_after + skew_s` on, an open of a ticketed session is `bundle_expired` (only break-glass
    works past `not_after`, S3), and a live ticketed channel closes then with `close` reason `bundle_expired` (N8).

### 6.2 Time and reuse
A ticket is reusable inside its window (ADR-0005); the bound is `not_after`, the deny list by id, and for browser
origin one connection per node (R21). Live channels close at `not_after + skew_s` on the monotonic clock (J1).

### 6.3 Templates
A segment with `template` and `fleet` = B may be signed by fleet A's approvers when B's bundle holds an acceptance
from B for A whose template has that id; N then counts the signatures against the acceptance's `peer_approvers`
and requires `path` and `to` to equal the template exactly (`template_mismatch`). A template is an object with `id`
(unique within the acceptance), `path` (array of group id, as a segment's `path`) and `to` (the object of section 6),
so the comparison is member by member (VQ24, amended). The template check is part of counting approvals (step 10 of
section 6.1); a segment whose `path` or `to` matches no rule is refused at the rule step first (`rule_no_match`). Without a template, a B segment
signed by A's keys has no valid approval of B (`approvals_insufficient`; `sig_key_unknown` when the keys are in no
acceptance at all, T3).

### 6.4 KeyClerk proofs
A `keyclerk` entry is a KeyClerk approval proof verified offline. An opaque foreign encoding is not acceptable in a
frozen verification path (section 19 answer 13), so the fields a node checks are restated here; the byte layout is
fixed by the profile document `spec/keyclerk-proof-profile.md`, committed in this repository with KeyClerk-generated
vectors before the freeze (section 22), and the manifest's `keyclerk.profile` is the digest of that document.

| Proof field | Rule |
|---|---|
| signer key | byte-equal to a key in the manifest's `keyclerk` object; Ed25519 per section 3.1 |
| `purpose` | exactly `jumpcheck-ticket-v1`; a proof that KeyClerk made for anything else never counts (cross-protocol use) |
| `subject` | equals the `subject` of one approver of type `keyclerk` in the `approver_set`; the proof counts once, for that approver |
| `nonce` | SHA-256 of the segment payload bytes, which binds ticket id, holder, path and route |
| `shown` | set: KeyClerk displayed the decoded segment to the approver: target, path, window, scope and holder (who enrolled the key and when); a proof whose `shown` lacks any of the five does not count (AQ2) |

A proof that breaks any row is not counted and makes the reason `approval_proof_invalid` when approvals fall short
(J5). The same proof twice counts once (SF-20).

### 6.5 Deny (AQ3)
One deny from any approver eligible for a segment closes the request: the approval service refuses to assemble a
container for that `ticket_id`, approver tooling refuses to sign it, and the requester must ask again (a new ticket
id). A deny needs the approver's sign-in but no key touch, so denying never costs more than approving. It is the
`approval` leaf with `decision` = `deny` (section 10.3), optionally with a `reason_ref`; a free-text note to the
requester is delivered but never logged.

What this does not give: a node cannot see a deny, so `k` approval signatures collected elsewhere still make a valid
segment. The deny is enforced by the approval service and the tooling, and made visible by the log: use of a ticket
id with an earlier deny leaf is a binding detection (ADR-0015 item 6, `ticket_after_deny`).

## 7. Acceptance (federation)

Purpose: fleet B states which users of fleet A it admits, where, to what, for how long (ADR-0005, F cases).
Namespace: `jumpcheck-acceptance-v1`. Signed by: B's `federation` role key; carried as an envelope in B's bundles.
Cases: F1-F8, T3, W1-W3.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | `fleet` = B, the accepting fleet |
| `serial` | serial | yes | C | per (`fleet`, `peer`) |
| `withdrawn` | bool | yes | C | `true` makes this serial a tombstone: it grants nothing and ends every earlier serial (SF-8) |
| `peer` | fleet id | yes | C | A |
| `peer_genesis` | digest | yes | C | A's genesis digest, the pin that goes with the fleet id (SF-1) |
| `label` | peer label | yes | C | unique among B's acceptances |
| `peer_cas` | array | yes | C | 1 to 8 of `ca` (key), `refresh_after` (time); verified only for this peer (F5) |
| `peer_enrolment` | role | yes | C | A's enrolment keys and `k`, for A's holder objects (section 18) |
| `peer_approvers` | array of approver | optional | C | 0 to 16; only for templates |
| `peer_egress` | set of address | yes | C | 1 to 16: where A's last hop comes from |
| `principals` | set of principal | yes | C | 1 to 512 individual A principals; local name is `label/principal`; no pattern |
| `entry_nodes` | set of node id | yes | C | 1 to 16 (F4) |
| `rules` | set of rule id | yes | C | 0 to 512: B rules these users may reach |
| `templates` | array | optional | C | 0 to 16 template objects of section 6.3: `id`, `path` (array of group id), `to` (object) |
| `cert_ttl_max_s` | uint | yes | C | 60 to 86400 (F2) |
| `not_before`, `not_after` | time | yes | C | window at most 90 days (7776000) |

Draft 1's `peer_roots` is dropped: nothing verified against it (SF-36). The window is 90 days, not 400, so that a
node that lost its high-water marks in a restore can be handed an old acceptance for at most that long.

At step 7, beyond the member rules: `peer` equal to `fleet` is `field_invalid` (VQ25), and a `peer_egress` value
that breaks the address rules of section 2 is `target_invalid` (VQ26). Refusals, beyond section 1.4, in this order:

| Check | Reason |
|---|---|
| not signed by the `federation` role, even inside a valid bundle | `sig_key_unknown` (F7) |
| `serial` below the high-water the node keeps for this (`fleet`, `peer`) | `serial_rollback` |
| `serial` equal to the high-water, with another digest | `serial_conflict` |
| a certificate signed by a peer CA with no acceptance in force: none in the current bundle, or the newest is a tombstone | `acceptance_missing` (F3) |
| the CA is another peer's or the local fleet's | `cert_ca_unknown` (F5) |
| `now >= refresh_after + skew_s` for that CA | `peer_ca_stale` |
| the certificate principal is not in `principals`, or contains `/` | `peer_principal_unmapped` (F1) |
| `valid_before - valid_after > cert_ttl_max_s` | `lifetime_exceeded` (F2) |
| this node is not in `entry_nodes` | `entry_node_not_allowed` (F4) |
| the ticket's origin is `browser`, or the certificate carries a delegation | `origin_refused` (SF-13) |
| the open's rule is not in `rules` and no template matches | `rule_no_match` |

Withdrawal (F3, SF-8). The node persists, per (`fleet`, `peer`), the highest serial it applied with its digest. The
federation key withdraws by signing the next serial with `withdrawn: true`; after that, the bundle key cannot bring
the peer back, because every older serial is a rollback and only the federation key can sign a higher one. A bundle
that simply leaves the acceptance out suspends the peer (access can only shrink), and putting the same serial back
later restores what the federation key still vouches for. Leaves name the individual as `label/principal` (F8).

## 8. Heartbeat

Purpose: the node's signed status to the controller: liveness, rollback evidence, counters, time state. Metrics
travel only here (O5). Namespace: `jumpcheck-heartbeat-v1`. Signed by: the node's host key, in the monitor.
An SSHSIG input is longer than the 32-byte exchange hash, and starts with the SSHSIG preamble, so the KEX signing
path cannot produce one (P5). Cases: S3, S5, O5, M5, H4, L7, C4, W1-W3.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | |
| `node` | id | yes | C | |
| `seq` | serial | yes | C | strictly increasing, persisted |
| `time` | time | yes | C | node wall clock |
| `boot_count` | uint | yes | C | persisted, plus 1 per start |
| `tpm_counter` | uint | optional | - | monotonic counter where a TPM exists (S5) |
| `bundle_serial`, `manifest_serial`, `topology_serial` | serial | yes | C | high-water marks |
| `floor` | time | yes | - | current time floor `F` |
| `reset_nonce` | b64 | yes | C | exactly 16 random bytes, replaced after each applied time reset |
| `version` | string | yes | - | as `min_version` |
| `binary_digest` | digest | yes | - | |
| `checkpoint` | object | yes | C | `size` (uint), `root` (b64, exactly 32 bytes) of the node's log |
| `spool` | object | yes | - | `evidence_from` (uint leaf index), `bytes` (uint), `gaps` (uint) (L1, L2) |
| `flags` | set of enum | yes | - | `feed_stale`, `time_unauthenticated`, `time_unsynced`, `audit_low`, `reset_pending`, `break_glass_used`, `listen_retry` |
| `counters` | object | yes | - | at most 48 members, uint values, counted since the last start; names from `data/counters.toml`; an unknown name is `field_invalid` |
| `isolation` | object | optional | - | J12: `mode` (`split`, `dev_unsandboxed`), `ns` (set of `user`, `net`, `pid`, `ipc`), `uid_separated` (bool), `landlock_abi` (uint, at most 255), `seccomp` (bool), all required; what the node's isolation probe showed at start (SPEC-node-split 6.4) |

Refusals at the controller (fuzzed parser, C4), in this order: `sig_key_unknown` (no member's host key signed),
`wrong_node` (`node` is unknown), `heartbeat_replay` (`seq` not above the last seen), `state_rollback`
(`boot_count`, a serial, `tpm_counter` or `checkpoint.size` below the last seen; raises an incident, S5),
`sig_key_binding` (the signer is a host key of the fleet, but not that of `node`), `checkpoint_inconsistent` (no
consistency proof from the last seen size). Time: `time` is reported, not trusted; a gap to controller time above
`skew_s` is an alert. Size: 8192.

Transport (draft 8 J4). The node dials out; it opens no listener for this (O5). It sends
`POST <controller>/node/v1/fleets/<fleet>/heartbeat` with a JSON body of at most 32 KiB: `envelope` (the heartbeat
envelope, base64), `proof_from` (the checkpoint size the node last saw accepted) and `proof` (at most 64 hashes,
base64: the RFC 6962 consistency proof from `proof_from` to the heartbeat's checkpoint). The host-key signature is
the authentication and `seq` the replay guard; there is no other credential. The controller answers 204, or 409 with
the reason code; for `checkpoint_inconsistent` it adds `last_size`, the size it holds, and the node sends the same
heartbeat once more with the proof from there. A proof from another size than the one the controller holds is
ignored. Where the controller holds at least `checkpoint.size` leaves of the node's log (upload, below), the root of
that many held leaves must be `checkpoint.root`; otherwise it answers 422 `checkpoint_inconsistent` with `last_size`,
the leaves held, does not take the heartbeat as seen, keeps it as `incidents/<node>-<size held>.heartbeat` (one per
size held) and logs the alert (O3, red team R9). `seq` and `boot_count` live in the node's state file and `seq` is saved before the heartbeat leaves, so a
node without a state file sends none. The controller keeps the last accepted heartbeat state per node and stores it as
`seen/<node>.json` when the node's `boot_count` changes and otherwise at most every 300 seconds; it loads it at start,
so a node restored to an older disk or state file is seen across a controller restart (S5). Limit: `seq` and the
checkpoint size held after a restart may be up to 300 seconds old. A heartbeat refused as `state_rollback`, or as
`heartbeat_replay` while it is not the last accepted heartbeat byte for byte (a node signing from restored state has
a lower `seq` too), and that verifies on its own as the node's, is kept as
`incidents/<node>-rollback-<boot_count held>.heartbeat` (one per boot count held) and alerted. A time reset (section 9) reaches the node the way its bundle does, from its sync source; the
node tells the two apart by `typ`.

Upload (J9). The node sends its log to the controller the same way: it dials out, and the batch carries its own
proof. `POST <controller>/node/v1/fleets/<fleet>/logs/<node>/leaves` with a JSON body of at most 4 MiB:

| Member | Rule |
|---|---|
| `from` | uint: the index of the first leaf of the batch; it must be the size of that log the controller holds |
| `leaves` | array of 1 to 1024 strings, each the base64 of one stored leaf exactly as the node's log holds it (section 10.1, at most 36864 bytes) |
| `key_files` | array of base64 epoch key files (section 10.1): exactly one for every epoch leaf in the batch, in the order of those leaves |
| `checkpoint` | the node's checkpoint (section 11) at size `from` + the number of leaves, signed by its log key only |

There is no credential: the checkpoint is the authentication. The controller checks, in this order:

1. A manifest and topology are in force (else 503; the node sends again later).
2. The node is a member of the topology in force (`wrong_node`, 404; the node sends again later, as a topology
   change may be under way).
3. The body (`field_invalid`, 400):
   - it parses;
   - every leaf meets section 10.1 for this fleet and log at index `from` + its position, is not an opener's
     leaf, and has an `epoch` of at least 1;
   - within the batch, an epoch leaf opens an epoch above the one before it, and every other leaf has the epoch of
     the leaf before it;
   - every key file meets section 10.1 (`enc` of the manifest's audit KEM, `ct` 48 bytes) for this log and the epoch of its epoch
     leaf, and is the file that leaf names (`ekf`, J10).
4. The checkpoint as the log signed it, by the rules of section 11:
   - its form (`checkpoint_format`, 400);
   - its origin is `log_origin` + `/` + node (`checkpoint_origin`, 403);
   - it has exactly one signature line, which is by the member's `log_vkey` and verifies (`sig_invalid`, 403; a
     second line is `checkpoint_format`).
5. Its size is `from` + the number of leaves (`checkpoint_format`, 400).
6. One upload per log at a time (else 429; the node sends again later). Nothing before this step takes a lock.
7. `from` is the size held (else `checkpoint_inconsistent`, 409, with `last_size`, the size held: the node sends
   again from there).
8. The root (`checkpoint_inconsistent`, 422, with `last_size`):
   - it is the Merkle root of the leaves held followed by the batch's leaves;
   - where the batch reaches the size the node's last accepted heartbeat stated, the root at that size is the one
     the heartbeat stated.

   A 422 means the node's log is not an extension of what it uploaded and attested before. The controller keeps
   the refused checkpoint as `incidents/<node>-<size held>.txt` (one per size held, so a node cannot fill the
   store) and logs the alert (O3).
9. The first leaf continues the held log's epochs: an epoch leaf opens an epoch above the last one held, any other
   leaf has the last epoch held (`field_invalid`, 400). Epochs run from 1 and are never reused (section 10.1).

Then the controller stores the key files, the leaves and the checkpoint (`pending/<node>/<size>.txt`) before it
answers 200 with `size`. A failure to store is 500, and the node sends again. A key file of an epoch already stored
must be byte-identical.

The checkpoint waits for the witnesses, as an opener's does, across a restart of the controller: a node's log is
published once its checkpoint is cosigned to the manifest's quorum (section 11). The controller reads at most 8
upload bodies at once (else 429).

The node:

- On 409 it sends again from `last_size`.
- On 400, 403 and 422 it stops uploading and counts `upload_refused` in its heartbeat counters: sending the same
  batch again would change nothing.
- Every other answer, and an unreachable controller, it retries, waiting longer while it lasts (up to 10 minutes).
- It sizes a batch so its body stays under the cap.
- After a start it first sends only its last leaf, so leaves the controller already holds are not sent again: the
  controller stores the leaf, or answers 409 with the size it holds.
- The heartbeat's `spool.evidence_from` is the size the controller last acknowledged; leaves above it stay in the
  node's spool.
- The upload resumes from the controller's size after any outage, so a leaf is never skipped (L1).
- If it learns the controller holds more leaves than its own log, it stops uploading and counts `upload_behind`:
  its log lost leaves the controller and the witnesses already hold.
- If it learns the controller holds fewer leaves than it acknowledged, it sends them again and reports it.

## 9. Time reset

Purpose: recover a node whose floor is wrong (a bundle signed under a glitched clock, a year-2099 jump) without
making the floor a brick or a replay tool (S6). Namespace: `jumpcheck-timereset-v1`. Signed by: `k` keys of the
manifest role `timereset`. The role is separate from the root (the root is too rarely at hand for a clock glitch,
and the power is small). Its keys are `ssh-ed25519` or sk keys (OD-10): the operator chose a clock repair that can
be made remotely or by automation at an islanded site over one that needs a person with a token. By policy the keys
are kept offline and never on the controller; a fleet with a second person sets `k` = 2 (section 19 answer 5).
Cases: S6, S8, S2, W1-W3.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | |
| `node` | id | yes | C | one node, never a group |
| `nonce` | b64 | yes | C | exactly 16 bytes: the `reset_nonce` of that node's latest heartbeat |
| `bundle` | object | yes | C | `serial`, `digest`: the node's current high-water bundle |
| `new_floor` | time | yes | C | at or above the binary's build time, below the current floor |
| `max_issued` | time | yes | C | at or above `new_floor`: the latest `issued` the follow-up bundle may have (SF-32) |
| `reason` | enum | yes | - | `clock_glitch`, `signer_clock`, `restore` |
| `issued` | time | yes | - | recorded; the node cannot judge it, its clock is the thing in doubt |

Refusals, in this order: `wrong_node`; `reset_nonce` (not the node's current nonce: replayed or meant for another
state); `manifest_mismatch` (`bundle` is not the high-water bundle); `reset_floor` (`new_floor` below build time, not
below the current floor, or above `max_issued`); `sig_threshold` (fewer than `k` distinct role keys). A reset only
ever lowers `F`. Effects: `F = new_floor`; the nonce is replaced; a `node_event` leaf is written; the heartbeat flags
`reset_pending`; the floor is not raised from the wall clock; every open is refused with `reset_pending` until a
bundle with a higher serial and `new_floor <= issued <= max_issued` is applied. A bundle outside those bounds is
refused with `reset_floor`, so a bundle that was pre-signed under the same glitched clock cannot raise the floor
again. A reset alone never reopens access: replaying expired certificates or tickets needs this key, the bundle key
and the host clock together. No time checks apply to the object itself.

Keeping the key off the controller (OD-10). A format cannot see where a software key is stored, so the rule is
enforced where it can be detected and is policy everywhere else:
- Manifest load refuses a `timereset` key that is also in another slot (`field_invalid`, section 4.1): a bundle key,
  the `ctl` log key, an issuer CA and every other role.
- The controller and the signer refuse to start while their key store holds a private key of the `timereset` role
  (`timereset_key_online`, S8).
- Every applied reset is a `node_event` leaf in the node's log, sets `reset_pending` in the heartbeat and is an
  alert at the controller (L7), so a reset that nobody ordered is seen.

Residual, stated plainly: a software key can be copied without a trace. A compromised host that holds one (`k` = 1),
or `k` such hosts, can lower a node's floor without any person acting; with sk keys the same step needs the token
and a touch. The guards above bound it and do not remove it: the reset needs that node's current nonce, only lowers
`F`, never below the build time, and opens stay refused until a follow-up bundle inside `max_issued`, which needs
the bundle key. The threat model records it.

## 10. Audit leaf

Purpose: the evidence record (ADR-0006, ADR-0014). One append-only RFC 6962 Merkle log per node, one per fleet for
control-plane events (log id `ctl`), one per opener (its `id`, section 4.1), and one per bastion adapter (its `id`,
section 10.9, J13), same format; opener records are stored
in clear (section 10.1). Leaves are not signed one by one: the checkpoint commits to them, and an `auth_ok` leaf carries
the user's own signature. Namespace: none (`typ` only: `jumpcheck-leaf-v1`). Cases: V1-V4, O1-O4, O6, L1-L5, L9, K3, F8,
B3, D1, Q1, Q5, Q7, Q16; R1 reserved.

The `ctl` log is an append-only, witnessed **operator statement**, and every auditor bundle labels it so (section 19
answer 7, OD-3). What is proven without trusting the operator: an approval (the `approval` leaf carries the
approver's own signature, and the ticket inside the node's `auth_ok` stays the primary proof), and that a logged
read was asked for by its reader (the `evidence_read` leaf carries the reader's signed receipt, section 10.6). What
stays operator-vouched by nature: deny decisions, the batches of a push export, and that the log holds every read.

An opener log is the opener's own witnessed statement of every opening (ADR-0019 OP1): for which receipt, over
which scope, and what it answered. It is checked against the `ctl` log (section 10.4), so an opening for a read
that `ctl` does not carry is the opener's signed evidence that the controller left a read out. What a key holder
does by hand with its own copy of the `audit_key` private key is outside every log.

### 10.1 Stored leaf (what is hashed)
Leaf hash = SHA-256(0x00 || stored leaf bytes); interior nodes per RFC 6962. The stored leaf is JCS-S:

| Field | Type | Req | Limits |
|---|---|---|---|
| `v`, `typ`, `fleet` | common | yes | |
| `log` | log id | yes | node id, `ctl`, or a bastion id (`bst-...`, section 10.9) |
| `idx` | uint | yes | leaf index, from 0, no gaps; must equal the leaf's position in the tree (SF-33) |
| `epoch` | uint | in node, bastion and `ctl` logs | epoch number, from 1, never reused in a log (D1) |
| `ekc` | b64 | only in an epoch leaf | exactly 32 bytes: commitment to the epoch key, HMAC-SHA-256(epoch key, `jumpcheck-epoch-kc-v1:<fleet>:<log>:<epoch>`) |
| `ekf` | b64 | in every epoch leaf, in no other | exactly 32 bytes: SHA-256 of the epoch's key file, its exact bytes (J10) |
| `state` | object | in an epoch leaf of a node log, and in the leaf of a `bundle_apply` record | `bundle_serial`, `bundle_digest`, `manifest_serial`, `topology_serial`, in clear (SF-17) |
| `salt` | b64 | in every other leaf | exactly 16 random bytes, new for every write (SF-15) |
| `kc` | b64 | in every other leaf | exactly 32 bytes: key commitment, HMAC-SHA-256(leaf key, `jumpcheck-leaf-kc-v1`) |
| `ct` | b64 | in every other leaf | at most 24592 bytes: AES-256-GCM(leaf key, nonce, record, AAD), ciphertext then the 16-byte tag |
| `rec` | object | in an opener log, and only there | the record (section 10.3) in clear |

An opener log's leaf has `v`, `typ`, `fleet`, `log`, `idx` and `rec`, and none of `epoch`, `ekc`, `state`, `salt`,
`kc`, `ct`. Its records hold request ids, indices and digests, which the operator already sees in the jobs it
passes on, so sealing them would hide nothing from the operator and would stop a reader from checking its own
opening without a key. A node or `ctl` leaf with `rec`, or an opener leaf with one of the sealed members, is
`leaf_invalid`.

Derivations (all labels are ASCII; `<fleet>`, `<log>` are the member values, `<epoch>` and `<idx>` are decimal):
- Epoch key: 32 random bytes. A new epoch starts at every node start and at every retention boundary; its first
  leaf is the epoch leaf. A node never keeps an epoch key across a restart.
- Leaf key = HKDF-SHA256(IKM = epoch key, salt = `salt`, info = `jumpcheck-leaf-v1:<fleet>:<log>:<epoch>:<idx>`),
  32 bytes. After a snapshot rollback or a crash before commit, a second write at the same `idx` has a new salt,
  and after a restart also a new epoch key, so no key and nonce pair is ever used for two records.
- Nonce = `idx` as a 12-byte big-endian unsigned integer.
- AAD = the stored leaf bytes with the base64 text of `ct` removed: the byte string `"ct":"<base64>"` becomes
  `"ct":""`. The substitution is exact because JCS-S is canonical and no other value can contain a quote.

Epoch key file (outside the Merkle tree; the epoch leaf names it by `ekf`; never exported): `<log>/epoch-<epoch>.key.json`, JCS-S:
`enc` (b64, the audit KEM's encapsulation: exactly 1120 bytes for `mlkem768x25519`, 32 for `x25519`), `ct` (b64,
exactly 48 bytes), `epoch`, `fleet`, `log`, `typ` = `jumpcheck-epoch-key-v1`, `v`; at most 2048 bytes. It is the
HPKE base-mode seal of the epoch key to the manifest's `audit_key` with its `audit_kem`, with
info = `jumpcheck-epoch-v1:<fleet>:<log>:<epoch>` and empty AAD. It is not signed: the `ekc` in the tree
authenticates what it opens to, and the epoch leaf's `ekf` names the file itself: whoever holds a key file can check
it is the one the log key signed for without the audit key, so a substituted file is refused before it is kept (J10).

### 10.2 What this buys, and what it does not
- Inclusion and consistency verify on stored bytes, without any key (L5, T0 of ADR-0015).
- Disclosing one leaf key opens exactly one leaf, so a filtered export (section 10.7.1) carries every leaf and the
  keys of the selected records only (V4, Q1); `kc` stops one ciphertext from being opened to two different records.
- **Erasure** (D1, ADR-0009, SF-5): deleting an epoch's key file, every copy of it, erases that epoch's content
  while every proof stays valid, because the tree holds only the commitment. Draft 1 put the wrap inside the hashed
  leaf, where it could never be deleted. The review's other option, one recipient key per epoch in the manifest,
  gives the same result at the cost of a root ceremony per epoch; v1 takes the file (OD-11).
- What erasure does not cover, stated plainly: a key file that was copied before deletion still opens for whoever holds
  the `audit_key` private key, so key files live only in the node spool, in the controller's store (where they stay
  sealed: the controller holds the `audit_key` private key only in custody `single_party`) and at the opener; and a leaf
  key that left in an auditor bundle or a T2 export cannot be recalled.
- An opened epoch key that does not match `ekc`, or a key file of another log or epoch (HPKE open fails on `info`),
  is `leaf_invalid`, and so is a key file whose SHA-256 is not the epoch leaf's `ekf`, with or without the audit key.
  A leaf whose `epoch` has no earlier epoch leaf is `leaf_invalid`.
- The `state` member lets anyone who holds the stored leaves, without any key, see which bundle each node ran and
  when it changed. It leaks serial numbers and nothing else.

### 10.3 Record (the plaintext)
JCS-S with common members `v`, `kind`, `t` (time), and for connection kinds `sid`. Limits: at most 24576 bytes.

| Kind | Log | Members (all required unless marked opt) |
|---|---|---|
| `auth_ok` | node | `sid`, `user_raw` (b64, at most 64 bytes: the SSH user name exactly as sent), `alg` (enum: the three certificate types of section 3), `cert` (b64, at most 16384 bytes: the full certificate with ticket and delegation), `user_sig` (b64, at most 256 bytes: the publickey-auth signature), `host_sig` (b64, at most 256 bytes: the binary SSHSIG by the node's host key, namespace `jumpcheck-auth-ok-v1`, hash `sha512`, over the JCS-S encoding of this record with `host_sig` left out; N10), `host_key` (b64, at most 512 bytes: the node's host public key as an SSH wire blob; its fingerprint equals the topology member's `host_key`), `key_fp`, `ca_fp`, `serial`, `principal`, `pred` (group id, `client` or peer label), `src` (address, opt, ADR-0009), `client_version` (b64, at most 64 bytes, opt), `kex` (enum `mlkem768x25519-sha256`, `curve25519-sha256`, opt; the key exchange the session was keyed with, H12; required from draft 7); for a login on a front listener (H15) `via` (enum `front`), `front` (id, opt: the front's local id), `src_claimed` (address, opt: what the front's PROXY v2 header claimed, no authority) and no `src`; a record with `via` and `src` fails V2; `hop` (b64, at most 1024 bytes: the previous node's statement envelope as received) and `pred_node` (id: its signer), together or not at all, under `pred_auth` `key` (H16); `worker_reported` (opt, set of `client_version`, `kex`: members a worker process reported rather than the monitor observed, J12) |
| `ticket_use` | node | `sid`, `ticket_id`, `seg`, `holder_key_fp`, `scope`, `origin`, `ok` (bool), `reason` (code, if not ok), `approvers` (set of approver id, at most 8) |
| `open_ok` (connection open) | node | `sid`, `ch` (uint), `rule`, `rule_kind` (the rule's `kind`), `target`, `ticket_id` (absent exactly for a break-glass session, whose `break_glass` record names the rule; N7), `scope`, `origin`, `view_enforced` (opt) |
| `open_refused` (connection refuse) | node | `sid`, `reason` (code), `target_raw` (b64, at most 128 bytes), `rule` (opt) |
| `close` (connection close) | node | `sid`, `ch`, `reason` (`client`, `target`, `cert_expired`, `ticket_expired`, `deny_listed`, `bundle_change`, `bundle_expired`, `idle`, `audit_full`, `shutdown`, `break_glass_window`, `view_violation`, `worker_exit`), `bytes_in`, `bytes_out`, `dur_ms`, `worker_reported` (opt, bool: the reason came from the worker process, J12) |
| `suppressed` | node | `reason` (code), `count`, `from`, `to` (time), `sid` (opt) (O2) |
| `bundle_apply` | node | `serial`, `digest`, `policy_hash`, `manifest_serial`, `topology_serial`, `prev_serial`, `ok`, `reason` (if not ok); optional (draft 7, section 5.1): `approval_seq`, `grant`, `deny_hw` (digest of the deny entries kept, as one JCS-S array); the leaf's clear `state` must say the same |
| `break_glass` | node | `sid`, `ca_fp`, `serial`, `key_fp`, `rule`, `after_s` (seconds past `not_after`) (B1-B3) |
| `node_event` | node | `event` (`start`, `clock_regress`, `time_reset`, `listen_retry`, `audit_low`, `epoch`, `unclosed`), `detail` (object of uint and id values, at most 8 members; for `unclosed`: `count`, the channels open when the node last stopped, J12) |
| `approval` | ctl | `ticket_id`, `seg`, `request_id` (opt), `approver` (approver id), `type`, `principal`, `rule`, `decision` (`approve`, `deny`), `payload_digest`, `reason_ref` (opt, change reference, deny only); for `approve` also `payload` (b64, at most 1536 bytes: the segment payload) and `sig` (the approver's signature entry, as in section 1.2), which make the leaf self-proving |
| `evidence_read` (read above T0) | ctl | `request_id`, `principal` (the reader as enrolled), `receipt` (b64, at most 8192 bytes: the read receipt envelope, section 10.6), `reader` (object `iss`, `sub`: b64, at most 255 bytes each), `tier` (`t1`, `t2`), `surface` (`api`, `export`, `report`, `mcp`, `config`), `query_hash` (digest), `logs` (set of log id, at most 64), `from_idx`, `to_idx`, `reason` (b64, at most 256 bytes, required for `t2`), `second` (approver id) and `second_approval` (b64, at most 4096 bytes: the read approval envelope, section 10.6.1), both or neither, both required for `t2` (draft 8 J2) (Q4, Q5) |
| `export` | ctl | `export_id` (id), `sink` (id), `format` (`ocsf-jsonl`, `rfc5425`, `auditor-bundle`, `access-jsonl`), `logs`, `from_idx`, `to_idx`, `records` (uint), `digest` (of the exported bytes), `config_request` (request id, opt: for a batch pushed to a sink, the `evidence_read` leaf whose standing receipt covers this export) |
| `opening` | opener | `purpose` (`read`, `detect`, `export`), `request_id` (for `read` and `export`: the read's id, for `export` the standing receipt's), `receipt` (digest of the receipt envelope bytes; for `read` and `export`), `ctl_idx` (uint: index of the `evidence_read` leaf that carries that receipt; for `read` and `export`), `logs` (set of log id, 1 to 64, node logs and `ctl`), `from_idx`, `to_idx` |
| `answer` | opener | `opening` (uint: index of the `opening` leaf in this log), `answer` (digest of the answer bytes before framing), `size` (uint, at most 16777216: their length), `leaves` (uint: how many leaves were opened) |

Rules: pre-authentication events are counters in the heartbeat, never leaves (O6). Space is reserved for `open_ok`
and `close`; when a leaf cannot be encrypted, appended or committed, new opens are refused with `audit_unavailable`
(O1, L9). No kind carries session content, keystrokes or target credentials. Because the user name is stored as raw
bytes, no user name can make the leaf unwritable (SF-10). The controller refuses a T2 read without a reason
(`read_reason_missing`), a T2 read without a valid read approval (`read_second_approver`, section 10.6.1)
and a read without the reader's signed receipt (`receipt_missing`), and writes the `evidence_read` leaf with that
receipt before it answers (Q4, Q5, Q16).

Opener records (ADR-0019 OP1). The opener writes and syncs the `opening` leaf before it opens an epoch key file
for that opening, and the `answer` leaf after it has built the answer and before it releases it. One leaf cannot
do both, because the answer's digest exists only after the opening. An `opening` without an `answer` is an
opening that did not finish (a missing key file, a crash), not a refusal. For `read` and `export` the opener opens
nothing until it holds the stored `evidence_read` leaf at `ctl_idx` with its leaf key, and has checked that the
leaf opens, carries exactly the receipt, and that the receipt passes section 10.6. A `detect` opening is the
opener's own detection run (ADR-0019 OP4) and has none of `request_id`, `receipt` and `ctl_idx`. Breaks, all
`leaf_invalid`: a `read` or `export` opening without one of the three, a `detect` opening with one, `to_idx`
below `from_idx`, an `answer` that names no earlier unanswered `opening` of its log.

### 10.4 Verifier refusals

| Check | Reason |
|---|---|
| stored bytes do not hash to the proven leaf hash; one flipped byte names the first bad index | `leaf_hash_mismatch` (O4) |
| an index is absent, or an epoch's leaves are gone while its key file is said to exist | `leaf_missing` (L9) |
| a stored leaf or opened record breaks this section; `idx` is not the tree position; `salt` is missing; `kc` or `ekc` does not match the disclosed key; a `bundle_apply` record contradicts its `state` | `leaf_invalid` |
| `auth_ok`: `user_sig` does not verify over the SSH publickey-auth data rebuilt from `sid`, `user_raw`, `alg` and the key in `cert`; `host_key` is not the key the topology pins for the leaf's node, or `host_sig` is not its SSHSIG over this record without `host_sig` in namespace `jumpcheck-auth-ok-v1` (a signature over `sid` alone, as the key exchange sends every client, does not count: N10); `key_fp`, `ca_fp`, `serial`, `principal` or `alg` differ from the certificate; the certificate or its ticket fails its own section at the record's `t`, against the bundle in force | `leaf_evidence_invalid` (V2) |
| the same `sid` in two `auth_ok` leaves of one log, or in two logs of one fleet | `leaf_evidence_invalid` (SF-3) |
| an `approval` leaf whose `sig` does not verify over `payload`, or whose `payload_digest` is not the digest of `payload` | `leaf_evidence_invalid` |
| an `evidence_read` leaf without a `receipt`; an `export` leaf whose `config_request` names no `evidence_read` leaf with a standing receipt for that `export_id` | `receipt_missing` |
| an `evidence_read` leaf whose receipt fails section 10.6 (signature, reader key, time against the record's `t`) | `leaf_evidence_invalid` |
| an `evidence_read` leaf whose record contradicts its receipt | `receipt_mismatch` |
| an opener leaf with a sealed member or without `rec`; a node or `ctl` leaf with `rec`; an opener record kind in another log, or another kind in an opener log; an opener record that breaks the rules of section 10.3 | `leaf_invalid` |
| an `opening` for `read` or `export` whose `ctl_idx` names a `ctl` leaf that the verifier holds and can read (opened, or an epoch leaf) and that is not an `evidence_read` with that `request_id` and a receipt of digest `receipt`. Not judged while that leaf is not held or not open | `opening_unlogged` |
| inclusion or consistency proof fails | `inclusion_invalid` (V4) |

### 10.5 Session id invariants (format-relevant, SF-3)
`auth_ok` stores `sid`, `user_sig` and the certificate so that third parties can check them; the same three values
are what an SSH server needs to accept an authentication. So:
- **The monitor computes H.** It owns the server's key-exchange share and derives the exchange hash from the
  transcript bytes itself. A worker never supplies H, and the monitor never signs or accepts an H that it did not
  compute.
- The monitor keeps a persisted replay set of every `sid` it accepted, for `cert_ttl_max_s + skew_s`. A second
  authentication with a known `sid` is refused with `sid_replay`.
- `jumpcheck-verify` refuses a `sid` that appears twice (table above).
- `user_sig` is replayable material while its certificate is valid. An auditor bundle or T2 export therefore
  contains the leaf key of an `auth_ok` leaf only when that certificate's `valid_before + skew_s` has passed,
  unless the export is made with an explicit override that is itself recorded in the `export` leaf.

### 10.6 Read receipt (OD-3)
Purpose: make a read above T0 the reader's own signed statement instead of the operator's word.
Namespace: `jumpcheck-read-receipt-v1`. Signed by: the reader's key, one signature; the key is `ssh-ed25519` or
`sk-ssh-ed25519`, enrolled in the holder registry with kind `reader` (section 18). Carried as an envelope in the
`evidence_read` leaf; the reader keeps the same bytes. Cases: Q16, Q4, Q5; W1-W3 apply.

Order of a read (normative; receipt first, ADR-0019 OP0). No record is opened before the reader has signed:
1. The reader sends the query. The controller checks it against the tier rules without opening anything and
   returns a request: a fresh `request_id` and the digest of the query bytes as received.
2. The reader makes a fresh X25519 key pair for this read (`answer_key`; in a browser a non-extractable WebCrypto
   key), builds the payload below from its own query and the request, signs it, and sends the envelope.
3. The controller verifies it and writes the `evidence_read` leaf that carries the envelope bytes. Only then are
   records opened, by one of the fleet's openers (section 4.1; in custody `single_party` the operator runs it): it
   checks the leaf and the receipt itself, writes its `opening` leaf, opens, builds the answer, writes its `answer`
   leaf and signs the answer statement (section 10.3, below). A read whose `logs` is `ctl` alone is answered by the
   controller, which holds that log's epoch keys, with no opening and an empty statement; in custody `keyless` it
   is the only read a fleet can answer. No receipt, no opening, no answer (`receipt_missing`).
4. The statement and the answer are framed, padded and sealed to `answer_key` (below) and released with the index
   and leaf key of the `evidence_read` leaf; whoever relays them cannot read them. The reader opens them, checks
   the statement and keeps both with the envelope. On request the controller hands the reader
   its own stored `evidence_read` leaf and, once a cosigned checkpoint covers it, the inclusion proof; the leaf key
   only while it holds that epoch's key.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | |
| `request_id` | request id | yes | C | the controller's id for this read, from step 1; one receipt per id |
| `reader` | principal | yes | C | the reader, as enrolled |
| `tier` | enum | yes | C | `t1`, `t2` |
| `surface` | enum | yes | C | `api`, `export`, `report`, `mcp`, `config` |
| `query` | digest | yes | C | digest of the query bytes as the reader sent them; for `config`, of the export configuration bytes |
| `answer_key` | b64 | unless `surface` is `config` | C | exactly 32 bytes: the X25519 public key of this read, used once; the answer is sealed to it |
| `export_id` | id | if `surface` is `export` or `config` | C | the export this read belongs to |
| `logs` | set of log id | yes | C | 1 to 64: scope |
| `from_idx`, `to_idx` | uint | yes; `to_idx` optional for `config` | C | leaf index range, inclusive; a `config` receipt without `to_idx` is a standing receipt |
| `reason` | b64 | if `tier` is `t2` | C | at most 256 bytes; signed by the reader, so the stated reason is the reader's |
| `nonce` | b64 | yes | C | exactly 16 random bytes, chosen by the reader |
| `time` | time | yes | C | the reader's clock at signing |

The envelope holds exactly one signature entry, of type `sshsig`; a second entry is `size_exceeded`. Caps: payload
4096, envelope 8192. An MCP call is a read like any other: the MCP server passes the caller's receipt on and gets
no answer without one.

Sealed answer. The frame is a 4-byte big-endian length and the answer statement envelope (length 0 for a
`ctl`-only read), a 4-byte big-endian length and the answer bytes (the query result, the report or the export
file), then zero bytes up to the smallest power of two that is at least 1024 and holds them, so the sealed size
shows the bucket and not the row count; at most 16 MiB of answer bytes. The frame is sealed with HPKE (RFC 9180)
base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, empty AAD, to `answer_key`, with info
`jumpcheck-answer-v1:<fleet>:<request_id>`; the sealed answer is `enc || ct`.

Answer statement (ADR-0019 OP0, OP1): the opener's signed word that it answered this receipt with these bytes.
Namespace: `jumpcheck-answer-v1`. Signed by: the `key` of the manifest opener whose `id` is the statement's `log`,
one signature entry of type `sshsig`. Caps: payload 1024, envelope 2048.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | |
| `request_id` | request id | yes | C | the read's id |
| `receipt` | digest | yes | C | of the receipt envelope bytes the opener checked |
| `log` | log id | yes | C | the opener's `id`, which is its log |
| `opening`, `answer_idx` | uint | yes | C | indices of its `opening` and `answer` leaves in that log |
| `answer` | digest | yes | C | of the answer bytes |
| `size` | uint | yes | C | their length, at most 16777216 |
| `time` | time | yes | C | the opener's clock at signing |

The reader, and `jumpcheck-verify` on a kept answer, refuse in this order (with section 1.4 for the envelope and
the payload):

| Check | Reason |
|---|---|
| the sealed answer does not open; the frame is not exactly its bucket; the padding is not zero; a length runs past the frame; the statement is empty and the read's `logs` is not `ctl` alone | `answer_invalid` |
| a second signature entry | `size_exceeded` |
| signed by a key that is no manifest opener key (step 3) | `sig_key_unknown` |
| `time > now + skew_s` | `not_yet_valid` |
| signed by an opener other than the one `log` names | `sig_key_binding` |
| `request_id` or `receipt` other than the reader's own | `receipt_mismatch` |
| `answer` or `size` other than those of the answer bytes | `answer_mismatch` |

Once a cosigned checkpoint of the opener log covers `answer_idx`, its `opening` and `answer` leaves say the same
to anyone who holds the log, without a key.

Push exports. A sink that receives a stream (RFC 5425, OTLP) cannot sign. The person who configures such an export
signs one standing receipt (`surface` = `config`, no `answer_key`, `to_idx` absent for an open end); each later
batch is an `export` leaf whose `config_request` names it. A pulled export (auditor bundle, access file) has a
receipt per download, and the file is the sealed answer; its digest is in the `export` leaf.

Refusals at the controller, beyond section 1.4, in this order:

| Step | Check | Reason |
|---|---|---|
| 7 | `tier` is `t2` and `reason` is absent | `read_reason_missing` |
| 9 | `time > now + skew_s` | `not_yet_valid` |
| 9 | `now >= time + 300 + skew_s`: a receipt is good for 300 seconds | `expired` |
| 10 | `request_id` is not an open request of this controller, or already has a receipt in the `ctl` log | `receipt_replay` |
| 11 | the valid signer is a reader key, but not the one registered for `reader` | `sig_key_binding` |
| 11 | `reader`, `tier`, `surface`, `query`, `export_id`, `logs`, `from_idx`, `to_idx` or `reason` differs from the request the controller holds | `receipt_mismatch` |

A key that is not a reader key in force (a `native` holder key, a reader holder past its `not_after`, an unenrolled
key) is `sig_key_unknown` at step 3. `jumpcheck-verify` repeats these checks on every `evidence_read` leaf, with the
record's `t` as `now` and the record's members as the request (section 10.4); it needs the reader holder objects,
which the auditor bundle carries for every reader its leaves name.

Checking a reader's receipt set (`jumpcheck-verify receipts`, Q16). Input: the receipts a reader holds, the proofs
it was given, and a cosigned checkpoint of the `ctl` log; an auditor with the leaf keys can use the opened
`evidence_read` leaves instead of the proofs. A held receipt is in the log when an `evidence_read` leaf carries
exactly its envelope bytes and that leaf is included under the checkpoint. A held receipt that verifies, is older
than the manifest's `checkpoint_interval_s` plus `skew_s`, and is not in the log is the finding `receipt_unlogged`.

What a receipt proves, and what it does not:
- Proven, without trusting the operator: a logged read was asked for by that reader key, for that query, tier,
  scope and reason, at about that time, and nothing was opened for it before the reader signed. The operator cannot
  invent a read in a reader's name, and cannot change the scope or the reason of a logged read afterwards. What the
  answer contained is not in the receipt; the opener's signed answer statement carries it.
- Not prevented: the operator can still omit a read. A controller that answers without writing the leaf, or that
  hands data out by another road, leaves nothing in the log. The `ctl` log stays an operator statement about
  completeness.
- What the reader can do about an omission: the reader holds the receipt and the answer. Together they prove the
  omitted read to a third party when the answer contains material that only the controller could give: leaf keys
  that match the `kc` commitments of cosigned leaves, as in every T2 answer and every auditor bundle. So the
  operator cannot deny such a read.
- With an opener the answer statement closes the rest: in custody `opener` it is the customer's opener's signed word
  that it answered that receipt, and its log says the same, so a receipt with its statement proves the read even
  for a T1 answer (pseudonyms, which a third party cannot check). The limit: in custody `single_party`, and for a
  `ctl`-only read, the statement is the operator's own or absent, and a receipt with a T1 answer is the reader's
  signed claim against the operator's log. `receipt_unlogged` is then a finding to investigate, not a proof; a
  controller-signed offer would close this and is deferred (section 20).
- Denials are not covered: a refused read leaves no receipt, and deny decisions stay operator-vouched.

### 10.6.1 Read approval (T2 second person, draft 8 J2)
Purpose: the second person of a T2 read, as a signature by someone the customer named in the root-signed manifest,
checked by the opener and by `jumpcheck-verify`, never a name the controller writes (ADR-0019,
ADR-0015 T2). The access `approvers` cannot give it: they include node machine keys (`agent`) and, in a managed
fleet, the operator's own staff. Prior art: four-eyes de-pseudonymisation agreements name a separate role (data
protection officer, works council); customer-approval services take approvers the customer designates.

In v1 every T2 read needs one by default, not only a read by a subject of the records: the opener cannot tell who a
subject is before it opens, and the rule that needs no opening is the one that holds before anything is decrypted. A
fleet whose manifest has no `read_approvers` makes no T2 read (`read_second_approver`). The fleet's root may waive the
rule with `read_approval_waived: true` in a manifest: a T2 read logged while that manifest is in force (the newest
manifest issued at or before the read's `t`) needs no `second`, and `jumpcheck-verify` states the waiver in every
verdict over the fleet, so one person re-identifying people, themselves included, is never silent. A `second` that is
present is checked whether or not the rule is waived. The rule covers every T2 receipt
whatever its `surface`, and a `ctl`-only T2 read, which the controller answers, is checked the same way by
`jumpcheck-verify`. Formats may change before 1.0 (ADR-0020): no T2 leaf written under the earlier rule is accepted.

Order: the controller returns the request (section 10.6 step 1); the approver's tool gets the query bytes, recomputes
their digest, shows the decoded query (scope, range, reason, filter) and the reader, and signs; the reader signs
the receipt and sends both. Signing the request, not the receipt, lets a person take longer than the receipt's 300
seconds.

Namespace: `jumpcheck-read-approval-v1`. Signed by: the `key` of the manifest `read_approvers` entry that
`approver` names, one signature entry of type `sshsig`. Caps: payload 1024, envelope 4096.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | |
| `request_id` | request id | yes | C | the read's request id |
| `query` | digest | yes | C | of the query bytes: the approver approves this scope, range, reason and filter |
| `reader` | principal | yes | C | the reader the request is for |
| `approver` | id | yes | C | the `read_approvers` id whose key signed |
| `time` | time | yes | C | the approver's clock at signing |

Checks, wherever an `evidence_read` is checked (controller, opener, `jumpcheck-verify` step 4), at the record's `t`,
after the receipt's own checks: a `t2` record carries `second` and `second_approval` (`read_second_approver`); the
envelope parses and its one signature verifies under the key of the `read_approvers` entry named by `approver` in
the newest manifest at `t` (`sig_key_unknown`, `sig_invalid`; `sig_no_presence` without user verification,
which a read approver always needs; `sig_key_binding` when another read approver's key signed); `fleet`,
`request_id`, `query` and `reader` are the record's `fleet`,
`request_id`, `query_hash` and `principal`, and `second` equals `approver` (`receipt_mismatch`); that entry's
`subject` is not the record's `principal` (`read_second_approver`: nobody approves their own read); `time` is at or
after the receipt's `time` - 86400 and not after the receipt's `time` + `skew_s` (`expired`, `not_yet_valid`).

Residuals: one person holding a reader key and a read approver key under two names is two people to the format; the
bundle names the approver id so an auditor can ask. A read approver is removed only by a new manifest (a root
ceremony), not by a bundle's `approver_set`, so removal is slower than for access approvers.

### 10.7 Auditor bundle (Q2, draft 5)
Purpose: everything an auditor needs to check a fleet's evidence on an offline machine, with `jumpcheck-verify bundle`
and, for its signatures and hashes, with stock tools (`sha256sum`, `ssh-keygen -Y verify`). Nothing in it is
trusted because it is in the bundle: every claim chains to the genesis digest the auditor pins out of band.

Layout (a directory; a transport may wrap it in a tar file, which is not part of the format):

| Path | Content |
|---|---|
| `SHA256SUMS` | `sha256sum` output (`<64 hex>  <path>`, LF) for every other file, sorted by path; `sha256sum -c` checks it |
| `statement.json` | JCS-S, below |
| `manifests/<serial>.json` | the manifest payload bytes, serial as 4 or more decimal digits with leading zeros, every serial from 1; one spelling per serial (`0001`, never `00001`) and no other file under `manifests/` or `topologies/` (`auditor_bundle_invalid`, step 2: another spelling could hide the newest serial) |
| `manifests/<serial>.json.sig`, `.sig.2` ... | one armored SSHSIG each, as stored (section 1.2) |
| `topologies/<serial>.json`, `.sig` ... | the same for the topology chain |
| `bundles/<node>/<serial>.json` | the bundle envelope of each serial a node log's `state` names |
| `logs/<log>/leaves/<idx>.json` | every stored leaf of the log from 0 to the size of its last checkpoint, exact bytes |
| `logs/<log>/checkpoints/<size>.txt` | every cosigned checkpoint of the log the bundle relies on, in size order |
| `logs/<log>/consistency/<a>-<b>.txt` | the consistency proof between consecutive checkpoint sizes a < b: one base64 hash per line |
| `logs/<log>/keys/<idx>.key` | a leaf key (base64 of 32 bytes, then LF) for each leaf the bundle opens |
| `readers/<principal>.json` | the reader holder envelope (section 18) of every reader an `evidence_read` leaf names, the release's reader included |
| `README.md` | optional rendering for people; never input to verification |
| `release/SHA256SUMS` | `sha256sum` output for every other file under `release/`, sorted by path |
| `release/receipt.json` | the read receipt (section 10.6) the bundle's reader signed before anything was opened, with `surface` `export`, the statement's `export_id`, and `query` the digest of the export request (below) |
| `release/answer.json` | the answer statement envelope (section 10.6) of the opener that answered the receipt, with `answer` the SHA-256 of the bytes of `SHA256SUMS` and `size` their length; required unless the statement's `logs` is `ctl` alone, absent then |
| `release/ctl/leaves/<idx>.json` | the `ctl` leaves from the statement's `ctl` size to the release checkpoint's size: the `evidence_read` carrying the receipt and the `export` leaf |
| `release/ctl/keys/<idx>.key` | a leaf key for the release's own leaves: the `evidence_read` carrying the receipt and the `export` leaf (both required: without them the release is `export_mismatch`), and for any `approval` leaf in the stretch (access approvals, operator decision 2026-12-12). Every other release leaf (another reader's read, another export, an epoch leaf) ships sealed with no key and counts only toward the tree; a release that opens one is `auditor_bundle_invalid` (step 6), so a release discloses no other reader's read |
| `release/ctl/checkpoint.txt`, `release/ctl/consistency.txt` | a cosigned `ctl` checkpoint covering the release leaves, and the consistency proof from the statement's `ctl` size |

The bundle content is everything `SHA256SUMS` lists; `release/` is not listed, because a digest cannot cover the
leaf that records it. A bundle is made in the order of section 10.6, receipt first (S5, draft 7; draft 6's F10 had
the reader receipt the content, which holds leaf keys and so exists only after opening):
1. The auditor asks for an export: an `export_id`, the logs with their sizes and, for a filtered bundle, the
   filter. The export request is the JCS-S object `{"export_id": ..., "filter": ..., "logs": [{"log": ...,
   "size": ...}, ...]}`, `filter` present exactly when the statement has one, `logs` sorted by `log`, exactly as
   the statement's `export_id`, `filter` and `logs` will be. The controller returns a request whose query digest is the digest of
   those bytes.
2. The reader signs the receipt (`surface` `export`); the controller logs `evidence_read` at time `t_r`.
3. The opener named for the read checks the leaf and the receipt, writes its `opening` leaf, derives the leaf keys,
   makes the bundle with `created` >= `t_r`, writes its `answer` leaf and signs the answer statement over the bytes
   of `SHA256SUMS`. In custody `single_party` the operator runs the opener. A bundle whose `logs` is `ctl` alone is
   made by the controller, with no opening and no statement; it is the only bundle a `keyless` fleet can have.
4. The controller logs the `export` leaf naming SHA-256 of `SHA256SUMS`, and hands over `release/`.

The statement's `logs` must include `ctl`.

Statement (`typ` = `jumpcheck-auditor-bundle-v1`, unsigned):

| Field | Type | Req | Limits |
|---|---|---|---|
| `v`, `typ`, `fleet` | common | yes | |
| `genesis` | digest | yes | the genesis digest; the auditor compares it with the one pinned out of band |
| `export_id` | id | yes | names the `export` leaf in `release/` (format `auditor-bundle`) whose `digest` is SHA-256 of the bytes of `SHA256SUMS` |
| `created` | time | yes | when the bundle was made; the leaf-key rule below is judged at this time |
| `filter` | object | no | `{"principal": <principal>}`: the bundle opens only that principal's records (section 10.7.1) |
| `withheld` | uint | yes (draft 8 J3; required since the code review, RT-5) | records whose leaf key the producer held back under section 10.5 (an `auth_ok` whose certificate is still valid, with the records of its session); the verdict states the count and why. Step 5 counts the sealed records (leaves of `ctl` and node logs without a key, epoch leaves not counted): in a whole bundle `withheld` equals that count, in a filtered one it is at most that count (`auditor_bundle_invalid`), so a producer cannot hide a record without saying so. Which records were withheld stays the producer's word: a sealed leaf cannot be told apart. A fleet whose epoch key files were erased cannot export the erased range in v1 (the opener refuses with `leaf_missing`) |
| `newest` | array of object | no (draft 8 J3) | per log, `log` and `size`: the newest cosigned size the producer had verified at `created`; the verdict shows it beside the exported size, so a stale export is visible |
| `logs` | array of object | yes | 1 to 64, sorted by `log`: `log` (log id), `size` (the last checkpoint's size) |

Verification, in this order; the first failure is the verdict. Each step runs over every log before the next
begins (section 17.6):
1. Every file listed in `SHA256SUMS` exists and hashes as listed, and no other file exists except `README.md` and
   the files under `release/`;
   `statement.json` parses; logs, paths and serials are consistent with it (`auditor_bundle_invalid`).
2. `genesis` equals the pinned digest and the digest of `manifests/0001.json` (`genesis_mismatch`); the manifest
   chain verifies serial by serial (section 4.1), then the topology chain (section 4.2).
3. Per log: each checkpoint verifies (section 11) against the newest manifest and topology, consecutive
   checkpoints are consistent with the given proofs, and the leaves 0 to `size` - 1 hash to the last checkpoint's
   root (`inclusion_invalid`).
4. Per log, in index order: each leaf passes op append (section 10.4) with its leaf key when one is given; an
   `auth_ok` leaf is checked again against the bundle in force named by the log's latest `state`, whose payload
   digest must equal that state's `bundle_digest` (`auditor_bundle_invalid`); an `evidence_read` leaf against the
   holders in `readers/`, each of kind `reader` and named by its principal; an opener log's `opening` leaves against
   the `ctl` log (section 10.4, `opening_unlogged`), which the statement's sorted `logs` puts before every opener log.
5. A leaf key whose `kc` does not match is `leaf_invalid`; a leaf key of an `auth_ok` whose certificate's
   `valid_before` + `skew_s` is after `created` is `auditor_bundle_invalid` (section 10.5); with a `filter`, an
   opened record the filter does not select is `auditor_bundle_invalid` (section 10.7.1).
6. The release: `release/SHA256SUMS` lists every file under `release/` and they hash as listed
   (`auditor_bundle_invalid`); the release checkpoint verifies, judged at `created` + 86400, and is consistent with
   the bundle's last `ctl` checkpoint; the bundle's `ctl` leaves and the release leaves hash to its root
   (`inclusion_invalid`); every release leaf opens and passes op append. Exactly one `evidence_read` carries the
   bytes of `release/receipt.json`, with `surface` `export`, the statement's `export_id`, `query_hash` equal to the
   digest of the export request derived from the statement, and `t` (this is `t_r`) at or before `created`; one
   `export` leaf has that `export_id`, format `auditor-bundle`, `digest` = SHA-256 of `SHA256SUMS` and `t` from
   `created` to `created` + 86400. Otherwise `export_mismatch`. Then the answer statement: with a statement `logs`
   of `ctl` alone, `release/answer.json` is absent (`auditor_bundle_invalid` if present); otherwise it is required
   (`export_mismatch` if absent) and is checked as in section 10.6 against the newest manifest's openers, at
   `created` + 86400, with the receipt's `request_id`, the bytes of `release/receipt.json` as the receipt and the
   bytes of `SHA256SUMS` as the answer (refusals `size_exceeded`, `sig_key_unknown`, `not_yet_valid`,
   `sig_key_binding`, `receipt_mismatch`, `answer_mismatch`); its `time` is from `t_r` to `created` + 86400
   (`export_mismatch`). The leaves are checked before the statement.

What the verdict states, besides accept or the refusal: the manifest's `custody`, as declared by the fleet root; per
checkpoint `cosigned <c> of <n>, quorum <k>`, with the split-view sentence of section 11 when `k` <= n/2; that the `ctl`
log is an operator statement; and per opened access the decoded ticket ledger (principal, approvers, path, target,
window, scope) derived from the verified leaves, never from the bundle's own text; and who received the bundle, with the
reason the reader signed, and which opener's signed statement says it answered that receipt with this bundle.

### 10.7.1 Filtered bundle (V4, draft 8)
Per customer: a customer's fleet, with its own root (ADR-0010), is the unit of an auditor bundle, so the unfiltered
bundle of that fleet is the per-customer export. Per principal: a bundle whose statement carries `filter`
`{"principal": p}`, where p is a principal of this fleet: v1 has no federated filter (the bundle carries no
acceptance to tie a partner's CA to its label, so a `<label>/<principal>` filter is `auditor_bundle_invalid` at step
1). It has the layout of section 10.7 unchanged: every stored leaf of every listed log from 0 to its
size, so step 3 proves inclusion of every leaf under the checkpoint and the number of records, as for any bundle.
Only the leaf keys differ. An opened record is selected when:
- in a node log: it is an `auth_ok` whose `principal` is p and whose `ca_fp` is the fingerprint of an `issuers` CA
  of an accepted manifest of the fleet (the `principal` member is the certificate principal, so the CA is what
  tells this fleet's p from a partner's user of the same name), or it carries a `sid` equal to that of an `auth_ok` of
  principal p opened earlier in the same log (`ticket_use`, `open_ok`, `open_refused`, `close`, `break_glass`,
  `suppressed` with a `sid`);
- in the `ctl` log, below the statement's `ctl` size: it is an `approval` whose `principal` is exactly p (a
  partner's user is named `<label>/<principal>` there and is not selected). The release
  leaves (step 6) are not filtered, but only the release's own two carry keys. The opener's clear `answer` leaf
  (`leaves`, `size`) shows roughly how many records the filter selected, to anyone who reads opener logs.
An epoch leaf opens nothing and is always allowed; opener logs are in clear and are not filtered. Any other
opened record is `auditor_bundle_invalid` (step 5). The filter is part of the export request, so the reader's
receipt names it (step 6, `export_mismatch` otherwise).

The check is evidence, not access control: `jumpcheck-verify` runs at the recipient, who already holds whatever
keys the producer put in the bundle. Selecting the keys is the producer's duty (the opener, `SPEC-opener.md`); a
refusal at step 5 shows that the producer disclosed more than the filter allows.

What a filtered bundle still shows of everyone else, since every leaf ships: the number of leaves per log, the
sealed length and the `t` of each leaf (lengths tell record kinds apart, so the number of other sessions can be
inferred), the epochs and the clear `state` of every leaf, the node bundles under `bundles/` (policies, with the
holders and rules they name), and the opener logs in clear (every logged read: request ids, the logs and index
ranges read, receipt digests and answer sizes). A recipient who must not see these gets no bundle in v1.

What the verdict states, besides section 10.7's: `filtered to principal p: <o> of <n> leaves opened, the others
present sealed`, and this sentence: "The bundle shows that these records are in the log at the checkpoint. It does
not show that the log holds no other record of this principal: a withheld leaf key cannot be told apart from a
record of someone else." In the access ledger, a field whose record is not opened (approvers, close) is shown
as "none opened" rather than empty, since it may be present and sealed. The bundle-in-force check of `auth_ok` (step 4) is unchanged, since `state` is in clear.

Not in v1: a compact filtered export with only the selected leaves and one inclusion proof each. It would hide the
sizes and times of the other leaves at the cost of the proven record count, and it could not
show that a selected leaf's epoch and bundle state are the latest. v1 ships every leaf.

### 10.7.2 Export files (the sealed part of an auditor bundle, draft 8 J3)
An auditor bundle made through an opener reaches the reader in two parts. The controller hands over the chains and
the node bundles (`manifests/`, `topologies/`, `bundles/`, `readers/`) and `release/` less `release/answer.json`
and `release/SHA256SUMS`, which the reader's tool writes once it adds `release/answer.json`.
The opener's sealed answer (section 10.6) carries the rest: its answer bytes are the JCS-S object below, and the
answer statement in the same frame becomes `release/answer.json`. For surface `export` the statement's `answer` and
`size` are those of the bytes of `SHA256SUMS`, which the reader's tool writes over the union of both parts (sorted
by path, the format of section 10.7), not those of the frame's answer bytes.

| Field | Type | Req | Limits |
|---|---|---|---|
| `v`, `typ`, `fleet` | common | yes | `typ` = `jumpcheck-export-files-v1` |
| `export_id` | id | yes | the receipt's |
| `files` | array of file | yes | one per file, `path` strictly ascending by byte order: `statement.json` and every `logs/<log>/...` file of section 10.7 (leaves, checkpoints, consistency proofs, the leaf keys the opener releases); no other path. A file is `{path, data}`: `path` a bundle path (at most 128 characters), `data` b64 of the file bytes. An array, not an object keyed by path: member names are restricted (section 1.1) |

The reader's tool refuses a path of the wrong kind or one both parts hold, naming it (`auditor_bundle_invalid`),
then writes `SHA256SUMS`, `release/answer.json` and `release/SHA256SUMS` and runs `jumpcheck-verify bundle`. The leaves come from the opener's own synced copy, so
the controller's part holds no log file. Size: the answer is at most 16 MiB of answer bytes (section 10.6); a
request whose sizes add up to more than 32768 leaves is refused with `size_exceeded` when it is offered and again at
the opener, before any opening, so a fleet with bigger logs exports by range of logs.

### 10.8 Opener request (ADR-0019 OP3)
Purpose: authenticate every call an opener makes to the controller at the application layer, so that the opener
interface (`SPEC-opener.md`) still holds where a TLS-inspecting proxy ends the mutual TLS session on the way.
Namespace: `jumpcheck-opener-request-v1`. Signed by: the `key` of the manifest opener named by `opener`, one
signature entry of type `sshsig`. Carried as the base64 of the envelope in the HTTP header
`Jumpcheck-Opener-Request`. Caps: payload 1024, envelope 2048.

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | |
| `opener` | log id | yes | C | the opener's `id` |
| `op` | enum | yes | C | `manifests`, `topologies`, `log`, `key_file`, `claim`, `result`, `append`, `checkpoint` |
| `aud` | string | yes | C | at most 261 characters: the controller's origin as the opener addresses it |
| `time` | time | yes | C | the opener's clock |
| `nonce` | b64 | yes | C | exactly 16 random bytes |
| `body` | digest | yes | C | of the HTTP request body bytes |

Refusals at the controller, beyond section 1.4, in this order:

| Step | Check | Reason |
|---|---|---|
| 1 | a second signature entry | `size_exceeded` |
| 3 | signed by a key that is no manifest opener key | `sig_key_unknown` |
| 9 | `time > now + skew_s` | `not_yet_valid` |
| 9 | `now >= time + 300 + skew_s` | `expired` |
| 11 | signed by an opener other than the one `opener` names | `sig_key_binding` |
| 11 | `aud` is not this controller's origin, or `body` is not the digest of the request body | `request_mismatch` |
| 12 | `nonce` seen in the last 300 + `skew_s` seconds | `request_replay` |

The nonce is looked up and recorded only after step 11 (section 1.4): a copy of a request with another body or
`aud` does not spend the real request's nonce.

The controller's answers are not signed: the opener checks everything it is given against the manifest, the
witnesses and the readers' own signatures (`SPEC-opener.md` section 1).

### 10.9 Bastion log (an existing bastion's own log, J13)
Purpose: evidence for sessions through a bastion people already run, before or beside a Jumpcheck node (phase 3 of
`docs/acceptance-criteria.md`, cases V5 to V7). An adapter on the bastion host reads the bastion's log as it is written and seals it into
its own log, with its own key, witnessed like a node log. Operator decisions 2026-12-13: the adapter runs on the
bastion host; a record keeps the verbatim line and the facts parsed from it; for OpenSSH LogLevel VERBOSE and DEBUG1
are accepted and every record says which was in force; a bastion whose configuration allows shells or other channels
without a logged target is served, and the verdict says so. Red team R1 to R14 (2026-12-13) applied; R1 to R4 and
R10 checked against real output (`evidence/2026-12-13-openssh-log-spike.txt`, `...-spike2.txt`).

The log: one per adapter, id `bst-...` (a topology `bastions` entry), sealed exactly as a node log (section 10.1:
epochs, epoch key files, `salt`, `kc`, `ct`; `state` absent), checkpointed and witnessed as section 11, uploaded as J9
with the adapter id in place of the node id, its key pinned as J10. The adapter seals a `preauth` record at least
every `checkpoint_interval_s`, lines or none, and checkpoints it, so an adapter that stops is a stale log (L7) and
never a quiet bastion (R6).
A bastion kind in any other log, or a node or `ctl` kind in a bastion log, is `leaf_invalid`.

Records (common members `v`, `kind`, `t`; `t` is when the adapter sealed the record):

| Kind | Members (all required unless marked opt) |
|---|---|
| `bastion_line` | `source` (`openssh`, `warpgate`, `teleport`), `level` (`verbose`, `debug1`, for `warpgate` and `teleport` `info`: the effective LogLevel of the connection the line belongs to, or of the daemon for a line of no connection), `line` (b64, 1 to 1024 bytes, for `warpgate` and `teleport` 1 to 8192: the message exactly as the bastion wrote it, without the journal's prefix), `boot` (b64, 16 bytes: the journal's boot id), `seq` (uint: the journal's sequence number), `seq_id` (b64, 16 bytes: the journal's sequence number id), `src_t` (time: the journal's timestamp, rounded down), `pid` (uint), `exe` (the writing process's executable path from the journal's trusted fields, at most 255 characters), `uid` (uint, likewise trusted), `event` (enum below), `facts` (object of at most 12 string, number or bool members: exactly the facts of its event; empty for `unparsed`) |
| `bastion_config` | `source`, `version` (at most 64 characters: the bastion's own version string, `sshd -V`), `config` (b64, at most 32768 bytes: the effective configuration as `sshd -T` prints it), `digest` (of `config`), `allows` (set of `shell`, `tty`, `remote_forward`, `streamlocal`, `tunnel`, `x11`, `agent`: what the configuration lets a client do that leaves no target in the log), `permit_open` (bool: forwards are limited to a list), `journal` (object: `rate_interval_s`, `rate_burst` (uint, 0 when off), `retention_s` (uint, 0 when unbounded)); for `teleport` only, and then all four: `services` (set of `auth`, `proxy`, `ssh`, `kube`, `db`, `app`, `windows_desktop`, `discovery`: the enabled services), `host_uuid` (this host's id), `recording_mode` (`node`, `node-sync`, `proxy`, `proxy-sync`, `off`, `unknown`: the cluster's resource holds it when this host's file does not), `proxy_protocol` (`on`, `off`, `unspecified`) |
| `adapter_event` | `event` (`start`, `reload`, `gap`, `suppressed`, `preauth`, `low_level`, `split`, `duplicate`, `uid_conflict`, `audit_cut`, `level_gap`), `detail` (object of uint and id values, at most 8 members). `start` and `reload` follow a `bastion_config` record; for Teleport they name its main process (`main_pid`), so lines of an older process after a reload can be told apart (T5a). `gap`: the adapter could not resume where it stopped (`from_seq`, `to_seq` when known). `suppressed`: the journal dropped `count` lines of the bastion (its own "Suppressed" message, R5). `preauth`: counts per class since the last one (`invalid_user`, `failed`, `closed`, `other`), never the lines (O6, R11); the adapter seals one every `checkpoint_interval_s`, zero counts included, so its log grows and is checkpointed while the bastion is quiet. `low_level`: `lines` of connections whose effective LogLevel is below VERBOSE (a `Match` block), counted and not sealed, since no record level would be true for them. `split` (Warpgate): `lines` the journal split or the adapter cut to 8192 bytes, sealed as `unparsed`, since the last one. `duplicate` (Teleport): `lines`, second copies of an audit event dropped by `uid` and content. `uid_conflict`, `audit_cut` (Teleport): `lines`. `level_gap` (Teleport): `from_t`, `to_t`, a window in which a poll of Teleport's debug service read a level other than INFO, failed, or its own line did not arrive |

Which lines are read (R8): journal entries whose trusted `_EXE` is the bastion's daemon or its session binaries
(`/usr/sbin/sshd`; from OpenSSH 9.8 also `sshd-session` and `sshd-auth`, by the paths the distribution installs:
on 10.0 every line after the listener's comes from `sshd-session`, monitor and child alike, with the same patterns;
box run 2026-12-13, R14) and
whose `_BOOT_ID` is the current boot. `SYSLOG_IDENTIFIER` is never trusted. An adapter may keep only one unit's connections (a host that runs a second
sshd): a pid is the unit's when one of its lines came from the unit (`_SYSTEMD_UNIT`), and a session child is its
monitor's, since pam_systemd moves both into the user's session scope after login. A user with a shell on the bastion runs
the user child of their own session under their own uid, so lines of that child are as good as that user's word.

Lines are taken in journal order; within one log (`boot`, `seq`) only increases, and a repeat is `leaf_invalid`
(R9). Sequence numbers order the lines; they do not prove that none is missing, because the journal numbers every
unit's entries.

OpenSSH events (patterns measured on OpenSSH 9.2, 9.6 and 10.0; LogLevel `verbose` is the minimum, because only from there does
"User child is on pid" link a login to its session):

| `event` | Level | Process | Message pattern | `facts` |
|---|---|---|---|---|
| `login` | verbose | monitor | `Accepted <method> for <user> from <addr> port <port> ssh2[: <key type> SHA256:<fp>[ ID <cert id> (serial <n>) CA <ca type> SHA256:<ca fp>]]` | `method`, `user`, `src`, `src_port`, when present `key_fp`, `cert_id`, `serial`, `ca_fp` |
| `child` | verbose | monitor | `User child is on pid <n>` | `child` (uint) |
| `forward_refused` | verbose | child | `Received request from <addr> port <port> to connect to host <host> port <port>, but the request was denied.` | `src`, `src_port`, `target_host`, `target_port` |
| `forward_request` | debug1 | child | `debug1: server_request_direct_tcpip: originator <addr> port <port>, target <host> port <port>` | `target_host`, `target_port` (a request, refused or not, R2) |
| `forward_ok` | debug1 | child | `debug1: channel <n>: connected to <host> port <port>` | `channel`, `target_host`, `target_port` (the forward went through) |
| `transferred` | verbose | child | `Transferred: sent <n>, received <n> bytes` | `sent`, `received` |
| `close` | verbose | either | `Connection closed by <addr> port <port>`, `Disconnected from user <user> <addr> port <port>`, `Closing connection to <addr> port <port>` (not `[preauth]`) | `src`, `src_port`, `user` when present |
| `unparsed` | any | any | every other line at the connection's level that is not pre-authentication, and every line that matches no pattern, matches one in more than one way, or is 500 bytes long (sshd cuts there, R3) | none |

Grammars, strict (R4): `<addr>` an IPv4 or IPv6 address in the form sshd prints; `<host>` a host name of RFC 1123
letters, digits, `-` and `.`, or an address; `<port>` 0 to 65535 in decimal without leading zeros; `<fp>` 43
characters of unpadded base64; `<user>` and `<cert id>` any text without control characters. Every pattern is
anchored at both ends, and sshd writes its own text after the one client-chosen field of a pattern, so a user name
or certificate ID that imitates that text (` from 192.0.2.9 port 9`) stays inside the field: the end decides
(`leaf-valid-bastion-crafted-cert-id`). A reader counts every reading, and a line that the patterns can still read
in two ways is `unparsed`, its verbatim line still sealed; two client-chosen fields in one line occur only in
`Failed` lines, which are pre-authentication counts. Pre-authentication lines (`Invalid user`, `Failed`, `Postponed`,
`Accepted certificate ID`, `Connection from`, `[preauth]` closes, key-exchange errors, and from OpenSSH 9.8 the source penalties' `drop
connection #` and `srclimit_penalise:`) are counted in `preauth`,
not sealed; a line is pre-authentication only by an exact pattern, so anything else is sealed. Fact limits: `user`
b64 at most 100 bytes (sshd's cut), `cert_id` b64 at most 512 bytes, `src` and `target_host` at most 255
characters, `key_fp` and `ca_fp` the `SHA256:` text, at most 64 characters; `serial`, `sent`, `received`, `child`,
`channel` uint.

The level (R7): the adapter computes each connection's effective LogLevel with `sshd -T -C` for that connection's
user, source address and local address and port when its `login` arrives (Match blocks included), and reads the
configuration again on every reload (a `reload` event with a new `bastion_config`). A session whose level is
`debug1` but whose child logged no `forward_request` for a forward the client made cannot be told from one that
made none; a verifier states the level, it does not prove it.

Warpgate (source `warpgate`, case V6; draft 2, 2026-12-15, red team W1 to W16 applied). Operator decisions
2026-12-15: the adapter seals Warpgate's JSON log as the journal holds it; `bastion_config` holds the configuration
file, not Warpgate's database; only Warpgate run as a systemd unit from its binary on the host is served (in a
container the journal names the container runtime as `_EXE`, so no trusted field singles out Warpgate's lines: the
adapter refuses to start there and says why, W1). Measured on Warpgate v0.32.0 in a container
(`evidence/2026-12-15-warpgate-log-spike.txt`); the host journal's trusted fields are measured on box day 2.
- What is read: journal entries whose trusted `_EXE` is the unit's Warpgate binary and whose `_BOOT_ID` is the current
  boot, written with `--log-format json`. An entry is one JSON object with string members `timestamp`, `level`,
  `target` and `message`; the adapter's reader refuses a repeated member name (Warpgate writes `target` twice when a
  span carries a field of that name, as its HTTP proxy does, W6), and such an entry, or any other that is not
  exactly one object, is `unparsed`. An entry the journal split (trusted `_LINE_BREAK`) is `unparsed` part by part,
  and a part longer than 8192 bytes is cut; both are counted in an `adapter_event` `split` (W13).
- `line`: the entry exactly as written, 1 to 8192 bytes: the most a leaf holds with the line twice in base64 and an
  exec command repeated as a fact (box run 2026-12-15: a 60000-byte exec at journald's 48K `LineMax` was too large for
  a leaf and stopped the adapter).
- `level`: always `info`. The adapter reads Warpgate's filter from the running process (`/proc/<pid>/cmdline` and
  `environ`, so drop-ins and environment files count) and accepts exactly the measured default: no `RUST_LOG`, no
  `--debug` (filter `audit=info,warpgate=info,...`). Any other filter, less verbose (per-module directives can drop
  exec, shell or forward lines) or more (debug writes channel data and environment values), seals no session lines:
  the adapter seals `low_level` counts instead (W5). The check "an event whose level is above the record's `level`"
  is OpenSSH's only (W15).
- A connection: Warpgate's `session` member names a user session of any protocol (W2). An SSH connection is a
  `session` first named by a line of target `warpgate_protocol_ssh::server::session`; it is authenticated from its
  `UserAuthenticated1` line on. Not sealed, counted in `preauth` by exact pattern: an SSH connection's `Client offers
  public key auth as ...` and `Public key auth as ...` before it is authenticated; `Recorded failed login attempt`
  (`failed` when its `protocol` is `SSH`, `other` otherwise, W12); `Session failed` and `Closed session`, which carry no
  `session` (`closed`, W11); an HTTP request line (`warpgate_common_http::logging`) of no authenticated session
  (`other`, W12); `UserAuthenticationFailed1` (`failed`). Every other line is sealed.
- The event a line gets depends on the line alone, so a verifier, and an opener holding one record, read it again as
  the adapter did. The audit events `login` and `target_start` carry no protocol (W2): they are Warpgate's for any
  protocol, and a verdict counts as SSH only those whose `session` also has an SSH event (`exec`, `shell`,
  `forward_request`, `remote_forward`, `target_refused`) or a `target_end` with `protocol` `SSH`. The SSH events are read
  only from the SSH module's lines.

| `event` | Line | `facts` |
|---|---|---|
| `login` | `audit`, `_type` `UserAuthenticated1` | `session`, `user` (`username`), `user_id`, `credential` (`credentials`), `src` (`client_ip`) |
| `target_start` | `audit`, `TargetSessionStarted1` | `session`, `session_id`, `target` (`target_name`), `target_id`, `user`, `user_id`, `src` |
| `target_end` | `audit`, `TargetSessionEnded1` | `session`, `session_id`, `target`, `target_id`, `user`, `user_id`, `protocol` |
| `exec` | `warpgate_protocol_ssh::server::session`, `Exec command` | `session`, `channel` (UUID), `command` (b64, client text) |
| `shell` | same target, `Opening shell` | `session`, `channel` (`channel_id`, UUID) |
| `forward_request` | same target, `Opening direct TCP/IP channel from <orig>:<port> to <host>:<port>` | `session`, `channel` (SSH channel number), `orig_addr`, `orig_port` (the client's claim, not the peer, W7), `target_host`, `target_port` |
| `remote_forward` | same target, `Remote port forwarding requested` | `session`, `listen_host` (`address`), `listen_port` (`port`) |
| `target_refused` | same target, level `warn`, `Target <x> not authorized for user <y>` | `session` (`<x>` is a target id or the name as the client typed it, W14) |
| `admin_change` | `audit`, a `_type` in the measured list | `type` (the `_type`) |
| `unparsed` | every other sealed line | none |

  `_type` names are versioned (`UserAuthenticated1`); the measured list per version is in the reader's table, and a
  `_type` not in it is `unparsed`, counted in the verdict (`unmeasured_type`, W3). Facts come from JSON members, each
  a string in its measured form (`user`, `target`, `credential` and `command` kept as base64 of their bytes; `session`, `session_id`, `user_id`, `target_id` and UUID channels a lowercase UUID,
  `client_ip` an address, ports decimal 0 to 65535), else the line is `unparsed`; a fact over its limit (`user`,
  `target` 255 bytes, `command` 8192 bytes, `credential` 255 characters) makes the line `unparsed` (W13). The
  forward message has two client-chosen fields (W7): `<orig>` must be an IPv4 or unbracketed IPv6 address and `<host>`
  a host name or address, neither with a space, so ` to ` separates them once; each side splits at its last colon; any
  other reading is `unparsed`. Vectors: section 17.4, `leaf-*-bastion-wg-*` (case V6).
- `bastion_config` for Warpgate: `version` as `warpgate version` of the binary prints it (v0.32.0 has no `--version`); `config` the configuration
  file as read (its database URL included) plus the process's command line and its `RUST_LOG`; `allows` `shell`,
  `tty`, `remote_forward`, `streamlocal`, `x11`, `agent`, `subsystem` (v0.32.0 restricts none of them by file; their
  lines, where Warpgate writes any, are `unparsed`, W9); `permit_open` false. `Reloaded config` makes the adapter read
  the file again, and Warpgate's start line (`warpgate::commands::run`, `Warpgate`) the process, its command line and
  filter: a `reload` with a new `bastion_config` (W16), so a restart under another filter stops the sealing. A
  command line that combines short options (`-dc FILE`) is refused: the filter and the file cannot be told apart.
- What a verdict over a Warpgate log adds: Warpgate's database (users, roles, targets, parameters) as it stood when
  the adapter started is not covered, and of its later changes only those made through this node's admin API
  (`admin_change`); direct database edits, command-line changes and other cluster nodes write nothing here (W4); a
  `login` with no `target_start` reads "credentials accepted, no target session" (W10); a `forward_request` is a
  request: a failure line exists but names neither session nor the forward's channel, so it cannot be tied to it
  (W8); what happens inside a shell, exec or subsystem on a target is not logged (Warpgate's recordings are not
  sealed); the counts of `split`, `unmeasured_type` and `closed` lines.

Teleport (source `teleport`, case V7; draft 2, 2026-12-16, red team T1 to T16 applied). Operator decisions
2026-12-15: the adapter seals Teleport's JSON process log as the journal holds it, dropping the second copy of an
audit event; Teleport's debug service stays on, as Teleport ships it, and the adapter polls the log level; every
cluster layout is served and the verdict states what the host's log covers (T1, T2). Measured on Teleport v18.11.10
(Community Edition) in a container with no network, one process with auth, proxy and an SSH node
(`evidence/2026-12-15-teleport-log-spike.txt`); the host journal's trusted fields, a proxy-only host and the
unauthenticated paths below marked "to measure" are measured on a box before the reader is final.
- What is read: journal entries whose trusted `_EXE` is the unit's `teleport` binary, `_SYSTEMD_UNIT` the Teleport
  unit, `_UID` the unit's user and `_BOOT_ID` the current boot (a user with a shell on the host can run the binary
  with stderr on a journal stream; its lines carry the same `_EXE`, not the unit, T4). Only Teleport run as a host
  systemd unit from its binary is served, for Warpgate's reason (W1). The adapter follows the unit's main PID: when it
  changes (a restart, or a reload, which forks a new process, T5a) the adapter reads the configuration again; while
  two Teleport processes of the unit run, the verdict states the level of the old one as unknown. Teleport must log
  with `teleport.log` `output: stderr`, `format.output: json` and the measured `extra_fields`; any other output is
  refused at start with the reason (T5e). An entry is one JSON object with string members `timestamp`, `level`,
  `caller` and `message`; a repeated member name makes it `unparsed` (Teleport's "Changed log level." and "Log level
  requested" repeat `component`, T16). Plain text lines of Teleport's re-executed children are `unparsed`. Split and cut
  lines as for Warpgate (8192 bytes, `split`); an audit line cut there is counted apart (`audit_cut`, T14).
- An audit event is a line with `message` `emitting audit event`, `event_type` and an object `fields` holding the
  event (`event`, `code`, `uid`, `time`; a session's `sid` and `ei`). On a host that runs auth, auth writes every event
  it accepts, its own and those of every cluster member (nodes, proxies, kube, database and app agents), so a session
  event of this host's node appears twice: once from the node, once from auth, which adds `cluster_name` (T1, T7). The
  adapter seals the first copy and drops a later line only if its `fields` equal the sealed one's apart from
  `cluster_name` (counted, `duplicate`); a later line with the same `uid` and other content is sealed and counted
  (`uid_conflict`); an empty or missing `uid` is never a copy. It keeps the `uid`s of the last 65536 audit lines; the
  verdict drops copies by `uid` and content. Copies are dropped before pre-authentication counting, so a refusal counts
  once (T7). Emission is asynchronous: journal order is not event order; `fields.time` is the event's time (T8).
- `level`: always `info`. The adapter reads `teleport.log.severity` from the configuration as the process got it
  (the file named by `-c`, `TELEPORT_CONFIG_FILE` or the default; a configuration given as a string, `TELEPORT_CONFIG`
  or `--config-string`, is refused with the reason, as are services given by `--roles`), the command line (`-d`, `--debug`) and the environment (`/proc/<pid>/environ`, so drop-ins
  count; `TELEPORT_DEBUG` is recorded), at start and at every change of main PID, and accepts INFO only (unset is
  INFO, T5b). The debug service can change the running process's level with no restart: lowering it writes no line and
  stops every audit line, raising it writes debug lines that hold more than the audit (measured). The adapter asks the
  debug service for the level (`teleport debug get-log-level`) at every heartbeat. A poll that reads anything but INFO,
  fails or times out starts a window in which no line is sealed (`low_level` counts); the first poll that reads INFO
  again ends it with `adapter_event` `level_gap` (`from_t`: the last poll that read INFO, `to_t`: this one): lines
  in that window may be missing (T5d). Each poll makes Teleport write "Log level requested" at info, which the adapter consumes and does not seal; a poll that read
  INFO whose own line does not reach the adapter within the heartbeat is a `level_gap` too, which also catches the
  output moving elsewhere between polls (T6). The adapter refuses to start when the debug service is disabled
  (`--no-debug-service`, `debug_service.enabled: false`) and says why. The answer is about the process holding the debug socket (`<data_dir>/debug.sock`), which need not be the one writing the log: in the box run of 2026-12-16 a `systemctl reload` forked a process that wrote one error and exited, the main process stayed and kept writing at DEBUG, and a poll read INFO. In the second box run that day the reload succeeded: the new process held the socket together with the old one, which stayed at DEBUG and kept writing while its sessions drained, and a poll read the new process's INFO. A poll therefore counts only when the unit's main process holds the listening socket alone, before and after it (`/proc/net/unix`, then the descriptors of every process); otherwise it is a failed poll. A line whose own `level` is `debug` or `trace` shows the level is above INFO: it is counted (`low_level`), never
  sealed. A level lowered and restored between two polls
  leaves only Teleport's "Changed log level." line (`old`, `new`): it repeats `component`, so it is sealed as
  `unparsed`; the verdict reports such lines (`level_change_seen`) as a sign, not as proof of a complete window.
- Not sealed, counted in `preauth` by exact pattern (`caller` and `message`, whatever members repeat, T16):
  - `failed`: `Error occurred in handshake for new SSH conn` (a key Teleport does not know, a login the certificate
    does not allow); `Failed to send an event to auditd` and `Failed to append Trace to ConnectionDiagnostic` (a
    certificate that fails authentication, with the client's login, T3b); `failed to decode ssh identity from cert`;
    audit `auth`, `user.login`, `instance.join` and `bot.join` with `success` false, each on its own line (T3c, T3d);
    the warnings `Access attempt denied for user`, `cannot join the cluster with invalid token` and `Failure to join
    cluster occurred`.
  - `other`: the resumption lines `handling new resumable SSH connection`, `handing resumable connection to the SSH
    server`, `resumable connection completed`, `error while reading resumption handshake` and `unknown tag in
    handshake`, which Teleport writes before SSH authentication (T3a).
  To measure: a resumption flood, a self-signed certificate, a bad join token, SSO and passwordless failures, TLS
  probes to the kube, database and app routes; a line one of them writes that matches no pattern here is sealed as
  `unparsed` until the list is amended.

| `event` | Line | `facts` |
|---|---|---|
| `session_start` | audit `session.start` | `sid`, `user`, `login`, `node` (`server_hostname`), `node_id` (`server_id`), `src` (`addr.remote`), `proto`, `command` (b64 of the `initial_command` JSON array exactly as written, so element boundaries stay; `[""]` for a shell, T11) |
| `session_join` | audit `session.join` | `sid`, `user`, `login`, `node`, `node_id`, `src` (T12) |
| `session_leave` | audit `session.leave` | `sid`, `user`, `login`, `node`, `node_id` |
| `exec` | audit `exec` | `sid`, `user`, `login`, `node`, `node_id`, `command` (b64), `exit` (`exitCode`: a decimal string with an optional sign, as written, T11) |
| `session_end` | audit `session.end` | `sid`, `user`, `login`, `node`, `node_id`, `interactive` |
| `session_data` | audit `session.data` | `sid` (absent when Teleport writes it empty, as for an scp transfer: measured), `node_id`, `rx`, `tx` (bytes) |
| `forward_local` | audit `port.local` | `code` (start, failure or stop, T9a), `user`, `login`, `src`, `target_host`, `target_port` (`addr`), `success` (no `sid`) |
| `forward_remote` | audit `port.remote` | `code`, `user`, `login`, `src`, `listen_host`, `listen_port` (`addr`), `success` (no `sid`) |
| `forward_denied` | audit `port`, `success` false | `code`, `user`, `login`, `src`, `target_host`, `target_port` (a forward the user's roles refuse, T9b) |
| `forward_failed` | level `error`, `Forwarding data via direct-tcpip channel failed` | `user` (`teleport_user`), `login`, `src` (`remote_addr`); no target: it is only in the error text |
| `sftp` | audit `sftp`, codes TS001I and TS007I measured | `sid` (absent when empty, as for scp: measured, so a transfer is not tied to a session), `user`, `login`, `node_id`, `action` (uint), `path` (b64) |
| `web_login` | audit `user.login`, `success` true | `user`, `method`, `src` |
| `cert_issued` | audit `cert.create` | `user` (`identity.user`), `cert_type`, `expires` |
| `admin_change` | audit, an (`event`, `code`) in the measured list | `type` (the event), `code`, `name`, `actor` (`user`), `actor_kind` (`user_kind`, T13; absent for Teleport's own changes, actor `system`, such as the built-in roles at first start: measured) |
| `audit_lost` | `Failed to emit audit event`, `Failed to emit event`, `Failed to emit port forward deny audit event` | `type` and `code` where the line gives them (T8) |
| `unparsed` | every other sealed line | none |

  Facts come from JSON members in their measured form, else the line is `unparsed`: strings as the UTF-8 bytes of the
  decoded JSON string (Go's encoder writes invalid UTF-8 as U+FFFD, so `command` and `path` are the logged text, not
  the bytes the user sent, T11); `user`, `login`, `node` at most 255 bytes, `command` and `path` 8192 bytes, as
  base64; ids lowercase UUIDs; an address `host:port` whose host is an IPv4 address, a bracketed IPv6 literal (the
  brackets removed in the fact) or RFC 1123 text, split at the colon after it, anything else `unparsed` (the forward
  target is the client's text, T9d); ports decimal 0 to 65535; `rx` and `tx` uint. The measured list is keyed by
  (`event`, `code`) per version, as Warpgate's `_type` (W3, T11): v18.11.10 measured `user.create` T1002I,
  `user.delete` T1004I, `role.created` T9000I, `reset_password_token.create` T6000I. An audit event not in the list is
  `unparsed`, counted in the verdict (`unmeasured_type`); to measure for the list: role updates and deletes, user
  updates and password changes, locks, access requests, join tokens, SSO connectors, cluster auth preference and
  networking, trusted clusters, bots (T13).
- `bastion_config` for Teleport: `version` as `teleport version` prints it; `config` the configuration file as read, plus the process's command line and its `TELEPORT_*` environment; the
  value of every key, flag or variable whose name holds token, secret, password (or key, for flags and variables)
  is replaced by its length, since static join tokens sit in the file (`auth_token`, `auth_service.tokens`). The
  file is read as block YAML: tabs, anchors, aliases, tags, merge keys, a second document, a repeated key and flow
  or block values on the paths read are refused with the reason, so no value has two readings; `services` (the enabled auth, proxy, ssh, kube, db, app, desktop
  services), `host_uuid` (this host's id, from the data directory), `recording_mode` and `proxy_protocol` as the
  configuration gives them (T1, T2, T10); `allows` `shell`, `tty`, `remote_forward`, `streamlocal`, `x11`, `agent`,
  `subsystem` (Teleport's roles, in its backend, decide them, not the file); `permit_open` false.
- What a verdict over a Teleport log adds:
  - Coverage by layout (T1, T2): events whose `node_id` is this host's `host_uuid` are this host's SSH service's;
    other session events were relayed by auth from another cluster member and are that member's word (any joined
    agent can submit them); a host without the SSH service logs no session of its own ("sessions are logged on each
    node, not here"). With recording at the proxy (`recording_mode` `proxy`, or `unknown` when the cluster's resource holds it) sessions are missing from the host's log: measured in the box run of 2026-12-16, two sessions left one `session_start` and no command or end, and a proxy-only host logged no session event in either mode; the verdict says so and points to the cluster's audit log.
  - Silences: a successful SSH authentication writes no event, so a connection that opens no session or forward
    leaves nothing (T12); a forward refused by `allow_tcp_forwarding` writes nothing (T9c); forwards are not tied to a
    session (no `sid`) and a failed forward names no target; window resizes, printed output and session recordings
    are not sealed (T12).
  - Trust: `src` is the client's claim unless `proxy_protocol` is `off` (T10; measured in the box run of 2026-12-16: with
    it unspecified, Teleport accepted a PROXY line it was not told to expect and wrote the line's source address into
    `session.start`, `exec` and `session.data`); `admin_change` made with `tctl` on the
    auth host names the host's identity, not a person (T13); Teleport's backend (users, roles, certificate
    authorities) as it stood when the adapter started is not covered.
  - Counts: `level_gap` windows, `level_change_seen` lines, `audit_lost`, `audit_cut`, `uid_conflict`, `split`,
    `duplicate`, `unmeasured_type`; a SIGUSR1 diagnostic dump (root only, plain text, T15) is `unparsed`.

Verifier checks, each `leaf_invalid`: `facts` differ from what the event's pattern gives for `line`; an event other
than `unparsed` for a line with two readings; an event whose level is above the record's `level`; (`boot`, `seq`)
not increasing; `bastion_line` before the first `bastion_config` of its log. Stated, not refused: a child event
whose `pid` no earlier `child` record of the same boot names (the adapter may have started mid-session); a `version`
not in the measured list (`unmeasured_version`). The checks on order (`boot` and `seq` rising, a line after the first
`bastion_config`, `start` and `reload` right after one) need the records before it: they are made by whoever appends
the log in order (a verifier of an auditor bundle, an opener before it signs an export). A record opened alone, out of
its log (an opener's read), gets the checks on the record itself.

What a verdict over a bastion log says, besides the records: the effective `allows` (any of them: "shells or other
channels possible: targets incomplete"); the level (`verbose`: "allowed forwards and their targets are not
logged"); `rate_burst` other than 0 ("the journal may drop lines; dropped counts are in the log"); the window the
log covers, from its first record to its last cosigned checkpoint. It also gives the opened lines per event and
level, the records it holds sealed, and the counts the adapter sealed instead of lines (`suppressed`, `low_level`,
`gap`, `preauth`), the number of child lines whose `pid` no earlier opened `child` record of the same boot names
(not tied to a user), and says once that a bastion log is the bastion's word (below). `jumpcheck-verify` prints this
as its "bastion logs" section.

What this buys, and what it does not:
- The lines are sealed and witnessed from the moment the adapter read them: nobody, the bastion's root included, can
  later change, drop or reorder a sealed line without the witnesses seeing a broken log.
- It does not prove that a login happened as logged: OpenSSH logs no session id and no user signature, so unlike a
  node's `auth_ok` (V2) the record is the bastion's word. Root on the bastion can write false lines from now on, and
  change a line in the moments between the bastion writing it and the adapter reading it; a user with a shell can
  forge their own session's child lines.
- Lines from before the adapter started, between a `gap`'s sequence numbers, those the journal dropped (counted in
  `suppressed`), and the channels named in `allows`, are not covered.
- Erasure (D1) covers the sealed copy only; the bastion's own journal keeps the lines for its `retention_s`.

Vectors: section 17.4, the J13 entries of the topology, leaf and checkpoint rows (`*-bastion-*`, case V5).

## 11. Checkpoint and cosignature

Purpose: the signed tree head of a log, cosigned by witnesses outside the operator (ADR-0006, ADR-0013).
Format: C2SP `tlog-checkpoint` in a C2SP `signed-note`; witnesses add C2SP `tlog-cosignature` (cosignature/v1) lines.
No Jumpcheck namespace: the note's key name and origin line are the domain separation. Cases: V1, V3, O3, H5, H7, L1, D1,
Q1, Q2.

Note text, three lines, each ended by a newline (0x0A), no extension lines in v1:

```
<log origin>/<log id>
<tree size, decimal, no leading zero>
<root hash, base64 with padding, 32 bytes>
```

| Element | Rule |
|---|---|
| Origin line | exactly the pinned manifest's `log_origin` + `/` + log id, for example `logs.acme.example/jumpcheck/<fleet id>/<log id>` (OD-7): schema-less and URL-like, as C2SP recommends; it does not need to resolve. The domain is one the fleet owns; a format cannot check ownership, so uniqueness comes from the fleet id inside the origin. A verifier takes the origin from the pinned manifest, never from the note, a peer or a default. The fleet and log are inside the signed text |
| Log key | Ed25519, one per log, held by the monitor (a node), the controller (`ctl`), an opener (its log) or a bastion adapter (its log, J13); never the host key, so a KEX or heartbeat signature can never be a checkpoint. Node log keys are pinned in the topology (`log_vkey`), the `ctl` log key in the manifest (`ctl_log_vkey`), an opener's log key in the manifest's `openers` (`log_vkey`), a bastion adapter's in the topology's `bastions` (`log_vkey`) |
| Log vkey | `<origin>+<8 hex key id>+<base64(0x01 || 32-byte public key)>`, key id per signed-note: first 4 bytes of SHA-256(name || 0x0A || 0x01 || key) |
| Signature line | the signed-note form: the C2SP line prefix (U+2014 and a space, the one non-ASCII character these formats contain), key name, space, base64(key id || signature) |
| Witness vkey | `<witness name>+<8 hex key id>+<base64(type || public key)>`: type 0x06 with the 1312-byte ML-DSA-44 public key (FIPS 204), or type 0x04 with the 32-byte Ed25519 public key; key id per signed-note over that type and key. The name is the witness's own, at most 64 characters, no space, no `+`. A fleet may mix both types; ML-DSA-44 is the default for new witnesses (C2SP recommends it, and it resists a quantum forger), Ed25519 is accepted so existing public witnesses can serve (J8) |
| Cosignature | the line carries key id, 8-byte big-endian time `t` and the signature value. Type 0x06: ML-DSA-44 (FIPS 204, empty context) over the C2SP `CosignedSubtree`: the 12 bytes `subtree/v1`, newline, 0x00; the witness name with a one-byte length; `t` as 8 bytes big-endian; the origin with a one-byte length; start 0 and end = tree size, each 8 bytes big-endian; the 32-byte root. Type 0x04: Ed25519 over `cosignature/v1`, newline, `time <t>`, newline, then the note text. A value of the wrong length for its type is not counted |
| Lines | LF only; exactly one line by the log key; at most 15 further signature lines |
| Unknown lines | a signature line whose key name and key id match no manifest witness is ignored and not counted (C2SP practice [M]); a line whose key id matches a witness but whose signature fails is ignored and not counted |
| Counting | two valid lines by one witness key count once |
| Quorum | `witnesses.k` distinct manifest witnesses of n. `k` is the operator's choice, 1 to n (OD-12). With `k` > n/2 two disjoint quorums cannot each cosign one side of a fork. With `k` <= n/2 they can: a split view is possible, and it is reported, not refused (SF-16 is an accepted, labelled residual) |
| Quorum label | `k` and n are stated wherever a checkpoint verdict is shown or exported: `jumpcheck-verify` prints `cosigned <c> of <n>, quorum <k>` per checkpoint, and the auditor bundle states `k` and n for every manifest serial its checkpoints were verified against. They are not written into the signed note: v1 notes have no extension lines, and the root-signed manifest is the only authority for both numbers |
| Warning | when `k` <= n/2, `jumpcheck-verify` adds the warning class `quorum_below_majority` to every checkpoint verdict (the verdict itself does not change), and the auditor bundle rendering states: "Witness quorum <k> of <n> is not a strict majority: two disjoint witness sets could each have cosigned a different view of this log. A split view is possible and this bundle alone would not show it." |
| Timestamp | the daily checkpoint's RFC 3161 token is stored beside it as `<size>.tsr`, over SHA-256 of the full signed note |

Signatures follow section 3.1. Refusals, in this order: `checkpoint_format` (line count, CRLF, missing final
newline, number form, base64, an extension line, size cap); `checkpoint_origin` (origin is not the pinned
manifest's `log_origin` with the expected log id: a checkpoint of one log or fleet offered for another, W2); `sig_invalid` (no valid line by the pinned log key; a key
id that collides with the log key's but belongs to another key is such a case); `sig_threshold` (fewer than
`witnesses.k` valid cosignatures from distinct manifest witnesses, H5); `not_yet_valid` (a counted cosignature time
more than `skew_s` ahead of the verifier); `checkpoint_inconsistent` (a smaller size than one already cosigned, or
no consistency proof between two sizes: fork or truncation, O3, V3). Time: a checkpoint has no expiry; freshness is
the cosignature time, and a log with no cosigned checkpoint for longer than the manifest's `checkpoint_interval_s`
is an alert (L7). Store and forward resumes from the last cosigned size (L1).

## 12. Delegation (reserved, ADR-0016 revision 2)

Purpose: the person's passkey endorses one fresh browser session key for one request, target, mode and window, so a
browser session is as holder-bound in the node log as a native one (BR-3, R1, R3).
Namespace: `jumpcheck-delegation-v1`. Signed by: the person's registered passkey, through WebAuthn on the issuer's
origin. Cases (proposed): R1, R3, R4, R5, R9, R11, R21; W1-W3 apply.

v1 limits (SF-13, SF-14): browser origin is for the local fleet only (a peer certificate with a delegation is
refused); the session key is Ed25519, or P-256 where the browser has no WebCrypto Ed25519 (OD-6; the certificate
then has the P-256 type and section 13 applies its browser-origin marker); a node whose policy has no rule with
`browser` in `origins` refuses every certificate that carries the delegation extension, and every P-256
certificate.

Payload (JCS-S, at most 1024 bytes), built by the issuer page and shown to the person (target and mode):

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | `fleet` = the ticket's `home`, which in v1 is the node's own fleet |
| `request_id` | request id | yes | C | the approved request |
| `principal` | principal | yes | C | the person, in home naming |
| `session_key_fp` | fp | yes | C | the page's non-extractable WebCrypto key: Ed25519, or P-256 as the fallback. The fingerprint covers the key type, so the passkey endorses the algorithm too |
| `target` | target | yes | C | one target: the ticket's final `to.target` |
| `mode` | enum | yes | C | `view`, `control` |
| `not_before`, `not_after` | time | yes | C | window at most 3600; inside the ticket's window |
| `issuer` | issuer id | yes | C | whose origin ran the ceremony |

### 12.1 How the passkey signs it
- The WebAuthn challenge is the SSHSIG to-be-signed blob for these payload bytes: the six bytes `SSHSIG`, then the
  SSH strings `jumpcheck-delegation-v1`, empty, `sha512`, SHA-512(payload). That keeps the namespace separation of
  every other object, and an offline conversion to an SSHSIG file stays possible. The relying party id is the
  manifest's `webauthn.rp`. User verification is required.
- The envelope holds exactly one signature entry, of type `webauthn`: the raw assertion, not a conversion
  (section 19 answer 2). Draft 1 had the issuer rebuild authenticator data, which lost information and could not be
  checked against stock tools; the node needs its own small verifier either way [M].

| Entry member | Type | Limits |
|---|---|---|
| `t` | enum | `webauthn` |
| `key` | b64 | at most 192 bytes: the credential public key as an `sk-ecdsa-sha2-nistp256@openssh.com` wire blob (curve `nistp256`, the point, application = the relying party id); its fingerprint is the holder fingerprint |
| `authdata` | b64 | 37 to 128 bytes: the authenticator data exactly as returned |
| `cdj` | b64 | at most 640 bytes: the client data JSON exactly as returned |
| `sig` | b64 | exactly 64 bytes: r || s, low-S (section 3.1); the issuer converts from DER |

### 12.2 How it rides in the certificate
The issuer verifies the assertion itself, then issues a certificate (section 13) to the session key with the
extension `delegation-v1@EXTDOM` whose data is one SSH `string` holding the envelope bytes. The ticket rides beside it
in `ticket-v1@EXTDOM`. `EXTDOM` names the global extension namespace and nothing else (OD-7): one project-owned
DNS name, registered after the name check and then fixed for the life of the format; the freeze waits for it. It
carries no trust and is never looked up.

### 12.3 Exactly what the node verifies
After authentication, in the monitor, in this order, for a ticket segment with `origin` = `browser`; any failure
refuses the authentication:

1. The extension is present exactly once and within its cap (`delegation_missing`, `cert_extension_invalid`). A
   certificate carrying it with a ticket of origin `native`, or on a node without a `browser` rule, is refused
   (`delegation_unexpected`); on a peer certificate it is refused per section 7 (`origin_refused`). A P-256
   certificate without the extension, or on a node without a `browser` rule, never gets here: section 13.1 steps 2
   and 3 refuse it (`cert_alg_origin`).
2. Envelope per section 1.4 steps 1 and 2: exactly one entry, type `webauthn`, members within their caps; any other
   entry type is `sig_algorithm`. The key blob parses, its type is the sk ECDSA type, its point passes section 3.1
   (`sig_algorithm` for another type, `enc_invalid` for a blob that does not parse, `field_invalid` for a point that
   breaks ECDSA rule 1).
3. Holder: the fingerprint of `key` equals the ticket's `holder_key_fp` (`delegation_holder`), and a holder object in
   force registers it for the ticket's principal with kind `passkey` and `rp` = the manifest's `webauthn.rp`
   (`holder_unregistered`). The person-to-passkey binding thus comes from the enrolment quorum, not from the issuer
   and not from an approver's guess (SF-2).
4. Relying party: the key's application equals `webauthn.rp`, and the first 32 bytes of `authdata` equal
   SHA-256(`webauthn.rp`) (`webauthn_rp`).
5. Authenticator data shape (`webauthn_auth_data`): at least 37 bytes; the attested-credential flag is clear;
   exactly 37 bytes unless the extension flag is set (extension bytes are covered by the signature and not parsed).
6. Flags: user presence and user verification both set (`sig_no_presence`). The counter is recorded, not enforced
   (synced passkeys report 0; the node keeps no per-credential state).
7. Client data, compared as bytes and never parsed as JSON (`webauthn_client_data`). It must begin with
   `{"type":"webauthn.get","challenge":"<C>","origin":"<O>"` where `<C>` is the base64url text without padding of
   the challenge of section 12.1 and `<O>` is the `webauthn_origin` of the manifest issuer whose CA signed the
   certificate. What follows is either `}` as the last byte, or `,"crossOrigin":false` followed by `}` as the last
   byte or by `,` and further members that are not read (browsers add members there). `crossOrigin` true, a
   missing prefix member, another order or any whitespace is refused. Older browsers omit `crossOrigin` when it is
   false; that is the first form.
8. ECDSA P-256 over `authdata` || SHA-256(`cdj`), per section 3.1 (`sig_invalid`).
9. Payload per section 1.4 steps 4 to 9 (`wrong_fleet`, `not_yet_valid`, `expired`, `lifetime_exceeded`).
10. Bindings (`delegation_binding`): `session_key_fp` equals the fingerprint of the certified key that
    authenticated; `principal` equals the certificate principal and the ticket principal; `request_id` equals the
    ticket's; `mode` equals the ticket's `scope`; `issuer` is the issuer whose CA signed; the window lies inside the
    ticket's window; `target` equals the ticket's `to.target`. This holds at every node of the path, because a
    browser ticket has one segment and every node sees `to`. Which address a node may dial is decided by section
    6.1 step 13 alone, so an intermediate hop is not refused for dialling the next hop.
11. A second concurrent connection with the same session key on this node is refused (`limit_exceeded`, R21).
12. Passkey key, session key and ticket id are checked against the deny list (`deny_listed`).

For a P-256 certificate, passing every step of this section is what makes it browser-origin: no step is skipped,
and step 10 binds the P-256 key to the passkey's endorsement.

The whole certificate, and so the delegation, is in the `auth_ok` leaf; `jumpcheck-verify` repeats steps 2 to 10
offline from the node log alone (R1). A reconnect inside the approval window is a new session key, a new delegation
and a new certificate under the same ticket (R9). Residual (SF-26): the issuer is the relying party and renders
target and mode, so a compromised issuer page can have the person sign a delegation to an attacker's session key
inside an approved request. The bound is the ticket (approved target and window) and the holder registry.

## 13. User certificate profile

Purpose: the only credential a node authenticates (ADR-0012). Format: OpenSSH PROTOCOL.certkeys, unchanged.
Signed by: one issuer's user CA from the manifest (local) or from one acceptance (peer). Cases: Z1, Z3, Z4, F1, F2,
F5, F6, X3, X6, I3, H3, M8, B1, H6.

| Element | Profile |
|---|---|
| Type | user (1); a host certificate or a plain Ed25519 key is `cert_type` |
| Key and CA types | section 3. Certified key: Ed25519 or sk Ed25519; ECDSA P-256 only with the browser-origin marker (next row). CA: Ed25519 only. Anything else (RSA, DSA, another curve, an sk ECDSA certificate, a P-256 CA, a plain P-256 key) is `cert_key_type`, decided on the type string before the rest is parsed (X3) |
| Browser-origin marker (OD-6, reserved) | a P-256 certificate is accepted only when (a) this node's policy has a rule with `browser` in `origins`, (b) the certificate carries `delegation-v1@EXTDOM`, and (c) the ticket and the delegation pass section 12.3, which binds the certified key through `session_key_fp`. A failure of (a) or (b) is `cert_alg_origin`, decided before any ECDSA math (13.1 steps 2 and 3); a native ticket beside the extension is `delegation_unexpected`. So a P-256 key can never act as a native holder key, and a node without a browser rule never parses a P-256 certificate (X6) |
| CA | a manifest issuer CA, or a CA of exactly one acceptance; otherwise `cert_ca_unknown` (F5, H3); a CA key that is itself a certificate is `cert_key_type` |
| Serial | 1 to 2^53-1, unique per CA; 0 or a higher value is `field_invalid`, so every serial can be denied and logged (SF-12) |
| Key id | `jc1:<fleet id>:<issuer id>:<32 hex>`, break-glass certificates included; recorded, never used for a decision (F6) |
| Principals | exactly one, the principal grammar of section 2; none, several, a `/` or a reserved name is `cert_principals` |
| Validity | first `valid_after` above `valid_before` and "forever" values (`valid_before` of 2^64-1) are `field_invalid`; then `valid_before - valid_after` at most the bundle's `cert_ttl_max_s` (hard cap 86400), at most the acceptance's for a peer, at most 3600 for browser origin: `lifetime_exceeded` (red team 2026-12-06: the order was not stated); checked with skew at authentication and reaped at `valid_before + skew_s` (`cert_expired`, Z1) |
| Critical options | allowed and enforced: `verify-required` (the authentication signature needs user verification). Any other is `cert_critical_option`: `force-command`, and in v1 also `source-address`, which cannot mean one thing at the first hop and at later hops (SF-25) |
| Extensions Jumpcheck reads (until `EXTDOM` is registered, vectors spell it literally and are regenerated when it is chosen) | `ticket-v1@EXTDOM` (required; missing is `ticket_missing`), `delegation-v1@EXTDOM` (reserved), `break-glass-v1@EXTDOM` (break-glass only) |
| Other extensions | ignored; `permit-pty`, `permit-port-forwarding` and the like grant nothing (the node has no sessions and decides forwards itself); `no-touch-required` is ignored too, so an sk signature always needs user presence (SF-37) |
| Extension data | one SSH `string` holding the bytes; a duplicate name, names out of the order PROTOCOL.certkeys requires, trailing bytes or an over-cap value is `cert_extension_invalid` |
| Signature | the authentication signature must be made with the certified key (Z3); sk keys need user presence (`sig_no_presence`, Z4); a P-256 signature follows the ECDSA rules of section 3.1 (low-S, minimal mpints, SHA-256) |
| Deny | CA fingerprint plus serial, or key fingerprint: `deny_listed` (Z2, F6) |
| Size | 16384 |

### 13.1 Check order (SF-19)
No JSON from a certificate is parsed before the CA signature and the user's own signature have verified.

1. Size (`size_exceeded`).
2. The key type string, the first field: `cert_type` for a plain `ssh-ed25519` or `sk-ssh-ed25519` key,
   `cert_key_type` for anything else outside the profile, and `cert_alg_origin` for the P-256 certificate type on a
   node whose policy has no rule with `browser` in `origins`.
3. Strict SSH wire parse of the whole blob: every length in bounds, a 32-byte nonce, an empty `reserved` field, no
   trailing bytes, a certified key that passes its key rule of section 3.1 (`cert_malformed`); certificate type
   user (`cert_type`); then, for a P-256 certificate, the extension name `delegation-v1@EXTDOM` must be present
   (`cert_alg_origin`). That reads one extension name from bytes whose CA signature is not yet checked; it can only
   refuse, never grant.
4. CA key type, then CA known by fingerprint in the local issuers or in one acceptance (`cert_key_type`,
   `cert_ca_unknown`).
5. CA signature, per section 3.1 (`sig_invalid`).
6. For a signed authentication request: the user's signature by the certified key, with the sk flags
   (`sig_no_presence`, then `sig_invalid`). For a P-256 certificate this is the one ECDSA verification before
   authentication completes, per section 3.1; any break of the signature rules, the encoding included, is
   `sig_invalid`.
7. Serial, principals, validity, critical options, extension framing, in the order of the table.
8. Deny list (`deny_listed`).
9. Only now the ticket (section 6.1) and the delegation (section 12.3).

A public-key query without a signature is answered after steps 1 to 4 only, and the answer depends on nothing else:
whoever holds a certificate from an export learns the CA is known, not whether the certificate is denied, expired or
ticketed. On the wire a refusal is always the generic SSH failure (authentication failure; channel open failure
code 1). The precise code goes to the leaf and the counters, never to the client (section 16).

P-256 on the wire (draft 8 J5). A node offers the publickey algorithm `ecdsa-sha2-nistp256` only while its bundle has
a rule with `browser` in `origins`; elsewhere an SSH client cannot present a P-256 certificate at all, and section
13.1 step 2 is the library's refusal. Where it is offered, the node runs steps 1 to 5 before its SSH library verifies
any P-256 signature, so the CA signature stays the first signature checked; for a P-256 certificate the answer to a
public-key query therefore also covers step 5. The library verifies the user's signature by its own, more lenient
rules (it accepts high-S); step 6 repeats it with the rules of section 3.1, and both must pass.

Cost of OD-6, stated plainly: nodes with a browser rule carry a second signature algorithm on the authentication
path, where draft 2 had P-256 only after authentication (SF-14). It is bounded by the CA signature, which is checked
first and is always Ed25519, by the strict rules of section 3.1, and by the type-string refusal on every other node.

Break-glass (cut candidate; VQ35, operator 2026-12-06): a certificate from a manifest issuer CA, never a peer CA, with
`break-glass-v1@EXTDOM` holding the JCS-S
text `{"node":...,"nonce":<b64, exactly 16 bytes>,"rule":...,"typ":"jumpcheck-break-glass-v1","v":1}` and no ticket.
Refusals: `break_glass_scope` (another node or rule, H6, a peer CA, or a certificate principal other than the named rule's `principal`, H17),
`break_glass_spent` (nonce already used on this node, B1),
`break_glass_window` (bundle not past `not_after`, or past `max_after_s`, B2),
`path_predecessor` (the bundle's `break_glass.sources` is set and the source is outside it, or the login came on a front
listener, whose claimed source has no authority; draft 7, R15).
A break-glass session (N7, operator 2026-12-07, `docs/decisions/2026-12-07-node-redteam-decisions.md`) opens only
the `target` of the rule it names, with scope `control` and origin `native`, and only while the window holds: an
open at or after `not_after + max_after_s` is `break_glass_window`, any other target is `path_successor`. On the
unsynced-clock policy it is refused like any open; `bundle_stale` does not apply to it. The session ends at the
earlier of the certificate's `valid_before` and the end of the window (`close` reason `break_glass_window`). The
node writes `auth_ok` and then the `break_glass` record (10.3). Before admitting the login the node persists the
nonce with the time after which its certificate can no longer authenticate (`valid_before + skew_s`), atomically,
together with the time floor; a node that cannot persist refuses the login and keeps the nonce unspent. A node
starts only with a readable state file (or none at all, which is a fresh node).

## 14. Export record extension (ADR-0015 item 1)

Purpose: tie every outward record (OCSF 1.10 classes 3002, 3003, 4007, 4014 and Detection Finding) to the log, so a
SIEM row can be proven (Q1, Q3, Q7). Not signed: the leaf is the authority. Carried as the member `jumpcheck` of the
OCSF record, `typ` = `jumpcheck-export-v1`. The producer emits it as JCS-S; a carrier may re-serialise the OCSF
record, so a verifier compares this extension **by value**, member by member, never by bytes (SF-35).

| Field | Type | Req | Limits |
|---|---|---|---|
| `v`, `typ`, `fleet` | common | yes | fleet id |
| `log` | log id | yes | |
| `leaf_index` | uint | yes | also the resume cursor (Q3) |
| `leaf_hash` | b64 | yes | exactly 32 bytes, RFC 6962 leaf hash |
| `checkpoint` | object | yes | `size` (uint, above `leaf_index`), `root` (b64, exactly 32 bytes): a cosigned checkpoint that includes the leaf |
| `tid_hash` | ticket id hash at T2, pseudonym at T1 | if the leaf has a ticket | never the ticket id itself |
| `bundle_digest` | digest | if the log has a `state` at or below `leaf_index` | the `bundle_digest` of the newest `state` at or below `leaf_index` in that log (node logs; `ctl` and opener logs have none); a verifier with the stored leaves checks it, otherwise it is labelled a controller assertion |
| `map` | uint | yes | version of the leaf-to-OCSF mapping table (section 14.1): 1 |
| `tier` | enum | yes | `t1`, `t2` |
| `leaf_key` | b64 | optional | exactly 32 bytes; only in auditor bundles and T2 exports (and subject to section 10.5); opens that one leaf |

T1 (SF-21): in a `t1` record every stable personal identifier is a per-reader pseudonym: the principal, the
identity-provider subject, the holder key fingerprint (public SSH keys are often published, so a fingerprint names a
person) and `tid_hash`. Stated honestly: `leaf_hash` and `leaf_index` are the same for every reader, so two readers
who compare notes can join their pseudonyms. T1 is pseudonymous towards one reader, not anonymous.

Pseudonym forms (draft 8 J6, accepted by the operator 2026-12-12): a prefix and the first 16 bytes of HMAC-SHA-256
under the reader's salt of SPEC-opener section 5, as 32 lowercase hex digits. `pn1:` names a person (a principal or an
identity-provider subject), `kn1:` a key fingerprint, `tn1:` a ticket id or its hash; SPEC-opener's `sn1:` names a
session id. A `t1` record carries only these forms for those members and a `t2` record only clear values; either the
other way round is `field_invalid`.

Verification (`jumpcheck-verify record`): leaf hash and inclusion against the checkpoint (`inclusion_invalid`,
`leaf_hash_mismatch`); checkpoint per section 11; with `leaf_key`, the record's mapped members must equal the mapping
of the opened leaf (`export_mismatch`); a `t1` record with a clear subject, holder fingerprint or `tid_hash` is
`field_invalid`; without `leaf_key`, only existence and position are proven, and the tool says so. Detection
Findings list one extension per evidence leaf. Free text reaches exports only as escaped structured values (Q8).

### 14.1 Mapping table, version 1 (J7)
Rationale, sources and the red team: `docs/decisions/2026-12-12-ocsf-mapping.md`. Map 1 maps every leaf kind of
section 10.3 to one OCSF 1.10.0 class and activity. Leaf kinds with no OCSF core class use the OCSF extension
`jumpcheck` (version `1.0.0`). Map 1 uses the OCSF registry's shared `dev` uid 999 and is a pre-release table: a sink
configured for production refuses `map` 1 unless it is a lab sink. Registering a vendor uid makes map 2, with the
same shape and new class numbers. Extension class uids are `E * 100000 + category_uid * 1000 + n` (E the extension
uid; inferred from the registered extensions, to be confirmed by the OCSF validator before the freeze).

**Attributes added by the extension** (all optional, on `base_event`): `jumpcheck` (the section 14 object),
`jumpcheck_ctx` (Jumpcheck values with no OCSF home, under the member names of section 10.3) and `jumpcheck_raw`
(base64 members of the leaf, as base64). On a Detection Finding, `jumpcheck_evidence` is an array of 1 to 8 section 14
objects, one per evidence leaf, and `jumpcheck` is absent.

**Every record:** `time` = the record's `t` * 1000; `metadata.version` `1.10.0`; `metadata.product.name`
`Jumpcheck`, `metadata.product.version` the producer's version; `metadata.uid` `<log>:<leaf_index>`;
`metadata.extensions` `[{"name":"jumpcheck","uid":"999","version":"1.0.0"}]`; `class_uid`, `category_uid`,
`activity_id`, `severity_id` per row; `type_uid` = `class_uid * 100 + activity_id`; `status_id` 1 (`ok` true or no
`ok` member) or 2 (`ok` false), `status_code` = `reason` when present; `device.uid` = the log id for node logs.

**Strings (Q8).** Only members whose type is an id, enum, principal, approver id, target, address, fingerprint, digest
or time become OCSF strings. A base64 member is never decoded: it goes into `jumpcheck_raw` as it is. Free text
(`reason_ref`, the T2 `reason` of a read) is not exported.

**Tiers.** At `t2` values are clear. At `t1` these are pseudonyms (section 14, SPEC-opener 5), wherever they appear:
principals and identity-provider subjects (`pn1:`), approver ids (`pn1:`), `key_fp`, `holder_key_fp` (`kn1:`),
ticket ids (`tn1:` of the `tid_hash`), `sid` (`sn1:`). At `t1` these are not exported at all: `src`, `src_claimed`,
`serial`, `ca_fp`, `query_hash`, `payload_digest`, `user_raw`, `client_version`, `target_raw`, `reader`. A ticket id
leaves only as its `tid_hash` (t2) or that hash's pseudonym (t1).

| Kind | Class (category) | Activity | Severity | Members |
|---|---|---|---|---|
| `auth_ok` | 3002 Authentication (3) | 1 Logon | 1 | `session.uid` `sid`; `user.name` `principal`; `user.credential_uid` `key_fp`; `certificate.serial_number` `serial` (t2); `src_endpoint.ip` `src` (t2); `is_remote` true; `auth_protocol_id` 99, `auth_protocol` `SSH certificate`; `jumpcheck_ctx`: `alg`, `kex`, `pred`, `via`, `front`, `ca_fp` (t2); `jumpcheck_raw`: `user_raw`, `client_version`, `src_claimed` (t2) |
| `ticket_use` | 3003 Authorize Session (3) | 1 Assign Privileges | 1, 2 if not `ok` | `session.uid` `sid`; `user.credential_uid` `holder_key_fp`; `privileges` [`scope`]; `jumpcheck_ctx`: `tid_hash`, `seg`, `origin`, `approvers` |
| `open_ok` | 4014 Tunnel Activity (4) | 1 Open | 1 | `session.uid` `sid`; `connection_info.uid` `ch` (decimal); `dst_endpoint` from `target` (`ip` or `hostname`, `port`); `tunnel_type_id` 99, `tunnel_type` `SSH direct-tcpip`; `jumpcheck_ctx`: `rule`, `rule_kind`, `scope`, `origin`, `tid_hash`, `view_enforced` |
| `open_refused` | 4014 Tunnel Activity (4) | 1 Open | 2 | `session.uid` `sid`; `status_id` 2; `jumpcheck_ctx`: `rule`; `jumpcheck_raw`: `target_raw` (t2) |
| `close` | 4014 Tunnel Activity (4) | 2 Close | 1 | `session.uid` `sid`; `connection_info.uid` `ch`; `traffic.bytes_in`, `traffic.bytes_out`; `duration` `dur_ms`; `status_detail` `reason` |
| `break_glass` | 2004 Detection Finding (2) | 1 Create | 4 | `finding_info.uid` `<log>:<leaf_index>`, `finding_info.title` `break-glass session`; `jumpcheck_ctx`: `sid`, `rule`, `after_s`, `key_fp`, `ca_fp` (t2), `serial` (t2); `jumpcheck_evidence` this leaf |
| `suppressed` | E Refusal Summary (1), n 3 | 1 Summarize | 2 | `count`; `start_time`, `end_time` from `from`, `to` (* 1000); `session.uid` `sid` |
| `bundle_apply` | E Policy Bundle Apply (1), n 1 | 1 Apply | 1, 2 if not `ok` | `jumpcheck_ctx`: every other member |
| `node_event` | E Node Event (1), n 2 | 1 `start`, 2 `clock_regress`, 3 `time_reset`, 4 `listen_retry`, 5 `audit_low`, 6 `epoch` | 1 | `jumpcheck_ctx`: `detail` |
| `approval` | E Access Approval (3), n 1 | 1 `approve`, 2 `deny` | 1 | `actor.user.uid` `approver`; `user.name` `principal`; `jumpcheck_ctx`: `type`, `tid_hash`, `seg`, `rule`, `request_id`, `payload_digest` (t2); not exported: `reason_ref`, `payload`, `sig` |
| `evidence_read` | E Evidence Read (6), n 1 | 1 Read | 1 | `actor.user.name` `principal`; `jumpcheck_ctx`: `tier`, `surface`, `logs`, `from_idx`, `to_idx`, `request_id`, `second`, `query_hash` (t2); `jumpcheck_raw`: `reader` (t2); not exported: `receipt`, `reason`, `second_approval` |
| `export` | E Evidence Export (6), n 2 | 1 Export | 1 | `jumpcheck_ctx`: every member |
| `opening`, `answer` | E Evidence Opening (6), n 3 | 1 `opening`, 2 `answer` | 1 | `jumpcheck_ctx`: every member |

Controller detections (Q7, Q15) are Detection Findings (2004, activity 1) with `finding_info.uid` the detection id,
`finding_info.title` the detection code, severity 4 for binding and 3 for behavioural detections, and
`jumpcheck_evidence`; the finding's own members are controller assertions, its evidence entries verify per leaf.

**By-value verification.** `jumpcheck-verify record` with `leaf_key` opens the leaf, maps it with this table and the
record's `tier`, and compares the result with the record member by member, except `metadata.product.version` and
`metadata.logged_time`; any difference is `export_mismatch`. A leaf stored in clear (an opener log: `opening`,
`answer`) has no leaf key, so its record carries none (a `leaf_key` there is `field_invalid`) and is compared by value
at either tier: those kinds map no value to a pseudonym. Any other `t1` record carries no `leaf_key` and its pseudonyms
need the reader's salt, so it proves existence and position only (operator 2026-12-12), and the tool says so. A
controller detection is not the table applied to one leaf: each `jumpcheck_evidence` entry is checked for position and,
with its key, opened, and the finding's own members are reported as controller assertions. Only a `break_glass`
finding with its one evidence entry is compared by value.

## 15. Effective-access record (ADR-0015 item 5)

Purpose: one record per grant for identity-visibility tools (Q6). JSON Lines, one JCS-S text per line, `typ` =
`jumpcheck-access-v1`. Not signed per record: the file's digest is in an `export` leaf, and each record points at
evidence leaves. A grant is one ticket, so every renewal of a long-lived ticket is a new record with its own
approvals.

| Field | Type | Req | Limits |
|---|---|---|---|
| `v`, `typ`, `fleet` | common | yes | |
| `tier` | enum | yes | `t1`, `t2` |
| `grant_id` | digest | yes | digest of the final ticket segment payload, or of the rule's JCS-S bytes in the policy for a rule with no ticket yet |
| `principal` | object | yes | `iss` (b64, at most 255 bytes), `sub` (b64, at most 255 bytes, at T2; pseudonym at T1), `name` (principal at T2; pseudonym at T1) |
| `holder_key_fp` | fp at T2, pseudonym at T1 | if a ticket exists | |
| `target`, `kind`, `rule` | target, enum, id | yes | |
| `account` | b64 | optional | at most 64 bytes, as declared in the rule |
| `path` | array of group id | yes | 1 to 16, across segments |
| `approvals` | array | yes | 0 to 16 of `approver` (approver id), `type`, `ref` (object `log`, `leaf_index` of the approval leaf) |
| `ticket` | ticket id at T2, pseudonym of `tid_hash` at T1 | if a ticket exists | |
| `not_before`, `not_after` | time | yes | |
| `threshold_s` | uint | yes | the manifest's `standing_after_s` when the record was made |
| `grant` | enum | yes | `standing`, `jit`: **derived**, `standing` exactly when `not_after - not_before` is above `threshold_s` (SF-35) |
| `scope`, `origin` | enums | yes | |
| `last_used` | time | optional | absent when never used |
| `use_count` | uint | yes | |
| `evidence` | array | yes | 0 to 8 of `log`, `leaf_index`: latest uses |
| `orphan` | bool | yes | the principal is no longer at the identity provider |
| `self_approved`, `break_glass` | bool | yes | |
| `generated` | time | yes | |

A record whose `grant` contradicts its window and `threshold_s`, or a `t1` record with a clear subject, holder
fingerprint or ticket id, is `field_invalid`. The label can no longer be declared (a rule cannot say "just in time"
while 30-day tickets are issued under it). The standing-privilege metrics of ADR-0015 are computed from these
records only, among them the approvals per standing grant per month, which shows rubber-stamping (section 19 answer
14). Reading the export is an `evidence_read` leaf (Q5).

## 16. Reason-code registry

One flat registry for nodes, controller, signer and `jumpcheck-verify`. A code is `[a-z][a-z0-9_]{2,31}`, never
reused with another meaning, added only with a vector. Refusals and audit leaves carry the code, never free text.
Warning classes (section 16.1) are codes of the same registry that never refuse.

**Codes never go to the client (SF-19).** The SSH layer answers every refusal with the generic failure
(authentication failure; channel open failure code 1). A precise code would tell the holder of a stolen certificate
whether it is denied or merely expired, which approver keys a fleet knows, and how a path is laid out. Codes go to
leaves, counters and the operator's tools.

New in draft 2: `fleet_id_mismatch`, `genesis_mismatch`, `sig_key_binding`, `holder_unregistered`, `sid_replay`,
`bundle_stale`, `time_unsynced`, `webauthn_auth_data`, `cert_malformed`. Narrowed: `sig_key_unknown` (step 3 only;
the wrong known key for this content is `sig_key_binding`). No code was removed.

New in draft 3: `cert_alg_origin` (OD-6), `timereset_key_online` (OD-10), `receipt_missing`, `receipt_mismatch`,
`receipt_replay`, `receipt_unlogged` (OD-3), and the first warning class, `quorum_below_majority` (OD-12). Widened:
`sig_key_binding` (read receipt), `manifest_chain` (a changed `log_origin`), `cert_malformed` (a certified key that
fails its key rule), `checkpoint_origin` (the origin now comes from the manifest), `leaf_evidence_invalid` (an
`evidence_read` leaf whose receipt fails). No code was removed; `field_invalid` no longer covers a witness `k` at or
below half.

New with the opener (section 28): `answer_invalid`, `answer_mismatch`, `opening_unlogged`, `request_replay`,
`request_mismatch`.

| Code | Meaning | Objects |
|---|---|---|
| `enc_invalid` | not JSON, wrong JSON type, byte outside 0x20-0x7E, bad member name, bad base64 alphabet or padding, malformed envelope, signature blob or armor | all |
| `enc_not_canonical` | whitespace, unsorted keys, escape sequence, sign, non-canonical number, unpadded base64 or stray bits, unsorted or repeated set element | all |
| `enc_duplicate_key` | a member name appears twice | all |
| `enc_too_deep` | nesting above 6, the top-level object counted as 1 | all |
| `size_exceeded` | blob, member, string or array above its cap | all |
| `field_missing` | a required member is absent | all |
| `field_invalid` | wrong type, range (also an integer above 2^53-1), charset, fixed length, enum value or cross-member rule | all |
| `type_mismatch` | `typ` is not the expected namespace | all |
| `version_unsupported` | `v` unknown, or the namespace version is below the manifest's `min_ns` | all |
| `unknown_critical` | an unknown member is listed in `crit` | all |
| `crit_invalid` | `crit` names an absent or a known member, or is unsorted | all |
| `sig_invalid` | no signature verifies over the stored bytes | all |
| `sig_namespace` | SSHSIG namespace is not the object's | all |
| `sig_algorithm` | key type, signature type or hash not allowed | all |
| `sig_key_unknown` | no signing key is in the key set of this namespace | all |
| `sig_key_binding` | a valid signature exists, but not by the key this content requires (this node's host key, this node's bundle signer, the key registered for this reader) | bundle, heartbeat, read receipt |
| `sig_threshold` | fewer distinct valid signers than required | manifest, topology, holder, time reset, checkpoint |
| `sig_no_presence` | sk or WebAuthn signature without user presence, or without required user verification | certificate, ticket, holder, time reset, delegation |
| `wrong_fleet` | `fleet` is not the verifier's (or the expected peer's) | all |
| `wrong_node` | node or group is not this one | bundle, heartbeat, time reset |
| `not_yet_valid` | lower time bound not reached | all with time |
| `expired` | upper time bound passed (for a read receipt: older than 300 seconds) | all with time |
| `lifetime_exceeded` | window longer than its cap; refused, not truncated | manifest, topology, certificate, ticket, bundle, acceptance, holder, delegation |
| `clock_regress` | wall clock below the time floor | node state |
| `time_unsynced` | open attempted while the host clock is unsynchronised and the policy says `on_unsynced: refuse` | node state |
| `serial_rollback` | serial below the high-water (manifest, topology, acceptance: an equal serial with other bytes is `serial_conflict`); at or below it for a bundle | manifest, topology, bundle, acceptance |
| `serial_conflict` | same serial, different digest | manifest, topology, bundle, acceptance |
| `manifest_chain` | `prev` or serial sequence broken, or `log_origin` changed after genesis | manifest, topology |
| `manifest_mismatch` | pinned manifest, topology or bundle is not the one held | bundle, time reset |
| `genesis_mismatch` | genesis manifest is not the pinned genesis digest | manifest |
| `fleet_id_mismatch` | fleet id is not derived from the genesis root set and threshold | manifest |
| `version_below_minimum` | binary older than `min_version` | bundle |
| `resign_policy_changed` | policy bytes changed without a maintainer-signed commit | bundle (signer, verifier) |
| `approval_missing` | the bundle needs a policy approval (first bundle, grant changed, or a deny entry dropped) and carries none (5.1) | bundle |
| `approval_stale` | the approval's `seq` is below the node's, or equal with other bytes, or equal while a new approval is needed (5.1) | bundle |
| `approval_mismatch` | the approval's entry or proof does not cover this node, its group, this grant, or the deny entries dropped (5.1) | bundle |
| `approval_expired` | the approval applied is past `not_after`, or the approval in force is older than `approval_max_age_s` (5.1) | bundle |
| `acceptance_unbound` | an embedded acceptance does not match the policy's `peers` entry for its label (5) | bundle |
| `bundle_expired` | open attempted past the bundle window | node state |
| `bundle_stale` | open attempted past `warn_after` and the policy says `on_stale: refuse` | node state |
| `reset_nonce` | time reset nonce is not the node's current one | time reset |
| `reset_floor` | new floor out of bounds, or the follow-up bundle's `issued` outside the reset's bounds | time reset, bundle |
| `reset_pending` | open attempted between a time reset and the next bundle | node state |
| `timereset_key_online` | start refused: the key store of the controller or the signer holds a private key of the `timereset` role | controller state |
| `audit_unavailable` | evidence cannot be written or committed | node state |
| `limit_exceeded` | channel, connection or predecessor-keyed limit hit | node state |
| `sandbox_unavailable` | start refused: the host lacks seccomp, Landlock or worker separation (SPEC-node-split 2) | node state |
| `isolation_below_policy` | start refused: the node's isolation is below the policy's `isolation_min` (5) | node state, bundle |
| `ipc_violation` | a worker or filter broke the IPC protocol and was killed (SPEC-node-split 4); a counter | node state |
| `sid_replay` | the session id was already accepted by this node | node state |
| `deny_listed` | certificate, key or ticket is on the deny list | certificate, ticket, delegation |
| `cert_malformed` | certificate blob breaks the SSH wire format (lengths, nonce, reserved field, trailing bytes), or its certified key fails the key rule of section 3.1 | certificate |
| `cert_type` | not an OpenSSH user certificate | certificate |
| `cert_key_type` | key or CA type outside the profile | certificate |
| `cert_alg_origin` | P-256 certificate without browser origin: no delegation extension, or a node with no browser rule | certificate |
| `cert_ca_unknown` | CA is not in the key set for that fleet or peer | certificate |
| `cert_expired` | certificate past `valid_before` (also a close reason) | certificate |
| `cert_principals` | not exactly one well-formed principal | certificate |
| `cert_critical_option` | critical option outside the profile | certificate |
| `cert_extension_invalid` | duplicate, misordered, malformed or oversized Jumpcheck extension | certificate |
| `ticket_missing` | no ticket extension where a rule needs one | ticket |
| `ticket_segment_missing` | no segment for this fleet | ticket |
| `ticket_chain` | segment count, order, `prev` digest, route, or segment-to-certificate relation wrong | ticket |
| `ticket_holder_mismatch` | holder is not the authenticated key | ticket |
| `ticket_principal_mismatch` | principal differs from the certificate's | ticket |
| `holder_unregistered` | holder key is not registered for this principal, kind and time | ticket, delegation |
| `approvals_insufficient` | fewer valid approvals than the rule's `k` or `min` | ticket |
| `approver_type` | approvals are not of a type the rule accepts | ticket |
| `approval_self` | an approver is the ticket's principal | ticket |
| `approval_proof_invalid` | KeyClerk proof forged, for another purpose or subject, bound to other bytes, or replayed | ticket |
| `path_too_long` | path above `path_max` | ticket |
| `path_not_member` | this node's group is not in the path | ticket |
| `path_predecessor` | source is not the previous element's pinned egress; for break-glass, a source outside `break_glass.sources` or a front arrival where that set is present (R15) | ticket, certificate |
| `path_successor` | requested target is not the ticketed next element as this node's policy pins it | ticket |
| `rule_no_match` | no rule for this principal at this position | ticket, acceptance |
| `scope_mismatch` | ticket scope differs from the rule's | ticket |
| `origin_refused` | ticket origin not allowed by the rule, or browser origin from a peer | ticket, acceptance |
| `template_mismatch` | path or target differs from the accepted template | ticket, acceptance |
| `target_invalid` | target or address breaks the address rules | topology, bundle, acceptance |
| `acceptance_missing` | peer certificate with no acceptance in force | acceptance |
| `entry_node_not_allowed` | node not in `entry_nodes` | acceptance |
| `peer_principal_unmapped` | peer principal not individually accepted | acceptance |
| `peer_ca_stale` | peer CA entry past `refresh_after` | acceptance |
| `delegation_missing` | browser origin without a delegation | delegation |
| `delegation_unexpected` | delegation on a native-origin ticket, or on a node with no browser rule | delegation |
| `delegation_holder` | endorsing passkey is not the ticket's holder | delegation |
| `delegation_binding` | request, session key, principal, target, mode, issuer or window does not match | delegation |
| `webauthn_client_data` | client data prefix, challenge, origin or cross-origin flag wrong | delegation |
| `webauthn_auth_data` | authenticator data has the wrong length or carries attested credential data | delegation |
| `webauthn_rp` | relying party is not the fleet's | delegation |
| `break_glass_scope` | break-glass certificate for another node or rule, or from a peer CA | certificate |
| `front_scope` | a login on the front listener that is not position 0 from `client` (a later position, a peer entry), or a break-glass certificate where the bundle's `break_glass.via_front` is not true (H15) | certificate |
| `hop_proof` | under policy `pred_auth` `key` at `p` > 0: the hop statement is missing, malformed, wrongly signed, or not bound to this connection's nonce, this node, the holder key, the ticket, its segment and the previous position (H16) | certificate |
| `break_glass_spent` | break-glass nonce already used here | certificate |
| `break_glass_window` | outside the allowed time after `not_after` | certificate |
| `heartbeat_replay` | `seq` not above the last seen | heartbeat |
| `state_rollback` | boot count, high-water, counter or tree size went down | heartbeat |
| `checkpoint_format` | note text or signature lines malformed | checkpoint |
| `checkpoint_origin` | origin line is not the pinned manifest's `log_origin` with the expected log id | checkpoint |
| `checkpoint_inconsistent` | fork, truncation or missing consistency proof | checkpoint, heartbeat |
| `leaf_hash_mismatch` | stored leaf does not match the proven hash | leaf, export |
| `leaf_missing` | index or segment absent | leaf |
| `leaf_invalid` | stored leaf or opened record malformed, wrong position, or a key commitment wrong | leaf |
| `leaf_evidence_invalid` | `auth_ok`, `approval` or `evidence_read` leaf without valid signatures, certificate, ticket or receipt, or a repeated session id | leaf |
| `inclusion_invalid` | inclusion or consistency proof fails | leaf, export |
| `export_mismatch` | exported record differs from its leaf | export |
| `auditor_bundle_invalid` | an auditor bundle breaks its layout, its `SHA256SUMS` or the leaf-key rule (section 10.7) | auditor bundle |
| `read_reason_missing` | T2 read without a stated reason | read tier |
| `read_second_approver` | a T2 read without a valid read approval (section 10.6.1), or approved by the reader themself | read tier |
| `receipt_missing` | a read above T0 without the reader's signed receipt; an `evidence_read` leaf without one; a pushed export batch without a standing receipt | read receipt, leaf |
| `receipt_mismatch` | receipt differs from the request and offer, or from the `evidence_read` record that carries it | read receipt, leaf |
| `receipt_replay` | the request id is not an open request, or already has a receipt in the `ctl` log | read receipt |
| `receipt_unlogged` | a reader holds a valid receipt that the `ctl` log does not contain (a finding of `jumpcheck-verify receipts`) | read receipt |
| `answer_invalid` | a sealed answer that does not open, or whose frame, padding or statement breaks section 10.6 | answer |
| `answer_mismatch` | an answer statement whose `answer` or `size` is not that of the answer bytes | answer |
| `opening_unlogged` | an opener's `opening` for a read or export that the `ctl` log does not carry at `ctl_idx` | leaf |
| `request_replay` | an opener request whose nonce the controller saw within the request's lifetime | opener request |
| `request_mismatch` | an opener request addressed to another controller, or covering another body | opener request |

Not refusals, so not in this table: heartbeat flags (`feed_stale`, `time_unauthenticated`, ...) and close reasons
other than `cert_expired`, `deny_listed` and `bundle_expired`.

### 16.1 Warning classes
A warning class never refuses: the verdict is what the other checks give, and the warning is reported beside it
(section 17.3). It has the same grammar and the same rules as every other code, and needs a vector.

| Code | Meaning | Objects |
|---|---|---|
| `quorum_below_majority` | the manifest's witness quorum `k` is at most half of its n witnesses, so a split view is possible (OD-12) | manifest, checkpoint |

## 17. Vectors

### 17.1 Layout
```
spec/vectors/
  README.md               how to run, how vectors were generated
  keys/keys.json          test key registry: name, role, public key, fingerprint, derivation label
  context/<name>.json     verifier state: pinned genesis, manifest, topology, bundle, node id, group, high-water
                          marks, floor, now, source address, clock sync flags, replay set
  <object>/valid/<id>.json
  <object>/invalid/<id>.json
  <object>/sequence/<id>.json
  <object>/produce/<id>.json
  expected.jsonl          the verdict file
  crosscheck/             the independent cross-check script and its pinned tool versions
```
`<object>` is one of `manifest`, `topology`, `bundle`, `ticket`, `acceptance`, `holder`, `heartbeat`, `timereset`,
`leaf`, `receipt`, `answer`, `opener`, `checkpoint`, `delegation`, `certificate`, `export`, `access`, plus
`encoding` for JCS-S itself and `sshsig` for signature blobs and armor.

Test keys are derived, never committed as private key files: Ed25519 seed = SHA-256(`jumpcheck-test-key-v1:` + name);
a P-256 test key is the scalar SHA-256(`jumpcheck-test-key-p256-v1:` + name) reduced into 1 to n-1, and its
signatures use the deterministic nonce of RFC 6979, so P-256 producer vectors are byte-identical too. sk and
WebAuthn signatures come from a software authenticator with the same derivation. Vectors are stored signed;
the generator is committed so a second party can regenerate them byte for byte. Vector addresses come from
`10.0.0.0/8` and `fd00::/8`, because documentation ranges are refused (section 2).

What draft 1's plan could not catch (SF-24), and what draft 2 adds:
- **Sequence vectors** for everything that depends on state: `steps`, below.
- **Producer vectors**: Ed25519 is deterministic, so both variants must emit byte-identical signed objects, stored
  leaves (with fixed epoch key, salt and record) and checkpoints from one input.
- **An independent cross-check**, because one generator's bug must not become the truth: `crosscheck/` runs
  `ssh-keygen -Y verify` over the SSHSIG vectors, `ssh-keygen -L` over the certificate vectors, the Go note package
  over the checkpoint vectors [M] and the RFC 9180 test vectors through the HPKE code. It runs locally and in the
  release gate, not on every push.
- **Fuzz seeds**: every vector input is copied into the fuzz corpora of both variants.
- **Context files have a schema** (`typ` = `jumpcheck-vector-context-v1`) and an op `check_context` that verifies
  the context's own manifest chain, topology and bundle before any vector uses it.

### 17.2 Vector file (JCS-S)

| Field | Type | Notes |
|---|---|---|
| `id` | string | `<object>-<valid, invalid, sequence or produce>-<slug>`, unique; equals the file name |
| `object` | enum | as the directory |
| `desc` | string at most 128 | one line |
| `context` | string | name of a context file |
| `now` | time | overrides the context's clock |
| `input` | b64 | the exact bytes presented: envelope, certificate blob, signed note or stored leaf; often not valid JSON for invalid vectors; cap 4194304 bytes |
| `op` | enum | `verify`, `load`, `auth`, `open`, `apply`, `append`, `verify_export`, `produce`, `check_context`, `set_clock`, `check_receipts` |
| `args` | object | optional per-op inputs: `source`, `open_target`, `proof`, `prior` (an earlier checkpoint or object), `sid`, `user_sig`, `synced` (bool), `key` (test key name, for `produce`), `held` (array of b64, at most 16: the receipts a reader holds, for `check_receipts`), `keystore` (set of test key names: the private keys the loading controller or signer holds), `offer` (object: the request and offer a controller holds, for a receipt) |
| `output` | b64 | `produce` only: the exact bytes both variants must emit |
| `steps` | array | sequence vectors only, 2 to 16 of `op`, `input`, `args`, `now`; state carries from step to step, starting from `context` |
| `cases` | set of string | acceptance case ids served |

### 17.3 Verdict file
`expected.jsonl`: one JCS-S line per vector, sorted by `id`: `{"id":"...","reason":"<code>","verdict":"refuse"}` or
`{"id":"...","verdict":"accept"}`. A sequence vector has one line per step, with the id `<id>.<step number from 1>`.
An `encoding` vector that is refused also carries `offset` (section 1.1.2). A `produce` vector's line is
`{"id":"...","output_digest":"sha256:...","verdict":"accept"}`. Each variant writes its own `verdicts.jsonl` in the
same form; the harness passes when the two files are byte-identical (W1). A wrong reason code is a failure, not a
near miss. A verdict with warning classes carries them as the set `warnings`, present only when it is not empty:
`{"id":"...","verdict":"accept","warnings":["quorum_below_majority"]}`. A missing or an extra warning is a failure
like a wrong reason.

### 17.4 Minimum vectors per object
Every signed JCS-S object (manifest, topology, bundle, ticket segment, acceptance, holder, heartbeat, time reset,
read receipt, delegation) has at least these, each with the reason shown:

| Vector | Reason |
|---|---|
| valid, minimal; valid, every optional member; valid, with an unknown non-critical member | accept |
| signature made in each other Jumpcheck namespace over the same bytes (W2) | `sig_namespace` |
| right namespace, `typ` of another object (W2) | `type_mismatch` |
| unknown member listed in `crit` (W3); `crit` naming an absent member | `unknown_critical`; `crit_invalid` |
| one byte over the payload cap; one element over an array cap; one character over a string cap; one decoded byte over a `b64` cap | `size_exceeded` |
| duplicate member name (same value, and different value) | `enc_duplicate_key` |
| non-canonical: a space after a colon, unsorted keys, `A` escape, `1.0`, `01`, `1e0`, trailing newline, unpadded base64, a set out of order | `enc_not_canonical` |
| a UTF-8 non-ASCII byte in a string; a raw control character; `null` as a value | `enc_invalid` |
| nesting depth 7 | `enc_too_deep` |
| one bit flipped in the payload; in the signature | `sig_invalid` |
| signed by a valid key of another role; by a key of another fleet | `sig_key_unknown` |
| RSA or ECDSA key alone; hash `sha256` alone | `sig_algorithm` |
| a valid signature plus an RSA signature; plus a signature by an unknown key; plus a failing signature by a known key (`<object>-valid-extra-rsa-sig`, `-extra-unknown-key-sig`, `-extra-bad-known-sig`) | accept |
| only a failing signature by a known key (`<object>-invalid-only-bad-known-sig`) | `sig_invalid` |
| one key signing twice where two signers are needed | the object's threshold code |
| `fleet` of another fleet, correctly signed by that fleet's keys placed in context | `wrong_fleet` |
| `v` = 2; a required member missing; a member of the wrong type | `version_unsupported`; `field_missing`; `field_invalid` |
| expired by `skew_s` + 1; valid at `skew_s` - 1; not yet valid | `expired`; accept; `not_yet_valid` |
| produce: the minimal valid object from its member values and a plain Ed25519 test key | byte-identical output |

Plus, per object (names in code font are the review's vectors, with the verdict this draft fixes):

| Object | Additional minimum vectors |
|---|---|
| encoding | every row of the JCS-S table and of the tables in 1.1.2 and 1.1.3, positive and negative, without signatures, each with its offset. `encoding-invalid-dup-and-unsorted` (`a`,`b`,`a`: `enc_duplicate_key`); `encoding-valid-depth-6`, `encoding-invalid-depth-7`; integers: `0` and 9007199254740991 accept, `-0` and `-1` (`enc_not_canonical`), `+1` (`enc_invalid`), `00` (`enc_not_canonical`), 9007199254740992 and 18446744073709551616 (`field_invalid`); base64: `QQ==` accept, `QR==` and `QQ` (`enc_not_canonical`), `Q===`, a base64url character, a space inside, padding in the middle (`enc_invalid`), the empty string for a member that needs content (`field_invalid`); DEL 0x7F; a tab between tokens; a tab inside a string; a top-level array; empty input; a byte after the final `}`; a member name in upper case, starting with a digit, with a hyphen, empty, of 33 characters; 65 members; a 1025-element array without a stated cap |
| sshsig | valid `ssh-ed25519` and `sk-ssh-ed25519`; bad magic, version 2, non-empty reserved, trailing bytes, a public key with trailing bytes (`enc_invalid`); signature format other than the key type, hash `sha256`, hash written `SHA512` (`sig_algorithm`); sk without user presence, and without user verification where needed (`sig_no_presence`); armor with CRLF, with a 77-character line, with an empty line, with text after the footer (`enc_invalid`). The Ed25519 edge-case set of the "Taming the many EdDSAs" paper (12 cases [M]), each with the verdict of section 3.1: S at or above L, non-canonical R, non-canonical A, small-order A, small-order R, and mixed cases that only a cofactored verifier accepts (all refuse). Each also once inside a `manifest` and a `checkpoint` vector |
| manifest | genesis with its digest pinned; `manifest-invalid-genesis-extra-root` (the victim's lowest key plus an attacker key, signed by the attacker only, presented under the victim's fleet id: `genesis_mismatch` against the true pin, `fleet_id_mismatch` when the context pins the forged digest); `manifest-invalid-genesis-k-changed` (same split); rotation signed by old and new roots; signed by new roots only (`sig_key_unknown`: no stored root signed, VQ14); `rotation-new-plus-one-old` (one stored root, below the stored `k`: `sig_threshold`); skipped serial (`manifest_chain`); lower serial (`serial_rollback`); same serial other digest (`serial_conflict`); a key in two roles (`field_invalid`); `manifest-invalid-ca-equals-approver-key` (`field_invalid`); the same root key twice under two encodings (`field_invalid`); `manifest-valid-witness-k-1-of-2` and `manifest-valid-witness-k-2-of-4` (accept, warning `quorum_below_majority`), `manifest-valid-witness-k-2-of-3` (accept, no warning), witness `k` of 0 and of n + 1 (`field_invalid`); an approver sk key whose application does not start with `ssh:` (`field_invalid`); `manifest-valid-timereset-software-key` (accept, OD-10), `manifest-invalid-timereset-key-is-bundle-key` and `manifest-invalid-timereset-key-is-ctl-log-key` (the same raw key as SSH key and as vkey: `field_invalid`), `manifest-invalid-timereset-key-in-keystore` (`load` with `keystore`: `timereset_key_online`), `timereset.k` of 3 (`field_invalid`); `log_origin` without `/jumpcheck/`, with another fleet's id, with a one-label host, with an upper-case host, of 172 characters (`field_invalid`, the last `size_exceeded`); `manifest-invalid-ctl-vkey-name-ne-origin` (`field_invalid`); `manifest-invalid-log-origin-changed-at-serial-2` (`manifest_chain`); `manifest-valid-chain-of-three-applied-in-order` (sequence) and the same chain with the middle one withheld (`manifest_chain`); custody `single_party` with an opener and `keyless` without one, two openers (accept); custody `customer` (`field_invalid`); `keyless` with an opener (`field_invalid`); `opener` without `openers` (`field_missing`); five openers (`size_exceeded`); an opener id that does not start with `opn`, an id twice, a log key named other than `log_origin` + `/` + id, an sk opener key, the bundle key as opener key, the `ctl` log key as opener log key (`field_invalid`) |
| topology | valid; a `log_vkey` named under another origin (`field_invalid`); signed by `k` - 1 (`sig_threshold`); signed by the bundle key (`sig_key_unknown`); a node in two groups, an egress address in two groups, a host key equal to a manifest key (`field_invalid`); lower serial; same serial other digest; each refused address of the bundle row, as a `listen` or `egress` value (`target_invalid`); J13 (V5): `topology-valid-bastion`, a bastion `log_vkey` named for another log or equal to a member's log key, a bastion id without `bst-`, a reserved `source`, a node id in the bastion form (`field_invalid`) |
| bundle | serial N-1 after N (S1); another node's bundle (`wrong_node`); `bundle-invalid-node-a-signed-by-agent-of-node-b` (`sig_key_binding`); window of 31 days (`lifetime_exceeded`); unknown manifest, unknown topology (`manifest_mismatch`); binary below `min_version` (U1); `bundle-invalid-policy-hash-wrong` (`field_invalid`); `bundle-valid-expiry-resign-same-policy-bytes` (accept) and a re-sign with a changed rule (`resign_policy_changed`, C3); policy bytes that are not JCS-S (`enc_invalid`); acceptance signed by the bundle key (F7); wildcard listen address; targets `0.0.0.0`, `[::]`, `127.0.0.1`, `[::1]`, `224.0.0.1`, `255.255.255.255`, a link-local, an IPv4-mapped and an IPv4-compatible address, a documentation address, `[FD00::1]` (upper case), `[fd00:0:0:0:0:0:0:1]`, `[fd00::0:1]`, `010.0.0.1`, `1.2.3.04` (all `target_invalid`); `bundle-valid-account-backslash-b64`; `bundle-invalid-min-sum-exceeds-k` (`field_invalid`); `view_enforced` `client` with `k` = 1 (`field_invalid`); `bundle-valid-deny-past-until-still-enforced` (sequence: the denied certificate is refused after `until`); `bundle-valid-past-warn-after-serve` and `bundle-invalid-past-warn-after-stale-refuse` (open: `bundle_stale`); the floor sequence of SF-18: apply a bundle issued at T, synced clock at T + 5 d, then clock at T + 1 d with a certificate that expired at T + 2 d (`clock_regress`); `on_unsynced: refuse` with an unsynced clock (`time_unsynced`); draft 7 (5.1): a first bundle with and without an approval; an approval of another grant, node, group, index or edited entry (`approval_mismatch`); 1024 entries; signed by the bundle key or another fleet (`sig_key_unknown`); another fleet (`wrong_fleet`); `k` 2 with one signature (`sig_threshold`); expired on a fresh node and `approval_max_age_s` passed (`approval_expired`); 91 days (`lifetime_exceeded`); `prev` rules; unknown manifest; the sequences re-sign, deny grown, deny dropped (`approval_missing`), PA-1, PA-2 and PA-3 (`approval_stale`), lower and equal `seq`, deny removed by name, expired, `until` shortened and moved later; deny unsorted, an identity twice, extra members (`field_invalid`); an acceptance without or with another `peers` binding (`acceptance_unbound`) |
| ticket | T1 issuer-signed; T2 other holder; `ticket-invalid-holder-unregistered` and `ticket-invalid-holder-other-principal` (`holder_unregistered`); a holder past its `not_after` (`holder_unregistered`); T3 segment for B signed by A; T4 path of `path_max` + 1; T5 wrong source; T6 path elements reordered, and segments reordered (`ticket_chain`); T7 open to a non-successor; `ticket-invalid-intermediate-no-hop-rule` (`rule_no_match`); `ticket-invalid-exit-target-not-in-exit-rule` (open: `path_successor`; replaces the review's `...-not-in-egress-acceptance`); `ticket-invalid-no-exit-rule` (`rule_no_match`); `ticket-invalid-home-ne-cert-peer` (`cert_ca_unknown`); `ticket-invalid-three-segments` (`size_exceeded`; replaces the review's three-fleet vector); `ticket-invalid-route-digest` and a route whose hop differs from the segment (`ticket_chain`); `ticket-invalid-foreign-segment-not-json` at a node of the second fleet (`ticket_chain`, through `prev`) and `ticket-valid-later-foreign-segment-opaque` at a node of the first fleet (accept: the node does not parse it; `jumpcheck-verify` with both contexts refuses with `ticket_chain`); a `fleets` hint that points at the other segment (`wrong_fleet`); `scope` absent (`field_missing`); J2 one approval of two; J4 own approvers where KeyClerk is demanded; J5 forged, re-bound and replayed proof; `ticket-invalid-keyclerk-proof-other-purpose` (`approval_proof_invalid`); `ticket-invalid-keyclerk-subject-is-principal` (`approval_self`); `ticket-invalid-one-keyclerk-proof-twice-k2` (`approvals_insufficient`); self-approval; an agent approver `node:x` beside a principal `x` (accept: not a self-approval); H2 sibling member accepts, outside node refuses; denied ticket id; sk approval without user presence; `scope` view on a control rule; `origin` browser on a native-only rule; `origin` browser with two segments (`field_invalid`); template equal and template differing; `ticket-valid-max-proofs` (one segment, three KeyClerk proofs of 2048 bytes, inside every cap); a ninth signature entry (`size_exceeded`); the `auth` sequence of SF-3: the same `sid` and `user_sig` twice, second step `sid_replay` |
| acceptance | F1 local-looking principal; F2 8 h certificate under a 4 h cap; F4 node not an entry node; F5 CA of another peer; stale CA; left out of the next bundle (F3, `acceptance_missing`); `acceptance-invalid-reembedded-after-tombstone` (sequence: serial 3, tombstone 4, then a bundle with serial 3: `serial_rollback`); `acceptance-invalid-same-serial-other-digest` (`serial_conflict`); a certificate after a tombstone (`acceptance_missing`); window of 91 days (`lifetime_exceeded`); principal pattern (`field_invalid`) |
| holder | valid native, passkey and reader; signed by `k` - 1 enrolment keys (`sig_threshold`); signed by the issuer CA or an approver key (`sig_key_unknown`); a peer's holder signed by the local enrolment role (`sig_threshold`); `passkey` without `rp` (`field_missing`); window of 401 days (`lifetime_exceeded`); an enrolment sk signature without user verification (`sig_no_presence`) |
| heartbeat | lower `seq`; lower `boot_count`; smaller tree size; `heartbeat-invalid-node-a-signed-by-node-b` (`sig_key_binding`); signed by a key of no member (`sig_key_unknown`); 49 counters; a 32-byte input offered to the KEX signing path does not parse as SSHSIG (P5 note) |
| time reset | valid, signed by an sk key; valid, signed by a software key (OD-10); valid with `k` = 2, one key of each sort; replayed after use (`reset_nonce`); for another node; floor above current (`reset_floor`); floor below build time; `max_issued` below `new_floor`; bundle digest not the high-water; one signature where `k` = 2 (`sig_threshold`); open before the follow-up bundle (`reset_pending`); `timereset-then-bundle-issued-2099-refused` (sequence: `reset_floor`); a follow-up bundle inside the bounds (accept, opens resume) |
| leaf | every kind, valid; one byte flipped (O4); missing index (L9); `leaf-invalid-idx-ne-position`; `leaf-invalid-salt-missing`; `auth_ok` with a fabricated user signature (V2); `leaf-valid-user-raw-nonascii` with V2 passing; `leaf-valid-auth-ok-sk-user-sig`; `leaf-invalid-cert-16385-bytes` (`size_exceeded`); `leaf-invalid-sid-duplicate-across-logs` and within one log (`leaf_evidence_invalid`); an `approval` leaf whose signature does not cover its payload (`leaf_evidence_invalid`); control characters and oversized values in raw fields stay inside `b64` (L4); wrong `kc`; `leaf-invalid-ekc-mismatch`; `leaf-invalid-wrap-other-log` (a key file moved from another log: `leaf_invalid`); `leaf-valid-epoch-key-file-deleted-proofs-ok` (D1); a `bundle_apply` record that contradicts its clear `state` (`leaf_invalid`); `leaf-valid-evidence-read-with-receipt`; `leaf-invalid-evidence-read-no-receipt` (`receipt_missing`); `leaf-invalid-evidence-read-receipt-other-scope` (`receipt_mismatch`); `leaf-invalid-evidence-read-receipt-bad-sig` (`leaf_evidence_invalid`); `leaf-invalid-export-config-request-unknown` (`receipt_missing`); the known-answer vector: fixed epoch key, salt and record give exact `ekc`, `kc` and `ct` bytes (produce); inclusion proof for a filtered export (V4); record of 24577 bytes; RFC 6962 proof edges: index at or above the size, sizes 0 and 1, an extra proof node, consistency from size 0; opener log: an `opening` for a read matching its `evidence_read`, one whose `ctl` leaf is not held, a `detect` opening, an `answer` (accept); an opening with another request id, another receipt digest, or a `ctl_idx` on the epoch leaf (`opening_unlogged`); a read opening without its receipt, a `detect` opening with a request id, an answer without an opening, a second answer, an opener leaf with `epoch`, a node leaf with `rec`, an `opening` sealed in a node log, an `evidence_read` in an opener log (`leaf_invalid`); J13 (V5): one `bastion_line` per OpenSSH event at its level, `bastion_config` (also with every `allows` member), `adapter_event` start, preauth and low_level, a bastion epoch leaf without state, a certificate id that imitates the source read into `cert_id`, a 500-byte line as `unparsed` (valid); the imitated source as `src`, the cut line as `login`, a parsable line as `unparsed`, an extra or wrong fact, an event above its level, a repeated `seq`, a line before the first `bastion_config`, a wrong config digest, a start that does not follow a `bastion_config`, a node kind in a bastion log, a `bastion_line` in a node log, a bastion epoch leaf with state (`leaf_invalid`) |
| receipt | valid `t1`; valid `t2` with a reason; valid standing `config` receipt (no `answer_key`, no `to_idx`); valid with an sk reader key; `t2` without a reason (`read_reason_missing`); `config` without `export_id` (`field_missing`); `api` without `answer_key` (`field_missing`); an `answer_key` of 31 bytes (`field_invalid`); signed by a `native` holder key, by an unenrolled key, by a reader whose holder is past `not_after` (`sig_key_unknown`); signed by the reader key of another principal (`sig_key_binding`); an sk reader key whose application does not start with `ssh:` (`sig_algorithm`); two signature entries (`size_exceeded`); a `query` digest other than the request's, scope wider than the request, another `tier` (`receipt_mismatch`); `receipt-sequence-request-id-twice` (second step `receipt_replay`); a request id the controller never issued (`receipt_replay`); `time` 300 seconds plus `skew_s` old (`expired`), one second less (accept), ahead by `skew_s` + 1 (`not_yet_valid`); `receipt-valid-held-and-in-log` and `receipt-invalid-held-not-in-log` (`check_receipts`: accept; `receipt_unlogged`); a held receipt younger than the checkpoint interval and not yet in the log (accept); a held receipt whose leaf carries other envelope bytes (`receipt_unlogged`) |
| answer | op `open_answer` (args: the reader's answer key and its receipt): a statement signed by the fleet's opener; a `ctl`-only read without a statement (accept); a node read without a statement, non-zero padding, a frame of 2048 where 1024 holds it, sealed under another request id (`answer_invalid`); two signature entries (`size_exceeded`); signed by the bundle key (`sig_key_unknown`); `log` naming another opener (`sig_key_binding`); `time` `skew_s` + 1 ahead (`not_yet_valid`); another request id, another receipt digest (`receipt_mismatch`); another answer digest, a size one too large (`answer_mismatch`) |
| opener | op `load` (args: the body, the controller's origin, the nonces seen): a claim signed by the fleet's opener, one 300 + `skew_s` - 1 seconds old (accept); 300 + `skew_s` old (`expired`); `skew_s` + 1 ahead (`not_yet_valid`); a seen nonce (`request_replay`); another body, another `aud` (`request_mismatch`); signed by the bundle key (`sig_key_unknown`); naming another opener (`sig_key_binding`); an unknown `op` (`field_invalid`); two signature entries (`size_exceeded`); another fleet (`wrong_fleet`) |
| checkpoint | valid with k cosignatures; k-1 (H5); `checkpoint-valid-k1-of-2-warns` and `checkpoint-valid-k2-of-4-warns` (accept, warning `quorum_below_majority`, H7); `checkpoint-valid-k2-of-3-no-warning`; `checkpoint-sequence-split-view-k1-of-2` (two heads of equal size, each cosigned by another witness: each alone accepts with the warning, the second after the first is `checkpoint_inconsistent`); origin under the placeholder or another domain than the manifest's `log_origin` (`checkpoint_origin`); origin of another log, and of another fleet (W2 for notes); size with a leading zero; an extension line; CRLF line ends; a missing final newline (`checkpoint_format`); fork at equal size (V3); smaller size after a cosigned larger one (O3); `checkpoint-valid-unknown-witness-line-ignored`; `checkpoint-invalid-duplicate-witness-counted-once` (with `k` = 2: `sig_threshold`); `checkpoint-valid-ctl-log` (against `ctl_log_vkey`); a key id that collides with the log key's under another key (`sig_invalid`); cosignature time in the future; an opener log's head against its manifest `log_vkey` (accept), the same head signed by the `ctl` log key (`sig_invalid`); J13 (V5): a bastion adapter's head against the topology's bastion `log_vkey` (valid), signed by a node's log key (`sig_invalid`), a bastion head where the topology lists no bastions (`checkpoint_origin`) |
| delegation | valid; `delegation-valid-ed25519-session-key`; `delegation-valid-p256-session-key` (with a P-256 certificate, OD-6); `delegation-invalid-p256-cert-fp-of-other-key` (`delegation_binding`); `delegation-valid-intermediate-node`; `delegation-valid-no-crossorigin`; `delegation-valid-chrome-extra-member` (a further member after `crossOrigin` [M]); each bound member changed in turn: fleet, request id, session key, principal, target, mode, issuer, window (R3); passkey not the ticket holder; `delegation-invalid-passkey-unregistered` (`holder_unregistered`); `delegation-invalid-peer-cert` (`origin_refused`); origin of the page or relay instead of the issuer (R4); `delegation-invalid-clientdata-origin-ne-manifest` (replaces the review's `...-sig-origin-ne-clientdata-origin`: the raw assertion has no second origin field); `crossOrigin` true; challenge of another payload; user verification flag clear; authenticator data of 36 bytes, and with attested credential data (`webauthn_auth_data`); another relying party hash (`webauthn_rp`); an `sshsig` entry in the delegation envelope (`sig_algorithm`); `delegation-invalid-high-s`, r = 0, s = n, a 63-byte and a 65-byte signature (`sig_invalid`, `field_invalid` for the length); a point not on the curve (`field_invalid`); the whole ECDSA edge-case set of the certificate row in the delegation's encoding; delegation on a native ticket; delegation on a node without a browser rule (`delegation_unexpected`); client data of 641 bytes |
| certificate | host certificate; plain key; RSA key; `certificate-valid-p256-browser-origin` (delegation, browser ticket, node with a browser rule); `certificate-invalid-p256-no-delegation` and `certificate-invalid-p256-node-without-browser-rule` (`cert_alg_origin`; the second also with a malformed body, which proves the type-string decision); `certificate-invalid-p256-native-ticket` (`delegation_unexpected`); `certificate-invalid-p256-peer-ca` (`origin_refused`); a P-256 CA, a P-384 certificate, an sk ECDSA certificate, a plain P-256 key (`cert_key_type`); `certificate-invalid-p256-no-delegation-bad-ca-sig` (`cert_alg_origin`, which proves step 3 precedes step 5); the ECDSA edge-case set (section 3.1, X6), each as an `auth` vector with a P-256 certificate: `s` = (n-1)/2 (accept) and (n+1)/2; the high-S twin of a valid signature; r = 0, s = 0, r = n, s = n, r = n + 1; a signature made over SHA-512 or SHA-1 of the message; a valid signature whose R.x is at or above n (accept [M]); an mpint with a superfluous leading 0x00, without a needed leading 0x00, of zero length, of 34 bytes; a byte after `s`; a byte after the blob; the format name `ecdsa-sha2-nistp384` or `ssh-ed25519` on a P-256 key (all `sig_invalid` unless marked accept); certified key as a compressed point (0x02, 0x03), a hybrid point (0x06), the point at infinity, a point not on the curve, X = p, a 64-byte and a 66-byte point, the curve identifier `nistp384` under the P-256 type (all `cert_malformed`); the Wycheproof P-256 SHA-256 set as an extra cross-check [M]; two principals; principal with `/`; `force-command`; `certificate-invalid-source-address-at-hop2` and at the first hop (`cert_critical_option`); unknown critical option; duplicate ticket extension; extensions out of order; serial 0; `certificate-invalid-serial-2pow53` (`field_invalid`); `certificate-valid-serial-2pow53-minus-1` with a deny entry that hits (`deny_listed`); lifetime over cap; `valid_after` above `valid_before`; expired plus skew; non-empty `reserved`, a 16-byte nonce, trailing bytes (`cert_malformed`); a CA key that is a certificate (`cert_key_type`); `certificate-invalid-bad-ca-sig-with-malformed-ticket` (`sig_invalid`, which proves the order of 13.1); `certificate-invalid-no-touch-required-no-up` and `certificate-invalid-verify-required-no-uv` (`sig_no_presence`); denied by CA and serial with a colliding key id that is not denied (F6); a public-key query for a denied certificate and for an expired one (both answered as for a valid one); break-glass on another node, reused, and outside the window |
| export | valid with and without `leaf_key`; the same record re-serialised with other member order and whitespace (accept: by value); a mapped member altered (Q1); wrong leaf index; checkpoint size at or below the index; ticket id in place of the hash; `export-invalid-t1-clear-sub` (`field_invalid`); a `bundle_digest` that is not the newest `state` below the index (`export_mismatch`) |
| access | valid standing and just-in-time; missing required member; pseudonym at T1 and principal at T2; `access-invalid-t1-clear-holder-fp` (`field_invalid`); `access-valid-sub-with-quote-b64`; `access-invalid-grant-label-contradicts-window` (`field_invalid`) |

### 17.5 Vector conventions (drafts 4 to 6)
The generator's readings, stated here so a second implementation needs nothing else. VQ1 to VQ30 were decided by
the operator on 2026-12-06 (`docs/decisions/2026-12-06-vector-questions.md`), VQ31 to VQ37 in a second loop the same
day:

1. Contexts. Member names: `now`, `skew_s`, `fleet`, `genesis`, and `manifests` and `topologies` as stored chains of
   payloads, oldest first (VQ8). Bundle contexts add `node`, `version` (the running binary) and `bundle_high_water`
   (VQ20). Holder contexts add `acceptances`, the envelopes in force (VQ29). Auth contexts add `bundle`, the applied
   bundle envelope (VQ31).
2. Encoding vectors. Op `verify` (there is no parse-only op, VQ3). The members of context `encoding` named `arr`,
   `b64`, `set` and `str` carry those field types; every other member is untyped (VQ1). A refusal at the schema
   step reports the offset of the first byte of the offending value, its opening quote or bracket (VQ2).
3. Signature vectors. Standalone sshsig vectors use contexts `sshsig` and `sshsig-uv`: the signed message, the
   namespace, the key list and whether the role needs user verification. The edge-case keys are in that key list on
   purpose, so that rule 1 of section 3.1 refuses them, not the key lookup (VQ5).
4. Generic vectors (section 17.4, every signed object). `flip-sig` flips every signature, since flipping one of two
   under a threshold of 2 reaches the threshold code instead (VQ11). A manifest's `wrong-fleet` names fleet b in a
   payload signed by fleet a's stored roots, the only keys its context holds (VQ12). The same root key under two
   encodings is one raw Ed25519 key written as `ssh-ed25519` and as `sk-ssh-ed25519` (VQ16). A holder's
   `wrong-fleet` names a fleet with no acceptance in force (VQ30).
5. Ops. (Draft 5: readings 39 and 40 amend this item.) A `produce` vector's output is the envelope (payload plus one `sshsig` entry), not a standalone `.sig`
   (VQ13). The bundle re-sign check runs with op `verify` and `args.prior`, the predecessor bundle; a vector cannot
   carry a maintainer signature (VQ22). Op `auth` gives `sid`, `user_sig` (the RFC 4252 publickey signature over sid,
   user name, algorithm and certificate) and `source` in `args`, and the SSH user name is the certificate's
   principal (VQ31); an `auth` vector without `user_sig` is a public-key query, accepted when 13.1 steps 1 to 4 pass
   (VQ34). The SF-18 floor sequence uses op `set_clock` with `args.synced` and the step's `now`; a later step whose
   `now` is below the floor is `clock_regress`, whatever the certificate's own window says (VQ37).
   Draft 5, reading 39: `auth` vectors carry `user` in `args`, the SSH user name exactly as sent, which the publickey
   signature covers. It is an input of its own (the leaf's `user_raw`), so a certificate with no principal or two can
   still reach step 7 of section 13.1; this replaces "the SSH user name is the certificate's principal" above.
   Reading 40: op `apply` applies a bundle envelope to the node whatever the vector's object: the node verifies it as
   a bundle load, makes it the bundle in force, and keeps the acceptances it carried in its persisted acceptance
   state (VQ36). Op `load` verifies an object of the vector's own kind.
6. Schema order (reading 38). An array of objects "sorted by" a member (topology groups by id, members by node,
   bundle rules by id) that is out of order is `field_invalid`, a schema rule; a set out of order stays
   `enc_not_canonical` (section 1.1.3).
7. Sequences. The tombstone sequence loads acceptances directly rather than a bundle per step; the high-water rule
   is the same (VQ27).
8. Every vector names the earlier verification steps it must pass. A vector whose mutation also breaks an earlier
   step tests that step, not the intended one; the red team of 2026-12-06 found nine such vectors. Every object now
   has a verifier that runs every vector, and the step audit locks where each refusal is raised
   (`spec/vector-origins.txt`): a vector whose origin moves fails the build
   even when its code is unchanged.
9. Leaf vectors (draft 6, readings 41 to 43 and 45). A leaf context holds every log of the fleet as stored so far
   (`logs`: `log` and `leaves`, in order) and the epoch key files (`key_files`: `log`, `epoch`, `file`). Op `append`
   presents the next stored leaf and checks size, schema, fleet, position and epoch; when `args.keystore` holds the
   audit key and the key file exists, also the commitments, the record and its evidence. A verifier replays the
   context's logs through the same op and fails loudly if it refuses one. Op `verify` takes `args.proof` (`index`,
   `size`, `path`, `root`, `leaf_hash`): bytes that do not hash to `leaf_hash` are `leaf_hash_mismatch`, a path that
   does not reach `root` is `inclusion_invalid`. A break of section 10 in a stored leaf or an opened record
   (encoding, schema, `typ`, a record kind in the wrong log) is `leaf_invalid`; caps stay `size_exceeded` and a leaf
   of another fleet `wrong_fleet`. A leaf's `epoch` must be the log's current epoch, and an epoch leaf's `epoch` must
   exceed every earlier one (this completes the table of section 10.4). A leaf `produce` vector carries `epoch_key`,
   `salt`, `log`, `idx`, `epoch` and `fleet` in `args` and the record as input; its output is the exact stored leaf.
10. Checkpoint vectors (reading 44). The duplicate-witness vector is refused, so its name has class `invalid`. A
   checkpoint sequence keeps the last accepted head per log; a step with a larger size carries the consistency proof
   as `args.proof` (array of base64 hashes); a refused step reports no warnings.
11. Evidence checked again (readings 46 and 47). An `auth_ok` leaf is checked again (V2) at the record's `t` against
   the bundle in force that its log's latest clear `state` names, on a copy of the node state without replay or
   session state; its leaf contexts carry the ticket context members (`manifests`, `topologies`, `node`, `bundle`)
   beside `logs` and `key_files`. A `state`'s `bundle_digest` is the digest of the bundle payload (the signed bytes),
   like the genesis digest. The auditor bundle's own checks use the default skew of 60 seconds.
12. Read receipts (readings 48 and 49). Op `read` is the controller's check of section 10.6. Its context names the
   reader holders (`readers`, loaded as kept objects, so a holder past `not_after` is present but not in force), the
   open requests (`offers`, the request members as the receipt names them) and the request ids already receipted
   (`receipted`); an accepted step receipts its id. Op `check_receipts` takes the held receipt as input and in `args`
   `checkpoint` (a cosigned `ctl` note) and `logged` (the handed leaves: `leaf`, `key`, `index`, `path`). The held
   receipt is first checked as the controller would have at its own `time`, with itself as the request; a handed leaf
   whose path does not reach the checkpoint refuses the check. Leaf contexts with `readers` check `evidence_read`
   leaves against them.
13. Readings are numbered in the order the generator states them, append only (`spec/vectors/COVERAGE.md`); the
   numbers this section cites do not move.

### 17.6 Verifier report (SQ5)
What a verifier of the auditor bundle reports besides the verdict, so the browser page and the CLI say the same
thing (decision SQ5, `docs/decisions/2026-12-06-operator-and-auditor-screens.md`). The verdict and its reason code
are as in section 10.7 and are what the vectors judge; this section adds no reason code and no vector.

- Step names, by the step number of section 10.7: 1 `files`, 2 `genesis and chains`, 3 `checkpoints`, 4 `records`,
  5 `leaf keys`, 6 `release`. Each step runs over every log before the next step begins (steps 3 and 4 are per log),
  so two faults in different logs give the same first failure in every implementation.
- Progress: while a step runs, the verifier may report the step, the log it is working on (steps 3 and 4) and a
  count of what it has done, in `files` (step 1), `objects` (step 2), `logs` (step 3) or `records` (step 4), with
  the total when known. When a step's checks have all passed it reports the step as passed. Steps 4 and 5 run in one
  pass over the leaves and are reported as passed together, after the last leaf.
- Location of a refusal: the step whose check failed, and, when known, the file (a path in the bundle; a directory
  path such as `logs/node-1/leaves` when the fault is the set of files, `release/` for any fault in step 6), the log,
  and the record index. A refusal raised while appending a leaf whose disclosed key does not match its `kc`, or by
  an `auth_ok` key disclosed before its certificate expired, is located at step 5; every other refusal of op append
  at step 4. The CLI prints the location on the line after `refused: <code>`:
  `step 2 of 6 (genesis and chains), file manifests/0001.json`; with a log and a record:
  `..., log node-1, record 1`.
- Held receipts (`check_receipts`, Q16): an accepted receipt is reported as `logged` (a verified `evidence_read`
  carries exactly its bytes) or `pending` (not logged, younger than `checkpoint_interval_s` + skew), with the time
  from which, still not logged, it is `receipt_unlogged`. Both are accept; only the report differs.
- A location never shows bundle content: paths, log names and indexes only, all of which are T0.

## 18. Holder registry

Purpose: state, outside the issuer's power, which key belongs to which person (SF-2). In draft 1 the ticket bound a
holder key, but the approvers learned that key from the request pipeline, which the issuer side runs; a compromised
issuer could ask for a ticket on its own key under a real person's name, and so mint paths after all. Now a key
counts as a holder only when an enrolment quorum signed it, in a ceremony where the person proves possession in
front of the enrolling people. Approver tooling shows who enrolled a key and when, not a bare fingerprint.
Namespace: `jumpcheck-holder-v1`. Signed by: `k` keys of the manifest role `enrolment` (never an issuer CA, never
the bundle key). Carried as envelopes in the policy's `holders`. Cases: new (section 23).

| Field | Type | Req | Crit | Limits |
|---|---|---|---|---|
| `v`, `typ`, `fleet`, `crit` | common | yes | C | `fleet` = the person's home fleet |
| `principal` | principal | yes | C | in home naming, never federated |
| `key_fp` | fp | yes | C | the holder key |
| `kind` | enum | yes | C | `native` (an SSH key the issuer certifies), `passkey` (a WebAuthn credential, reserved), `reader` (a key that signs read receipts, section 10.6, OD-3; `ssh-ed25519` or `sk-ssh-ed25519`) |
| `rp` | host name | if `kind` is `passkey` | C | the relying party id the credential belongs to |
| `serial` | serial | yes | - | per (`fleet`, `principal`), for the enrolment tooling and the record; nodes keep no holder high-water |
| `enrolled`, `not_after` | time | yes | C | window at most 400 days; re-enrolment is a new object |

`fleet` names the person's home fleet: a peer's holder carries the peer's fleet id and is verified with the
`peer_enrolment` of an acceptance in force; a holder whose `fleet` is neither this fleet nor a peer with an acceptance
in force is `wrong_fleet` (step 8, VQ30). An enrolment sk signature needs user verification unless the manifest sets
`enrolment.uv` false (section 4.1, VQ28).

Refusals, beyond section 1.4, in this order: `lifetime_exceeded` (window); `sig_threshold` (fewer than `k` distinct
keys of the enrolment role of `fleet`: the manifest's for the local fleet, the acceptance's `peer_enrolment` for a
peer); for a peer, a principal that the acceptance does not list (`peer_principal_unmapped`). A holder object that
fails makes the bundle fail as a whole. A holder outside its window when the bundle loads is kept but not in force:
a ticket on it gets `holder_unregistered`.

How it is used:
- Section 6.1 step 7 and section 12.3 step 3 require a holder in force for (home fleet, principal, key, kind).
- The compiler puts into each node's policy the holders of the principals that policy names, for peers too: fleet B
  carries fleet A's holder objects, verified against the `peer_enrolment` keys that B's federation key pinned.
- Revocation: the compiler drops the holder and adds a `key` deny entry. Residual: until `not_after`, a compromised
  bundle key could put a dropped holder back. That alone opens nothing (an attacker also needs the key, a
  certificate and a fresh approval on that key), and the deny entry would have to be removed too; a
  quorum-signed revocation with a per-principal high-water is deferred (section 20).
- Enrolment keys are sk keys with an `ssh:` application; `enrolment.k` of 2 is the intended default (OD-1).
- Readers (OD-3): a holder of kind `reader` registers the key with which a person signs read receipts. The person
  may be an outside auditor with no rule in any policy. A reader key never authenticates at a node (step 7 of
  section 6.1 demands `native`), the enrolment tooling refuses to register one key under two kinds, and the compiler
  puts no reader holder into a node policy: the controller holds them, and the auditor bundle carries those of the
  readers its `evidence_read` leaves name.

## 19. Decisions after review

The review's answers to draft 1's 14 open questions, and what this file does with each. "Adopted" means the text
above implements it. The operator decisions of 2026-12-06 (section 0) changed rows 3, 4, 5, 7 and 9 and the choice
for SF-16; the change is stated in the row.

| # | Question | Review's answer | This file |
|---|---|---|---|
| 1 | Encoding | keep JCS-S; add an ABNF, a single-pass algorithm, b64 for external strings, decoded caps | adopted: 1.1.1 to 1.1.3, `user_raw`, `iss`, `sub`, `account` |
| 2 | `ssh-keygen` and WebAuthn SSHSIG | test now, depend on nothing; store the raw WebAuthn triple as signature type `webauthn`, challenge stays the SSHSIG blob | adopted: 12.1. One addition: the ECDSA signature is stored as fixed r || s with low-S, converted by the issuer, so no DER reaches the node. The `ssh-keygen` tests are follow-ups (section 22) |
| 3 | Delegation holder | not enough; passkeys and native keys need a registry signed outside the issuer | adopted: section 18. Chosen form: a manifest role `enrolment` (not an ad hoc approver quorum), holders carried in the bundle (not a separate delivery), because both reuse machinery that exists. Confirmed by OD-1; OD-3 adds the kind `reader` |
| 4 | P-256 | only as the passkey signature inside the delegation; Ed25519 session keys; drop the ECDSA certificate type | adopted in draft 2. Changed by OD-6: the P-256 certificate type returns for browser-origin sessions only, behind a marker the node checks, with normative ECDSA rules and edge vectors (3, 3.1, 13). The operator chose wider browser reach over a single algorithm on the authentication path |
| 5 | Time reset | sound; add `max_issued`; say a reset only lowers F; separate role, hardware, offline, second person where there is one | adopted: 9, with `k` 1 or 2. Changed by OD-10: the role may hold software Ed25519 keys as well as sk keys, offline by policy; the review's "hardware" is not kept, and the residual is stated in section 9 |
| 6 | Leaf confidentiality | commitment sound; add salt and context to the key derivation; wrap out of the hashed leaf or per-epoch recipients; AAD as exact byte substitution | adopted: 10.1. Between the two erasure options draft 2 takes the commitment in the leaf with a deletable key file: no root ceremony per epoch. A new epoch per start is added as well |
| 7 | `ctl` log | acceptable as a witnessed operator statement, labelled; approvals self-proving; pin the key | adopted: 10, 10.3 (`approval` carries payload and signature), 4.1 (`ctl_log_vkey`). OD-3 goes further: a read above T0 carries the reader's signed receipt (10.6), so logged reads are self-proving too; completeness and denials stay operator-vouched |
| 8 | Membership | move groups and addresses to a `topology` object under a role below the root | adopted: 4.2. Confirmed by OD-8 |
| 9 | Names | an owned domain for extensions; checkpoint origin `<domain>/jumpcheck/<fleet>/<log>`; fix both with the fleet id change | split by OD-7. Extension names: an owned domain, `EXTDOM` until it is registered after the name check (12.2, 13). Checkpoint origin: not under the project's domain but per fleet, `<log_origin>/<log>` with `log_origin` = `<fleet's host name>/jumpcheck/<fleet>` pinned in the manifest (4.1, 11) |
| 10 | Freshness without snapshot | mix-and-match across nodes is possible and matters for revocation; accept the bound, publish serials, offer `stale: refuse`, correct the threat model | adopted: 5 (`on_stale`), 10.1 (`state`). One disagreement in detail: serials are published as clear leaf members, not as checkpoint extension lines, because v1 checkpoints carry no extension lines. Witnesses see them only if they fetch leaves. The threat model text is a follow-up |
| 11 | Splicing | no splice through `prev`, but one first segment can anchor several second ones; add a route commitment; exit addresses from policy | adopted: 6 (`route`, `exit` rule) |
| 12 | `view_enforced: client` | honest if labelled everywhere; require control-strength approval; do not refuse | adopted: 5 (`approvals.k` at least 2), the member is now critical |
| 13 | KeyClerk proofs | not opaque: restate the checked fields, commit the profile and vectors | adopted: 6.4; the profile document is a follow-up, and this section cannot freeze without it |
| 14 | Standing access | long-lived ticket is fine; derive the label; count renewals; cap at the bundle cadence; report approvals per standing grant | adopted: 15 (`grant` derived, `threshold_s`), 4.1 (`standing_after_s`). The cap is the existing ceiling of `ticket_ttl_max_s` (30 days, the longest bundle window); a tighter per-fleet value is a policy choice, not a format |

Choices between the review's alternatives (always the smaller, safer one for v1):

| Item | Alternatives | Chosen | Why |
|---|---|---|---|
| 3 (SF-4) | full multi-fleet rules with a federation-signed egress acceptance, or two fleets per ticket | two fleets; an `exit` rule in the fleet's own bundle pins the peer's entry addresses; rules at every position | no new signed object; the bundle already is the authority for every address a node dials; the ticket no longer carries addresses at all |
| 4 (SF-7) | parse foreign segments under a stated exception, with fixed codes | never parse them: hash only | removes the exception instead of bounding it; cross-segment equality moves to approver tooling and `jumpcheck-verify` |
| 5 (SF-6) | accept or refuse high-S | refuse | one encoding per signature |
| 8 (SF-5) | commitment in the leaf with the wrap outside the tree, or per-epoch recipient keys | commitment and key file | erasure is deleting a file, not a key lifecycle in the manifest |
| 8 (SF-15) | nonce stays `idx`, or comes from the HKDF output | stays `idx` | the salt already makes the key unique; third-party code stays simple |
| 10 (SF-12) | cap certificate serials, or decimal strings everywhere | cap at 2^53-1 | no second number form |
| 11 (SF-13) | relying party data in `peer_cas`, or no browser origin for peers | no browser origin for peers | browser federation is unreviewed |
| 12 (SF-16) | witness majority, or a documented gossip requirement | draft 2: majority. OD-12: neither; `k` is the operator's choice, and `k` <= n/2 is labelled and warned (`quorum_below_majority`) | a fleet with two witnesses stays usable with one down; the split-view risk is made visible instead of excluded |
| 17 (SF-17) | clear leaves or checkpoint extension lines | clear leaf member `state` | keeps the checkpoint format minimal |
| SF-25 | refuse `source-address`, or define it per position | refuse | a critical option must mean one thing |
| SF-36 | use `peer_roots` or drop it | drop; `peer_genesis` pins the peer instead | no unused member |

## 20. Deferred findings

All 37 findings were considered. The 18 must-change items were applied in draft 2. The operator decisions then
reversed two of them in part: SF-16 (witness majority) is now a labelled and warned residual (OD-12), and SF-14
(P-256 only after authentication) no longer holds on nodes with a browser rule (OD-6). Of the remaining Medium and
Low findings,
these are applied because they were cheap: SF-17, SF-18, SF-19, SF-25, SF-28, SF-29, SF-31, SF-32, SF-33, SF-34,
SF-35, SF-36 (drop and delivery rule), SF-37. Deferred, in whole or in part:

| Finding | What is deferred | Reason |
|---|---|---|
| SF-27 (second half) | a role flag that demands signatures of every scheme during a migration | v1 has one scheme, so the rule could not be tested; it belongs to the first namespace with a second scheme. The `min_v` half is fixed (`min_ns`) |
| SF-26 | wording of the residual in ADR-0016 | stated in 12.3; the ADR is outside this file (section 22) |
| SF-30 (bundle, acceptance) | deriving byte caps from worst-case array maxima | done for ticket, delegation and certificate (1.6); for the bundle and the acceptance the array caps were lowered and the byte cap decides. An exact worst-case table waits for measured rule sizes from the compiler |
| SF-17 (witness side) | bundle serials visible to witnesses without fetching leaves | would need checkpoint extension lines; see section 19 answer 10 |
| SF-4 (attack 3) | three-fleet paths | removed from v1 instead of specified |
| SF-13 (b) | browser origin for federated users | removed from v1 instead of specified |
| SF-24 (c), partly | cross-checking the WebAuthn and KeyClerk vectors with a second implementation | no stock tool verifies either; the delegation vectors are cross-checked by the two variants only, the KeyClerk vectors come from KeyClerk itself |
| own, from SF-2 | a quorum-signed holder revocation with a per-principal high-water | node state per principal; the residual needs three other compromises (section 18) |
| own, from SF-18 | how often the raised floor is persisted on boards with little write endurance | a measurement (L8), not a format |
| own, from OD-7 | an X.509-certified manifest root: an enterprise CA that certifies a fleet's root keys | a seam for enterprises with their own PKI, never a dependency; v1 trust is the pinned genesis pair and nothing else (section 4.3) |
| own, from OD-7 | moving a fleet's `log_origin` to another domain | witnesses and stored checkpoints are keyed by origin; v1 fixes it at genesis |
| own, from OD-3 | a controller-signed offer, so that a held receipt alone proves an omitted read to a third party | in custody `opener` the opener's answer statement and its log close this (section 10.6, ADR-0019); for custody `single_party` and `ctl`-only reads it needs a new online role key, and v1 relies on the answer material |
| own, from OD-3 | a receipt per batch for push exports | a syslog or OTLP sink cannot sign; v1 has the standing receipt of the person who configured the export |
| own, from OD-12 | detection of a split view below a majority quorum (witness gossip, or a second checkpoint source) | the operator chose a visible residual; a later version can add gossip without a format change |
| own, from OD-10 | proof that a software `timereset` key is offline | a format cannot attest where a key is stored; detection covers the key store and the key slots only (section 9) |

## 21. Changes to JCS-S since draft 1

For the implementation in `formats/`, which was started against draft 1. The table of 1.1 is unchanged: every
accepted text of draft 1 is accepted now. The changes fix verdicts that draft 1 left open.

| # | Change | Kind |
|---|---|---|
| J1 | ABNF added (1.1.1). The top level must be an object; empty object, array and string are valid at the parse level | clarification |
| J2 | First offending byte wins, single pass; the byte offset is reported and compared in `encoding` vectors (1.1.2, 17.3) | new requirement |
| J3 | Whitespace between tokens (SP, TAB, CR, LF), also after the final `}`: `enc_not_canonical`. Any other byte outside 0x20-0x7E, and any control byte inside a string: `enc_invalid` | clarification |
| J4 | Member names: grammar, then count (65th: `size_exceeded`), then duplicate against every earlier name (`enc_duplicate_key`), then order (`enc_not_canonical`). A bad name (upper case, leading digit, hyphen, empty, over 32) is `enc_invalid` | clarification |
| J5 | Numbers: leading zero, fraction, exponent and a leading `-` are `enc_not_canonical`; `+` is `enc_invalid`; a value above 2^53-1, however long, is `field_invalid` (the one `field_*` code the parser itself emits) | clarification; draft 1 gave no code for the range |
| J6 | Depth: the top-level object is level 1; six levels accepted; the seventh open container is `enc_too_deep` | clarification |
| J7 | A `\` in a string or name is `enc_not_canonical` whatever follows; `null` and any byte that starts no value are `enc_invalid` | clarification |
| J8 | base64 is checked at the schema step, per field (1.1.3): alphabet (base64url included), whitespace, padding in the middle or too much padding are `enc_invalid`; unpadded text or stray bits are `enc_not_canonical` | moved, with codes |
| J9 | Caps: every `b64` member states a cap in decoded bytes; the 128-character default is for strings only; an array without a stated cap holds at most 1024 elements | new defaults |
| J10 | A set that is unsorted or repeats an element is `enc_not_canonical` (schema step); `crit` keeps `crit_invalid` | clarification |

SSHSIG handling, same purpose:

| # | Change |
|---|---|
| S1 | Hash `sha512` only; `sha256` is `sig_algorithm` |
| S2 | Per entry, in this order: framing (`enc_invalid`: magic, version other than 1, non-empty reserved, trailing bytes, malformed public key), algorithm (`sig_algorithm`: key type not allowed, signature format other than the key type, hash), namespace (`sig_namespace`), key in the union key set (`sig_key_unknown`), sk flags (`sig_no_presence`), math (`sig_invalid`) |
| S3 | Envelope verdict by classification (1.2): entries that are not valid are ignored when another is valid; the furthest class decides otherwise; one key counts once |
| S4 | Step 3 uses the union key set of the namespace; role bindings and thresholds moved to step 11 (`sig_key_binding`, `sig_threshold`) |
| S5 | Ed25519 strictness (3.1): canonical A and R, small-order A refused, S below L, cofactorless equation; checked in front of the library where the library is laxer |
| S6 | sk keys in approver, enrolment and time-reset slots need an application starting with `ssh:` |
| S7 | Armor only for standalone `.sig` files, read strictly: LF only, exact header and footer, non-empty lines of at most 76 characters |
| S8 | Envelope: `sig` cap 512 bytes (was 1024), `proof` cap 2048 (was 4096), new entry type `webauthn` (delegation only); a ticket segment envelope holds at most 8 entries |

Draft 3 changes nothing in JCS-S: sections 1.1 to 1.1.3 are as in draft 2, and no J row is added. In SSHSIG
handling there is one addition:

| # | Change |
|---|---|
| S9 | Draft 3: new namespace `jumpcheck-read-receipt-v1` (one `sshsig` entry per envelope); the `ssh:` application rule of S6 also covers reader keys, checked on the key in the signature blob (class `algorithm`), because a reader key is in state only as a fingerprint |

The ECDSA rules of section 3.1 concern certificates and the delegation, not SSHSIG; the `warnings` member of a
verdict line (17.3) concerns the verdict file, not JCS-S.

## 22. Follow-ups outside this file

Draft 3 edits this file and, for the decided items only: `docs/acceptance-criteria.md` and `data/cases.toml` (X3,
M8, and the new cases Q16, X6, H7, S8), the phase gates, the residuals of OD-3, OD-10 and
OD-12 in the threat model, and `formats/reason/reason.go`. Still needed before the freeze:

1. The decisions OD-1 to OD-12 are taken (section 0); each still needs its ADR or amendment: ADR-0005 for holders,
   exit rules and the two-fleet limit; ADR-0006 and ADR-0009 for the epoch key file; ADR-0006 and ADR-0015 for read
   receipts and the reader kind; ADR-0010 and ADR-0013 for the topology, the per-fleet log origin and the
   operator-chosen quorum; ADR-0016 for the raw assertion, the session key algorithms (Ed25519, P-256 fallback) and
   the SF-26 residual.
2. The threat model: replace "signed snapshot, witnessed bundle serials" by the per-node freshness bound
   (section 5); add the issuer-holder attack and the registry; add the `sid` invariants. The residuals of OD-3,
   OD-10 and OD-12 are in.
3. `spec/keyclerk-proof-profile.md` with KeyClerk-generated vectors (6.4).
4. Tests that turn [M] into facts: `ssh-keygen -Y verify` with `sk-ssh-ed25519` signatures; the WebAuthn client
   data forms of current browsers; C2SP handling of unknown signature lines; the Ed25519 and the ECDSA behaviour
   of both libraries on the edge-case sets (high-S, mpint forms, R.x at or above n); the form of WebCrypto ECDSA
   output in current browsers; a stock OpenSSH client with a P-256 certificate against the node; a 16 KiB
   certificate through a stock OpenSSH client and agent.
5. Register `EXTDOM` after the name check; the freeze waits for it. Nothing else waits: the checkpoint origin no
   longer uses it.
6. `docs/acceptance-criteria.md`, `data/cases.toml` and the phase gates: the rows of section 23 that are not marked applied.
7. The node specification where it describes the manifest's groups, the bundle layout and the certificate key types.
8. The reader enrolment ceremony, the receipt flow in the controller API and `jumpcheck-verify receipts`; the
   layout of the auditor bundle, with its quorum statement.

## 23. Implied acceptance-criteria changes (partly applied in draft 3)

Listed for the operator. "Amend" keeps the id and changes the wording; "new" needs an id, a phase and a gate line.
Draft 3 applied the rows marked "applied" to `docs/acceptance-criteria.md`, `data/cases.toml` and the phase
gates; every other row is still only listed.

| Case | Change |
|---|---|
| X3 | applied: Ed25519 everywhere except browser-origin session certificates, which may be P-256 (OD-6). Every other type is rejected on the type string before parsing; on a node without a browser rule the P-256 certificate type is rejected the same way |
| M8 | applied: Ed25519 everywhere except browser-origin session certificates, which may be P-256 (OD-6); P-256 otherwise only as the WebAuthn signature inside a delegation (reserved) |
| W1 | amend: vectors include sequence and producer vectors; verdict files compare reason codes and, for encoding, offsets; the independent cross-check passes |
| W2 | amend: also a checkpoint of one log or fleet offered for another, and a KeyClerk proof made for another purpose |
| Z2 | amend: deny is by CA fingerprint and serial or by key fingerprint, never by key id (matches F6); a deny entry is enforced past its `until` |
| S2 | amend: the floor is also raised from an authenticated, synchronised clock, capped at the bundle's `not_after`; add the rollback case of SF-18 (a certificate that expired after the last bundle's `issued` stays expired) |
| S3 | amend: "timestamp expiry" becomes `warn_after`; add the `on_stale: refuse` variant (`bundle_stale`) |
| S6 | amend: the reset names `max_issued`; a follow-up bundle issued outside the bounds is refused; the reset key is an sk or a software Ed25519 key, offline by policy (OD-10) |
| F3 | amend: withdrawal is a federation-signed tombstone; leaving the acceptance out only suspends; re-embedding an older serial after a tombstone is refused |
| F4 | amend: the member is `entry_nodes` |
| F5 | amend: the peer CA must belong to the acceptance whose `peer` is the ticket's `home` |
| T2 | amend: also refused when the holder key is not registered for that principal (`holder_unregistered`) |
| T7 | amend: also at a fleet exit: the node dials only the peer entry addresses its own `exit` rule pins |
| J5 | amend: add a proof for another purpose and a proof whose subject is the principal |
| H2, T5 | amend: membership and egress addresses come from the topology object, not the manifest |
| H5 | amend: `k` and n come from the manifest and `k` is the operator's choice (OD-12); with one witness of n down, checkpoints still reach `k` whenever `k` < n. A quorum at or below half passes H5 with the warning of H7; no minimum number of witnesses follows from the format |
| V2 | amend: the user name is raw bytes; the host signature over the session id is checked; a repeated session id fails |
| D1 | amend: erasure is deleting the epoch key file; proofs stay valid; state what erasure does not cover |
| L5 | amend: epoch keys are wrapped to the audit key outside the tree; leaves carry commitments only |
| Q1 | amend: the export extension is compared by value; `bundle_digest` is checked against the log's `state` |
| Q4 | amend: T1 pseudonymises subject, holder fingerprint and ticket hash too; T1 is pseudonymous, not anonymous |
| Q5 | amend: the evidence leaf of a read carries the reader's signed receipt (Q16) |
| Q6 | amend: `grant` is derived from the window and `standing_after_s`; a contradicting record is refused |
| I3 | amend: an identity mapping that is not injective is refused |
| M2 | amend: the refused address classes of section 2 (loopback, unspecified, multicast, broadcast, documentation, IPv4-compatible) and the canonical-form rule |
| new, fleet identity | a genesis manifest with an extra or exchanged root key, or another `k`, is refused; enrolment and `jumpcheck-verify` require the genesis digest |
| new, holder registry (3 cases) | a correctly approved ticket on an unregistered key is refused; a key registered for another principal is refused; a holder object signed by the issuer, by approvers or by fewer than `k` enrolment keys is refused |
| new, issuer compromise | with the issuer CA and the request pipeline compromised, no path opens without an enrolment quorum or `k` approvers (restates the ADR-0005 claim as a test) |
| new, rule at every position | a ticket through a group with no `hop` rule for the principal is refused; a fleet exit without an `exit` rule is refused |
| new, two fleets | a ticket with three segments is refused |
| new, topology | a topology signed by the bundle key or by fewer than `k` topology keys is refused; rollback is refused |
| new, signature set | an object with enough valid signatures is accepted whatever other signatures are attached; one key never counts twice |
| new, strict signatures | both variants give the stated verdict on the Ed25519 and ECDSA edge-case sets (the ECDSA set is part of X6) |
| new, session id | the monitor never accepts a session id it did not compute or has seen before; `jumpcheck-verify` refuses a repeated one; auditor bundles hold no leaf key of an `auth_ok` whose certificate is still valid |
| new, policy bytes | the node refuses a bundle whose `policy_hash` is not the hash of its policy bytes (C3 moves from the off-node verifier to every node) |
| new, no oracle | the client sees the same failure for a denied, expired, unticketed and unknown-approver refusal; a public-key query answers the same for a denied and a valid certificate |
| new, serial range | a certificate serial above 2^53-1 is refused |
| new, leaf encryption | a second write at one index never reuses key and nonce (snapshot rollback and crash-retry); the known-answer vector passes in both variants |
| new, witness counting | unknown cosignature lines are ignored; one witness counts once (the strict-majority refusal of draft 2 is removed, OD-12) |
| H7 (new, applied) | a manifest and a checkpoint with a witness quorum `k` <= n/2 are accepted, `jumpcheck-verify` reports the warning `quorum_below_majority`, and the auditor bundle states `k`, n and that a split view is possible (OD-12) |
| Q16 (new, applied) | a read above T0 is answered only after the reader's signed receipt is a leaf in the `ctl` log; a receipt by an unenrolled key, for another request or with another scope is refused; `jumpcheck-verify` reports a held receipt that the log lacks (OD-3) |
| X6 (new, applied) | a P-256 certificate without browser origin (no delegation, or a node without a browser rule) is refused before any ECDSA math; both variants give the stated verdict on the ECDSA edge-case set (OD-6) |
| S8 (new, applied) | a manifest whose `timereset` role holds a bundle key or the `ctl` log key is refused; the controller and the signer refuse to start while their key store holds a `timereset` private key (OD-10) |
| new, approval evidence | an `approval` leaf verifies from its own payload and signature, without trusting the `ctl` log |
| R cases (proposed, ADR-0016) | R3, R4: the delegation is a raw WebAuthn assertion; R5: browser origin is local-fleet only and needs a registered passkey; add: a node without a browser rule refuses any delegation and any P-256 certificate; add: a P-256 session certificate passes only with a delegation that binds its key |

## 24. Changes since draft 2

Every change follows an operator decision of 2026-12-06 (section 0). Wording only for the confirmed ones.

| # | OD | Change | Where |
|---|---|---|---|
| D1 | all | section 0 is the list of decisions with their outcomes; "needed" and "flagged" wording is gone | 0, 19, 22 |
| D2 | OD-1, 2, 4, 5, 8, 9, 11 | confirmed as drafted: no format change | |
| D3 | OD-3 | new signed object `jumpcheck-read-receipt-v1`: the reader's signed statement of one read (request id, reader, tier, surface, query and answer digests, scope, reason, nonce, time), written into the `evidence_read` leaf and kept by the reader; order of a read fixed (offer, receipt, leaf, answer); standing receipt for push exports | 10.6, 1.4, 1.6 |
| D4 | OD-3 | `evidence_read` gains `request_id`, `principal`, `receipt`; `export` gains `config_request`; verifier refusals for a missing, failing or contradicted receipt | 10.3, 10.4 |
| D5 | OD-3 | holder registry kind `reader`; reader holders stay at the controller and travel in the auditor bundle, not in node policies; `ssh:` rule for sk reader keys | 18, 3.1 |
| D6 | OD-3 | `jumpcheck-verify receipts` checks a reader's receipt set against the `ctl` log; what a receipt proves and does not prove is stated | 10.6 |
| D7 | OD-3 | codes `receipt_missing`, `receipt_mismatch`, `receipt_replay`, `receipt_unlogged`; caps 4096 and 8192; vector object `receipt`, op `check_receipts`, args `held` and `offer` | 16, 1.6, 17 |
| D8 | OD-6 | certificate type `ecdsa-sha2-nistp256-cert-v01@openssh.com` allowed for browser origin only; marker: a browser rule on the node, the delegation extension, and the delegation binding of the key; CA stays Ed25519; `alg` in `auth_ok` has three values | 3, 12, 13, 10.3 |
| D9 | OD-6 | normative ECDSA rules: curve and curve identifier, uncompressed point only, point validation, r and s range, low-S, one fixed encoding per place (64 fixed bytes; minimal mpints), SHA-256 only, the equation, codes | 3.1 |
| D10 | OD-6 | code `cert_alg_origin`; check order 13.1 steps 2, 3 and 6; a certified key that fails its key rule is `cert_malformed`; ECDSA edge-case vectors in both encodings; P-256 test keys with RFC 6979 | 13.1, 16, 17 |
| D11 | OD-7 | `EXTDOM` is the extension namespace only; new manifest member `log_origin` (`<host name>/jumpcheck/<fleet id>`, fixed at genesis); origin line = `log_origin` + `/` + log id; vkey names must match; a changed `log_origin` is `manifest_chain` | 4.1, 4.2, 11, 12.2 |
| D12 | OD-7 | note: trust is per fleet; HSM or KMS held keys; X.509-certified manifest root deferred as a seam | 4.3, 20 |
| D13 | OD-10 | `timereset` keys may be `ssh-ed25519` or sk; `k` 1 or 2 as before; controller-held keys refused where detectable (slot rule by raw key, key store check, code `timereset_key_online`, vector arg `keystore`); residual stated | 4.1, 9, 16, 17 |
| D14 | OD-10 | clarification: key slots are compared by the raw 32-byte Ed25519 public key, so an SSH key and a vkey of one key collide | 4.1 |
| D15 | OD-12 | witness `k` is 1 to n; the strict-majority refusal and its vector are removed; warning class `quorum_below_majority`; quorum label and the split-view statement in the auditor bundle; `k` and n are not written into the signed note | 4.1, 11, 16.1 |
| D16 | OD-12 | registry gains warning classes; verdict lines gain the set `warnings` | 16.1, 17.3 |
| D17 | all | sections 19, 20, 22 and 23 follow; X3 and M8 amended and Q16, X6, H7, S8 added in the case files; JCS-S unchanged (section 21, S9 for SSHSIG) | 19 to 23 |

Open points that draft 3 had to settle and the operator may want to see: the receipt covers the answer digest
(commit, then release); push exports get a standing receipt instead of one per batch; a held receipt alone is not
third-party proof (section 10.6); `k` and n are labelled beside checkpoints, not inside the signed note (section
11); `log_origin` cannot change after genesis.

## 25. Changes since draft 3

Each row is a reading the vectors had to make (VQ, `docs/decisions/2026-12-06-vector-questions.md`) or an ambiguity
an internal review of 2026-12-06 found. None changes a verdict the
committed vectors give; they put those verdicts in the spec.

| # | Source | Change | Where |
|---|---|---|---|
| E1 | VQ4, red team L9 | a leading whitespace byte is `enc_not_canonical` at 0; the start-of-text row excludes whitespace | 1.1.2 |
| E2 | red team L1 | armor: every line ends with one LF including the footer; a CR anywhere or a missing final LF is `enc_invalid`; decoded cap 512 | 1.2 |
| E3 | VQ6 | armor and binary blob are told apart by the first five bytes | 1.2 |
| E4 | red team L3 | a key type the verifier does not know is class `algorithm`, not `malformed` | 1.2 |
| E5 | VQ9, VQ10 | fixed-length `b64` members have that length as cap; a vkey is at most 512 characters; caps are schema checks only | 1.6 |
| E6 | VQ7 | a key from a signature blob that breaks rule 1 is class `bad` | 3.1 |
| E7 | VQ18, VQ19, VQ33 | the documentation ranges listed; embedded dotted quad canonical only when IPv4-mapped; addresses compared as canonical literals | 2 |
| E8 | VQ28 | roles carry optional `uv`; `enrolment` defaults to true | 4.1, 18 |
| E9 | VQ15 | `serial_rollback` is strictly below the high-water for manifest, topology and acceptance; equal with other bytes is `serial_conflict` | 4.1, 16 |
| E10 | VQ14 | a rotation signed by new roots alone is `sig_key_unknown`; 17.4 row corrected and `rotation-new-plus-one-old` added | 4.1, 17.4 |
| E11 | VQ17 | a topology or manifest window over 400 days is `lifetime_exceeded` | 4.2, 16 |
| E12 | VQ21, VQ23 | a `fleet` member in the policy is `field_invalid`; a listen address missing from the wrapper node's topology member is `field_invalid` | 5 |
| E13 | VQ36 | a peer CA known only from persisted acceptance state is `acceptance_missing` | 6.1 |
| E14 | VQ24 | a template is `id`, `path` (group ids), `to` (object); the template check is part of counting approvals, after the rule step | 6.3, 7 |
| E15 | VQ25, VQ26 | acceptance `peer` equal to `fleet` is `field_invalid`; a bad `peer_egress` is `target_invalid` | 7 |
| E16 | VQ35 (operator) | break-glass certificates are signed by a manifest issuer CA and marked by the extension; the manifest `break_glass` role is dropped; a peer CA's break-glass certificate is `break_glass_scope`. The issuer can therefore mint emergency access, bounded by the bundle's `break_glass` rules, `max_after_s`, one node and a single-use nonce | 4.1, 13, 16 |
| E17 | red team | certificate validity: `field_invalid` (inverted, forever) before `lifetime_exceeded` | 13 |
| E18 | VQ32 | `@EXTDOM` is spelled literally in vectors until the domain is registered | 13 |
| E19 | VQ30 | holder `fleet` is the home fleet; a fleet with no acceptance in force is `wrong_fleet` | 18 |
| E20 | VQ1-3, 5, 8, 11-13, 16, 20, 22, 27, 29-31, 34, 37 | vector conventions | 17.5 |

## 26. Changes since draft 4

| # | Source | Change | Where |
|---|---|---|---|
| F1 | reading 38 | an out-of-order array of objects with a stated sort member is `field_invalid` | 17.5 |
| F2 | reading 39 | `auth` vectors carry `user`; the user name is its own input | 17.5 |
| F3 | reading 40 | op `apply` applies a bundle; op `load` verifies the vector's own kind | 17.5 |
| F4 | AQ1 | change reference identifier; optional signed `reason_ref` in the segment and in a deny leaf | 2, 6, 10.3 |
| F5 | AQ2 | KeyClerk's `shown` set adds scope and holder; a proof lacking one does not count | 6.4 |
| F6 | AQ3 | one deny closes the request; enforced by the approval service and tooling, visible through `ticket_after_deny` | 6.5, 10.3 |
| F7 | leaf generator | the `open_ok` member `kind` collided with the record's common `kind`; renamed `rule_kind` | 10.3 |

AQ4 (genesis pin at onboarding), AQ5 (WebAuthn approvers after v1) and AQ6 (minimal notifications) are product
behaviour, recorded in ADR-0017 and `docs/ux/approver-flow.md`; they change no format.

## 27. Changes since draft 5

| # | Source | Change | Where |
|---|---|---|---|
| F8 | leaf generator | `host_sig` could not be checked: the topology pins only the host key's fingerprint; `auth_ok` carries `host_key`, checked against that fingerprint | 10.3, 10.4 |
| F9 | Q2, section 22 item 8 | auditor bundle layout and verification order; reason `auditor_bundle_invalid` | 10.7, 16 |
| F10 | demo build, section 10.7 | step 6 asked a digest of SHA256SUMS to sit in a leaf that SHA256SUMS lists; the delivery leaves move to a release part outside the content, the reader receipts the content first; reader holders travel in readers/; bundle_digest is the bundle payload's digest | 10.7 |
| G1 | readings 41 to 43, 45 | leaf contexts, ops `append`, `verify` and `produce`; section 10 breaks are `leaf_invalid`; epoch rules | 17.5 item 9, 10.4 |
| G2 | reading 44 | checkpoint sequences and the duplicate-witness vector's class | 17.4, 17.5 item 10 |
| G3 | readings 46, 47 | `auth_ok` checked again against the bundle in force; `bundle_digest` is the bundle payload's digest | 17.5 item 11 |
| G4 | readings 48, 49 | receipt ops `read` and `check_receipts` and their contexts | 17.5 item 12 |
| G5 | demo build | readings are append only, so cited numbers do not move | 17.5 item 13 |
| G6 | step audit | refusal origins locked per vector; item 8 no longer interim | 17.5 item 8 |
| G7 | verifier report (SQ5) | step names, progress, refusal location, receipt states; each step of 10.7 over every log before the next | 10.7, 17.6 |

Built with this draft, no format change: the `evidence_read` and `export` records in the `ctl` log, the receipt
check of section 10.6 and `check_receipts`, `jumpcheck-verify bundle` and `jumpcheck-verify receipts`, and the
scripted demo (`demo/`).

## 28. Changes since draft 6

| # | Source | Change | Where |
|---|---|---|---|
| H1 | ADR-0019 OP0 | receipt first: nothing is opened before the reader signs; the receipt carries a per-read `answer_key` instead of the result digest; `evidence_read` has no `result_hash`; the answer is sealed and padded to buckets | 10.3, 10.6, 10.7 |
| H2 | ADR-0019 OP1, OP5 | manifest `custody` and `openers`; opener logs in clear with the `opening` and `answer` records, checked against `ctl`; the answer statement inside the sealed answer; codes `answer_invalid`, `answer_mismatch`, `opening_unlogged`; object `answer`, op `open_answer`; the pseudonym salt and the key files at the opener | 2, 1.6, 4.1, 10, 16, 17, 20 |
| H3 | ADR-0019 OP3, OP6 | the opener request (10.8) and the opener interface (`SPEC-opener.md`); opener log keys in checkpoints; codes `request_replay`, `request_mismatch`; object `opener` | 1.6, 10.8, 11, 16, 17 |
| H4 | node red team N10 (operator 2026-12-07, `docs/decisions/2026-12-07-node-redteam-decisions.md`) | `auth_ok` `host_sig` is the host key's SSHSIG (namespace `jumpcheck-auth-ok-v1`) over the record without `host_sig`, at most 256 bytes; a signature over `sid` alone is `leaf_evidence_invalid` | 10.3, 10.4 |
| H5 | node red team N7 (operator 2026-12-07) | break-glass finished: a session opens its rule's target inside the window; `break_glass.rules` may not name `hop` or `exit` rules; `open_ok` without `ticket_id` for break-glass; `close` reason `break_glass_window`; spent nonces and the floor persisted before the login is admitted | 5, 10.3, 13 |
| H6 | node red team P2 (operator 2026-12-07) | rule kind `modbus`, read-only and enforced by the node (`view_enforced` `node`, function codes 1 to 4); `close` reason `view_violation`; a control `hop` or `exit` rule carries a view ticket | 5, 6.1 step 9, 10.3 |
| H7 | node red team N13 (2026-12-08) | a node dials from its own `egress` address and does not start without it; behind 1:1 NAT from a local bind address (operator 2026-12-08) | 4.2 |
| H8 | node red team N8 (2026-12-08) | past the bundle's `not_after + skew_s` ticketed opens are `bundle_expired` and live ticketed channels close | 6.1 step 13 |
| H9 | node red team N8 (2026-12-08) | the node reads the host's synchronised flag for opens and raises and persists the floor only with a declared authenticated time source | 1.5 |
| H10 | bundle sync (2026-12-08) | the node pulls only its own bundle envelope (HTTPS, plain HTTP to loopback only, no redirects, size-capped; or a file); the high-water serial is persisted, so a restart from an older node file is `serial_rollback` (S1); an applied bundle is a `bundle_apply` record, a refused one is a counter only (O6); at a load every live session repeats steps 1 to 12 (its session id and break-glass nonce are not checked again; a break-glass session keeps its window and needs its rule in the new `break_glass` rules), every live channel step 13 and its rule id, kind and scope; failures close with `deny_listed` or `bundle_change`, and the session's end is computed again; a newer manifest or topology needs a restart | 5, 10.3 |
| H11 | island red team I5 (2026-12-08) | approvals count per person (`subject`, with the peer for peer approvers), not per approver id: one person enrolled with two tokens no longer meets `k` 2 alone; towards `min` a person counts for one type (a matching, polynomial in the signatures); vectors `ticket-invalid-one-person-two-tokens-of-two`, `ticket-valid-spare-token-plus-other` | 6.1 step 10 |
| H12 | operator decision T-D9 (2026-12-08) | policy member `kex_min` (`classical`, `pq_hybrid`); `auth_ok` member `kex`, the negotiated key exchange; vectors `leaf-valid-auth-ok-kex-pq`, `leaf-invalid-auth-ok-kex-unknown`. Not yet: the hybrid KEM for sealed objects (draft 7) | 5, 10.3 |
| H13 | island-mode 7 rule 1, island red team I9 and I22 (2026-12-08) | holdover floor on the boot clock, not capped at `not_after`; no restart charge; `t_auth` persisted. Not yet: the wall-clock step limit (I10), the holdover budget (rule 4) and the `clock` report (rule 6), which come with the island path | 1.5 |
| H14 | HTTPS front red team F-8, short passes P3-2 (2026-12-08) | a client's first bytes must be `SSH-2.0-` (RFC 4253 4.2 lets only the server send lines first); anything else ends the connection, counter `banner_invalid`. A PROXY header sent to the SSH listener no longer passes unseen | 10.3 |
| H15 | HTTPS front red team section 4, operator decisions H-D1 to H-D10 and P3-D1 (2026-12-08) | front listener: unix socket with peer uid (Linux) or TCP from 1 to 4 pinned front addresses, never loopback or a topology egress address (`front_disabled`); strict PROXY v2 (TCP4 12 or TCP6 36 address bytes, no TLVs; LOCAL allowed; a claim the address grammar refuses ends the connection); its own handshake, per-claimed-source (IPv6 per /64) and connection caps; objects.Auth sees no source and `Front`: only position 0 from `client` passes, else `front_scope`; break-glass only with `break_glass.via_front`; `auth_ok` `via`, `front`, `src_claimed`. Not yet: island arrivals (`island.via_front`), heartbeat flag `front_listen` | 5, 10.3, 13, 16 |
| H16 | reverse-tunnel decisions R-D2, R-D4, R-D5 (2026-12-08) | hop statement `jumpcheck-hop-v1` (payload `v`, `typ`, `fleet`, `node`, `to.node`, `nonce` 16 bytes, `t`, `sid`, `key_fp`, `kind` `ticket`, `ticket_id`, `seg`, `pos`; one SSHSIG entry by the signer's host key; envelope at most 1024 bytes); on the wire `JCN1 ` nonce line from the receiver, `JCH1` + two-byte length + envelope from the sender before the client's bytes; policy `pred_auth`; step 11 under `key`; code `hop_proof`; `auth_ok` `hop`, `pred_node`. Not yet: `kind` `island`, tunnel arrivals, link listener | 5, 6.1, 10.3, 16 |
| H17 | role walkthroughs 2026-12-08 (S2, S3) | break-glass: the certificate's principal must be the named rule's `principal` (`break_glass_scope`), as tickets already require at step 9; a node whose state file is new refuses break-glass (`state_unavailable`) for 86400 s plus skew, so a box that replaced another with the same node id cannot accept a nonce the old box spent | 13, node |

| H18 | draft 7, S5  | the auditor bundle keeps the read order of 10.6 (receipt first): the receipt's query is the digest of the export request `{export_id, logs}`; `evidence_read` at or before `created`, `export` from `created` to `created` + 86400; `release/answer.json`, the opener's answer statement over `SHA256SUMS`, required unless the bundle is `ctl`-only; the verdict names the answering opener. Replaces F10's "the reader receipts the content first" | 10.7 |
| H19 | draft 7, operator 2026-12-09 (inventory, resolution 14), PA-14 | `maintainer` required in every manifest, `k` 1 or 2; vectors `manifest-invalid-maintainer-missing`, `manifest-valid-maintainer-k-2`, `manifest-invalid-maintainer-k-3`; every generated fleet carries one, so vector digests and the demo pin changed | 4.1 |
| H20 | draft 7 inventory resolutions 13, 16, 17 (2026-12-09) | `pred_auth` required (`field_missing` without it; the generator's policies say `address`); ids `front` and `link` reserved; `break_glass.sources` (prefix grammar in section 2; outside or via front: `path_predecessor`); ceremony `break_glass_sources`. Vectors `bundle-invalid-pred-auth-missing`, `bundle-valid-pred-auth-key`, `bundle-*-break-glass-sources*`, `certificate-*-break-glass-source*`, `acceptance-invalid-entry-node-reserved-front`, `-link` | 2, 5, 13, 16 |
| H21 | draft 7 inventory resolution 19 (2026-12-09) | manifest `witness_parties`: the fleet root's declaration of who runs each witness key (`party`, `trust` `internal` or `independent`), each key exactly once; party-label grammar (section 2); the verifier prints "2 witnesses, both internal to Noordkust (declared by the fleet root)". Vectors `manifest-*-witness-parties*`. Not yet: the auditor page shows it after its rebuild (with U14). Deferred to multi-path tickets: the `+p<digit>` user-name suffix (inventory 21), which means nothing without ticket `paths` | 2, 4.1 |
| H22 | policy approval, C-D8, red team PA-1 to PA-19 (2026-12-09) | section 5.1: the approval object (`jumpcheck-approval-v1`, signed by `k` keys of `maintainer`, a Merkle root over per-node entries `{node, group, grant, deny_removed}`, `not_after` at most 90 days after `issued`); wrapper members `approval`, `approval_entry`, `approval_index`, `approval_proof`; step 11a and the node's persisted ratchet (`approval_seq`, `approval_digest`, `approved_grant`, `issued`, `deny_hw`); deny becomes a set sorted by identity with exact members; policy `peers` (label binding, `acceptance_unbound`) and `approval_max_age_s`; `bundle_apply` gains `approval_seq`, `grant`, `deny_hw`; bundle cap 2232320. Codes `approval_missing`, `approval_stale`, `approval_mismatch`, `approval_expired`, `acceptance_unbound`. Vectors `bundle-*-approval-*`, `bundle-sequence-approval-*` (PA-1, PA-2, PA-3 sequences, deny grown, dropped, expired, until shortened), `bundle-*-deny-*`, `bundle-*-acceptance-*bound*`, `-rebound-*`. The `approve` command, the owner's ledger and the verifier's ratchet comparison are build step 3 | 1.6, 5, 5.1, 10.3, 16 |

## 29. Changes since draft 7 (draft 8, open)

| # | Source | Change | Where |
|---|---|---|---|
| J1 | roadmap 2026-12-12, case V4; red team 2026-12-12 | auditor bundle statement member `filter` (`principal`, local only), part of the export request; an `auth_ok` is selected by principal and the fleet's own issuer CA; an opened record the filter does not select is `auditor_bundle_invalid`; the verdict states what a filtered bundle does not show, and the section lists what it still shows of others | 10.2, 10.7, 10.7.1 |
| J2 | ADR-0019; V4 export and its red team 2026-12-12 | manifest `read_approvers`; read approval `jumpcheck-read-approval-v1` over the request (query digest, reader), signed by a read approver who is not the reader; `evidence_read` gains `second_approval`; every `t2` read needs both | 2, 1.6, 10.4, 10.6.1 |
| J3 | V4 export and its red team 2026-12-12 | export files `jumpcheck-export-files-v1`: the sealed part of an auditor bundle made through an opener (statement and log files); statement members `withheld` and `newest`; 32768 leaves per export; SPEC-opener draft 2 section 4.1 and op `export_files`. Found while building it: `files` is an array of `{path, data}` (member names cannot hold paths), the reader's tool also writes `release/SHA256SUMS` (it alone holds `release/answer.json`), an epoch leaf in `release/` has no key, and the `export` leaf's `sink` is `reader`. Code red team 2026-12-12: only the release's own two leaves carry keys; one spelling per chain serial; `withheld` required and counted. Operator 2026-12-12: access approvals in the release stretch carry keys too | 10.7, 10.7.2 |
| J4 | O5 and S6 built 2026-12-12 | heartbeat transport: the node POSTs to `/node/v1/fleets/<fleet>/heartbeat` with a consistency proof beside the envelope; `checkpoint_inconsistent` answers `last_size`. A time reset travels as a bundle does, told apart by `typ`. A follow-up bundle outside a pending reset's bounds is `reset_floor` before its own window. Manifest `read_approval_waived` (operator 2026-12-12) | 8, 9, 10.6.1 |
| J5 | X6 and the delegation built 2026-12-12 | P-256 on the wire: offered only on a node with a browser rule; steps 1 to 5 run before the SSH library's ECDSA check, so a P-256 query answer covers step 5. Section 12.3 runs after section 6.1 step 12, and section 6.1 step 7 decides `delegation_missing` and `delegation_unexpected` where browser origin replaces the holder check. Step 11 is the node's alone (one connection per session key, held until the connection closes); the vectors cannot show it | 12.3, 13.1 |
| J6 | W1 for access, built 2026-12-12 | pseudonym forms `pn1:`, `kn1:`, `tn1:` (section 14, proposed, to be confirmed); in an access record the holder fingerprint and the ticket come together or not at all (`field_missing`); a window equal to `threshold_s` is `jit` | 14, 15 |
| J7 | V4 export, operator decisions 2026-12-12 (docs/decisions/2026-12-12-ocsf-mapping.md) | export record `jumpcheck-export-v1` and OCSF mapping table version 1: OCSF 1.10.0, Jumpcheck extension uid 999 until the name is cleared, tiers T1 and T2, records compared by value | 14, 14.1 |
| J8 | witness process, operator decision 2026-12-12 | witness keys of type 0x06 (ML-DSA-44, C2SP tlog-cosignature) beside 0x04; ML-DSA-44 the default for new witnesses; witness vkey cap 2048; checkpoint cap 65536 (was 4096) | 1.6, 11 |
| J9 | spool upload, operator decision 2026-12-12 | node log upload `POST .../logs/<node>/leaves`: batches with their key files and the node's checkpoint as authentication; resume from the controller's size; a root that does not extend the held log is refused and kept (O3); node checkpoints go to the witnesses like an opener's; red team 2026-12-12: epochs checked, the note parsed as section 11, the heartbeat's head checked, one upload per log, pending checkpoints stored, refusals that stop the node only 400, 403 and 422 | 8 |
| J10 | red team of J9, operator decisions 2026-12-12 | a log is pinned to one key: a topology that gives an existing or former member another `log_vkey` is `field_invalid`, and a re-enrolled node gets a new node id (R6); every epoch leaf carries `ekf`, the SHA-256 of its key file, checked by the controller at upload and by every verifier that holds the file (R7) | 4.2, 8, 10.1 |
| J11 | post-quantum review, operator decision 2026-12-12 (docs/decisions/2026-12-12-hybrid-audit-key.md) | the audit key names its KEM (`audit_kem`): MLKEM768-X25519 by default for new fleets, X25519 when absent; `audit_key` up to 1216 bytes and of its KEM's size; a key file's `enc` is that KEM's encapsulation and the file is at most 2048 bytes; an audit private key file names its KEM | 4.1, 8, 10.1, References |
| J12 | monitor and worker split, SPEC-node-split draft 2 section 9, built 2026-12-13 | `close` reason `worker_exit` and optional `worker_reported`; `auth_ok` optional `worker_reported` (set of `client_version`, `kex`: members the worker process reported, not the monitor); `node_event` `unclosed` with `count`, written before `start` when channels were open at the last stop, which `jumpcheck-verify` takes as the close of every `open_ok` of that log without a `close` before it; heartbeat optional `isolation`; policy optional `isolation_min` (`ns`, `landlock_abi`, `seccomp`, `uid_separated`): a node below it, or not split, refuses start with `isolation_below_policy`; codes `sandbox_unavailable`, `isolation_below_policy`, `ipc_violation` | 5, 8, 10.3, 16 |
| J13 | bastion log adapters, cases V5 to V7; operator decisions 2026-12-13 (adapter on the bastion host; verbatim line with facts; OpenSSH LogLevel VERBOSE or DEBUG1 stated per record; a shell-capable bastion is served and the verdict says so); red team R1 to R14 | topology `bastions`; bastion log `bst-...` sealed as a node log; records `bastion_line`, `bastion_config`, `adapter_event`; OpenSSH events with strict grammars and a unique-parse rule (`unparsed` otherwise); pre-authentication lines as counters (O6); the level per connection; what a verdict states | 4.2, 10.1, 10.9 |

## References

### Normative
- RFC 8785, JSON Canonicalization Scheme (JCS): <https://www.rfc-editor.org/rfc/rfc8785> (JCS-S is a strict subset)
- RFC 5234, Augmented BNF for Syntax Specifications (ABNF): <https://www.rfc-editor.org/rfc/rfc5234>
- RFC 4648, The Base16, Base32, and Base64 Data Encodings: <https://www.rfc-editor.org/rfc/rfc4648>
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA): <https://www.rfc-editor.org/rfc/rfc8032>
- FIPS 186-5, Digital Signature Standard (ECDSA P-256: delegation and browser-origin certificates): <https://csrc.nist.gov/pubs/fips/186-5/final>
- RFC 5656, Elliptic Curve Algorithm Integration in the Secure Shell Transport Layer (key and signature encoding): <https://www.rfc-editor.org/rfc/rfc5656>
- RFC 6979, Deterministic Usage of DSA and ECDSA (test vectors only): <https://www.rfc-editor.org/rfc/rfc6979>
- FIPS 180-4, Secure Hash Standard (SHA-256, SHA-512): <https://csrc.nist.gov/pubs/fips/180-4/upd1/final>
- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF): <https://www.rfc-editor.org/rfc/rfc5869>
- RFC 9180, Hybrid Public Key Encryption (HPKE): <https://www.rfc-editor.org/rfc/rfc9180>
- draft-ietf-hpke-pq, Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE (MLKEM768-X25519): <https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/>
- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>
- RFC 7748, Elliptic Curves for Security (X25519): <https://www.rfc-editor.org/rfc/rfc7748>
- NIST SP 800-38D, Galois/Counter Mode (AES-256-GCM): <https://csrc.nist.gov/pubs/sp/800/38/d/final>
- RFC 5952, A Recommendation for IPv6 Address Text Representation: <https://www.rfc-editor.org/rfc/rfc5952>
- RFC 6962, Certificate Transparency (Merkle tree hashing and proofs): <https://www.rfc-editor.org/rfc/rfc6962>
- C2SP signed-note: <https://github.com/C2SP/C2SP/blob/main/signed-note.md>
- C2SP tlog-checkpoint: <https://github.com/C2SP/C2SP/blob/main/tlog-checkpoint.md>
- C2SP tlog-cosignature: <https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md>
- OpenSSH PROTOCOL.sshsig: <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig>
- OpenSSH PROTOCOL.certkeys: <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.certkeys>
- OpenSSH PROTOCOL.u2f (sk signatures): <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f>
- W3C Web Authentication Level 3: <https://www.w3.org/TR/webauthn-3/>

### Informative
- RFC 3161, Time-Stamp Protocol (optional checkpoint timestamps): <https://www.rfc-editor.org/rfc/rfc3161>
- OCSF 1.10 schema (export records, ADR-0015): <https://schema.ocsf.io/>
- RFC 4251, The Secure Shell (SSH) Protocol Architecture: <https://www.rfc-editor.org/rfc/rfc4251>

Versions are pinned when the format freezes; a change of a normative reference is a format change.
