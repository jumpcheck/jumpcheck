# Decision: a hybrid post-quantum audit key, and the answer key as it is
Status: decided (operator, 2026-12-12). Source: the post-quantum review of every place Jumpcheck uses public-key
cryptography (`docs/crypto.toml`). Spec: SPEC-formats J11.

## The audit key: MLKEM768-X25519 for new fleets
Operator: "Hybrid KEM now".

- The manifest names the audit KEM in `audit_kem`: `mlkem768x25519` (HPKE MLKEM768-X25519, also known as X-Wing,
  draft-ietf-hpke-pq) or `x25519`. Absent means `x25519`, so every manifest and log made before keeps its meaning and
  still opens. `audit_key` is 1216 bytes for the hybrid and 32 for X25519; another size is `field_invalid`
  (SPEC-formats 4.1). A key file's `enc` is the KEM's encapsulation, 1120 or 32 bytes, and a file is at most 2048
  bytes (10.1); the upload checks it against the manifest's KEM (section 8).
- `jumpcheck-ceremony keys -audit-out` makes a hybrid key. Its private key file is `mlkem768x25519:` and base64 of the
  32-byte seed; a bare base64 key is X25519, the form before J11. Both are 32 bytes, so the file names its KEM.
- Why: epoch keys protect the contents of every leaf (who opened what, where, when) for as long as the logs are
  kept, and logs are copied to auditors and witnesses. A copy taken today could be read once a quantum computer
  breaks X25519, so the wrap must resist one now. The hybrid stays as strong as X25519 if ML-KEM turns out weak.
- Considered: planning it for v0.2 (logs written before the change would stay exposed) and accepting X25519 (leaf
  contents must stay confidential for years, so not acceptable).
- Cost: the manifest grows by about 1.6 KB of base64 once per manifest; each key file by about 1.5 KB once per epoch.
- Not covered: moving a running fleet from X25519 to the hybrid. Its old key files keep the KEM they were sealed
  with; how nodes and the opener switch keys at a manifest change is a later decision.
- Vectors: `leaf-valid-hybrid-audit-key`, `leaf-invalid-hybrid-key-file-x25519-key`, `manifest-valid-audit-kem-hybrid`,
  `manifest-valid-audit-kem-x25519-named`, `manifest-invalid-audit-kem-hybrid-short-key`,
  `manifest-invalid-audit-kem-absent-hybrid-key`, `manifest-invalid-audit-kem-unknown`,
  `manifest-invalid-audit-key-33`; `manifest-invalid-b64-over-cap` now uses 1217 bytes. The generator writes the
  hybrid seal out by hand with deterministic randomness, and the library opens it with the standard library's
  `crypto/hpke`, so each hybrid vector cross-checks the two.

## The answer key: X25519, blocked by WebCrypto
Operator: "Blocked by WebCrypto".

- The `answer_key` of a read (SPEC-formats, the read request) stays a one-time X25519 key. In a browser it is a non-extractable
  WebCrypto key, and WebCrypto has no ML-KEM; a JavaScript ML-KEM library would give up the non-extractable key.
- Why acceptable for now: the answer is sealed for one read and travels inside TLS 1.3, which negotiates the hybrid
  `X25519MLKEM768` key exchange, so a recorder has to break both. Revisit when WebCrypto offers ML-KEM; a command-line
  reader can move first.
