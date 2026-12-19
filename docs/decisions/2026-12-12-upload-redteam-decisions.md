# Decision: two open items of the upload red team (R6, R7)
Status: decided (operator, 2026-12-12). Source: an internal review. Spec: SPEC-formats J10.

## R6: a new log key means a new log id
Operator: "New key = new log id".

- A node's log is pinned to one key. A topology that gives a member another `log_vkey` than an earlier topology of
  the chain gave it, also after the member left, is `field_invalid` (SPEC-formats 4.2). A node re-enrolled with a
  new log key gets a new node id and a new log; its old log stays closed and verifiable under its old key.
- Why: published node checkpoints are verified against the member's key, so a changed key made the controller
  refuse to start and every auditor refuse the old checkpoints. Re-enrolment under the same id was broken anyway: a
  node with a fresh disk starts its log at 0 while the controller holds more, and its upload stops as behind.
- Considered: accepting any `log_vkey` the member had in the verified chain (keeps the id; every verifier needs the
  key history), and a warning instead of a refused start (auditors still fail).
- Not covered: the `ctl` log key and an opener's log key in the manifest; their rotation stays a later decision.
- Vectors: `topology-invalid-log-key-changed`, `topology-invalid-log-key-changed-after-removal`,
  `topology-valid-member-returns-same-log-key`.

## R7: the epoch leaf names its key file
Operator: "Digest in epoch leaf".

- Every epoch leaf carries `ekf`, the SHA-256 of its epoch key file's exact bytes (SPEC-formats 10.1). The
  controller refuses a key file at upload that is not the one the signed epoch leaf names, without the audit key
  (section 8); every verifier that holds the file checks it, with or without the audit key.
- Why: the store keeps the first key file it gets for an epoch and never replaces it. Before, a substituted file was
  detected only when an auditor opened it (`ekc`), by which time the real one was lost and the epoch unreadable.
- Considered: keeping every distinct key file for an epoch (at most 4) for the auditor to try against `ekc` (no leaf
  change, but a bad file stays in the store), and accepting it as a residual.
- Vectors: `leaf-invalid-epoch-without-ekf`, `leaf-invalid-ekf-mismatch`, `leaf-invalid-ekf-mismatch-no-audit-key`;
  `leaf-invalid-ekc-mismatch` and `leaf-invalid-wrap-other-log` now carry the digest of their bad file so they still
  reach the HPKE and `ekc` checks. Upload test: `TestUploadRefusals/key_file_not_the_one_the_leaf_names`.
