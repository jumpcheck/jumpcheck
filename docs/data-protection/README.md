# Data protection: what the evidence holds, and templates

Jumpcheck records who reached which system, when, on whose approval. Those records are personal data of the people
who connect and of the people who approve (ADR-0009). This folder says what is recorded, how long it is kept and how
it is erased, and gives templates for the organisations that run Jumpcheck.

The templates are starting points, not legal advice. Each organisation that deploys Jumpcheck is responsible for its
own processing; have its data protection officer or counsel review a template before using it.

## What is recorded

| Where | Personal data | Not recorded |
|---|---|---|
| Node log (SPEC-formats 10) | principal (issuer, subject, name), key and certificate fingerprints, source address, target `host:port`, ticket id hash, approver, times, byte counts and duration of each connection | session content: the node forwards encrypted TCP and sees no keystrokes, screens or files |
| Bastion log, when an adapter reads an existing bastion (SPEC-formats 10.9) | the lines of that bastion's own log about a login and its sessions (user, source, target) | lines before authentication, which are only counted |
| Controller (`ctl` log) | approvals, evidence reads (`evidence_read`), exports and openings, each with who asked and why | |
| Exports to a SIEM (SPEC-formats 14) | the same fields as OCSF records, clear (T2) or pseudonymous (T1) | |

Every sealed record is encrypted under a per-epoch key; the Merkle tree holds only a commitment, so proofs verify
without reading any personal data (SPEC-formats 10.2, read tier T0 of ADR-0015).

## Who may read what (ADR-0015)
- **T0**, proofs only: checkpoints, inclusion and consistency proofs. No personal data.
- **T1**, pseudonymous: every stable personal identifier becomes a per-reader pseudonym (`pn1:`, `kn1:`, `tn1:`)
  under a salt the reader never receives (SPEC-formats 14). Pseudonymous towards one reader, not anonymous: two
  readers who compare notes can join their pseudonyms through the leaf hashes, which are the same for both, and
  whoever holds the opener's salt can link them.
- **T2**, identified: needs a stated reason, is limited in time and is itself recorded; a reader cannot re-identify
  records about themselves without a second approver.

Every read above T0 is written to the evidence log ("access to the access log").

## Retention and erasure (case D1)
- A new epoch starts at every node start and at every retention boundary the fleet sets.
- Erasing an epoch is deleting every copy of its key file. The records of that epoch can then no longer be opened,
  while every later proof stays valid (SPEC-formats 10.2).
- What erasure does not reach, stated plainly: a leaf key that already left in an auditor bundle or a T2 export, and
  an existing bastion's own journal, which keeps its lines for its own retention period.
- Rectification: the log is append-only. A wrong record is corrected by a later record that says so, never by editing
  the earlier one; the deploying organisation's record of processing should say this.

## Before deploying
1. Fill in the record of processing ([record-of-processing.md](record-of-processing.md)).
2. Inform the people whose access is recorded ([notice-to-people-recorded.md](notice-to-people-recorded.md)).
3. Where staff are monitored, check the employment rules that apply: in many countries staff or their representatives
   must be informed or consulted before access to their work is logged. Name the outcome in the deployment record.
4. When two organisations share evidence (a customer and a vendor, or federated fleets), agree the terms first
   ([audit-share-agreement.md](audit-share-agreement.md)).
5. Set the retention boundary and who erases expired epochs, and test that erasure once.
