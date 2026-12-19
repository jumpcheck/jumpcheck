# Record of processing: Jumpcheck access evidence (template)

Template for the deploying organisation's record of processing activities (GDPR Article 30). Replace every
`[bracketed]` value; remove what does not apply. Not legal advice.

| Item | Entry |
|---|---|
| Controller | [Organisation, address, contact]; data protection officer: [name or role, contact] |
| Processing | Recording access to [systems, sites] through Jumpcheck jump nodes, as evidence of who reached what, when and on whose approval |
| Purposes | Security of the systems reached; accountability towards [customers, auditors, regulators]; investigating incidents |
| Legal basis | [for example: legitimate interest in securing the systems, with the balancing test in annex; or a legal obligation, naming it] |
| People concerned | Engineers who connect ([own staff, vendor staff]); approvers; operators and auditors who read the evidence |
| Data | Identity at the identity provider (issuer, subject, name); key and certificate fingerprints; source address; target `host:port`; ticket reference; approver; times, byte counts, duration. No session content |
| Recipients | [Customer or asset owner, auditor, SIEM operator]; each receives T0, T1 or T2 as agreed (docs/data-protection/README.md) |
| Transfers outside the EEA | [none, or the transfer and its safeguard] |
| Retention | Records are kept per epoch for [period]; expired epochs are erased by deleting their key files ([who], [how often]). Exports and auditor bundles already handed out follow the recipient's own retention |
| Security measures | Records encrypted per epoch; Merkle log with outside witnesses; reads above T0 recorded; re-identification (T2) needs a reason and, for one's own records, a second approver |
| Rights | Access: through a T2 read about the person, recorded. Rectification: a later correcting record, not an edit. Erasure: per epoch, at the retention boundary or earlier where required |
| Reviewed | [date, by whom] |
