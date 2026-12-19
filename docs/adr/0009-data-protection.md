# ADR-0009: Data protection by design for audit and evidence
Status: proposed. Date: 2026-12-05. Red team round 4: H12.

## Decision
Audit leaves and pseudonyms are personal data. Fields are minimised (no content, source address and principal only
where the purpose needs them); retention is per checkpoint epoch and prunable without breaking later proofs; per-peer
pseudonyms are salted; the audit share between federated organisations needs an agreement template (controller to
controller) shipped with the product; employee-monitoring rules are named in the deployment guide. Case: D1.
