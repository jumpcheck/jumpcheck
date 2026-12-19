# controller
Git-backed: compiles signed bundles, timestamps and snapshots from a policy repository, enrols
nodes, receives heartbeats, cosigns audit checkpoints. Never connects to nodes. Phase 3.

## apiserver (started 2026-12-07)
The public API of ADR-0018 (`api/openapi.json`): the T0 resources computed from stored leaves and checkpoints, and
the read flow of SPEC-formats 10.6, receipt first: a request id, then the receipt verified with `formats/objects`,
the evidence_read leaf written through the `Ledger`, and only then the `Answerer` opens records and returns the
answer sealed to the receipt's answer key. `Queue` hands logged reads to the fleet's opener (ADR-0019,
`SPEC-opener.md`, `opener/`) over the opener operations under `/opener/v1/`; `Sealing` is the in-process form.
Not built yet: the controller's own `Answerer` projections per resource, OIDC token
validation (`StaticAuth` is for tests and development), the signed bundle request (ADR-0018 R6 item 3) and a DPoP
server nonce. Token binding (R6) is built: DPoP proofs (EdDSA, ES256, replay cache) and mTLS-bound tokens; unbound
bearer tokens only with `AllowBearer`. The nonce and proof caches live in memory: after a start (`Started`) the
server refuses opener requests and DPoP proofs dated before the start plus `skew_s`, so nothing seen before a
restart is replayed after it. `OpenerCert` requires the opener's client certificate where no proxy sits in between.
Jobs stay with the opener that claimed them first for 600 s; results are checked for shape before they are relayed.
`Fleet.Sink` keeps every append (leaves, checkpoints, epoch key files) durable before the fleet's memory changes.
Tests run against the demo auditor bundle.

## store (2026-12-07)
One fleet on disk, in the auditor bundle layout (SPEC-formats 10.7), plus `epochs/<log>/<epoch>.json` (epoch key
files sealed to the audit key) and `reads/<request id>.json` (the ledger's read index: ctl index and a digest of
the principal). Each file is written once, through a synced temporary file and a rename; other bytes at a stored
path are refused. The one exception is `seen/<node>.json`, a node's last accepted heartbeat state (S5): state, not
a record, replaced whole the same way (2026-12-15: a test host showed it could be saved only once). A copy of `demo/auditor-bundle` is a fleet directory.

## cmd/jumpcheck-controller (2026-12-07)
Serves one fleet directory: verifies its manifest and topology chains from the pinned genesis, its readers as kept
holders, starts the ctl ledger (a new epoch) over the stored ctl log and read index, and serves the API and the
opener interface over TLS 1.3, asking for (not requiring) a client certificate. `main_test.go` runs a read end to
end through the real opener over TLS, and restarts over the same directory. Development only until OIDC exists:
tokens come from `-dev-tokens`. With `-witnesses` it runs a witness round every `-witness-every` (ctl head and pending
opener checkpoints to every witness, published at the manifest quorum). Nodes upload
their logs (`POST /node/v1/fleets/<fleet>/logs/<node>/leaves`, SPEC-formats J9): a batch is stored only when it
extends the held log under the node's signed checkpoint, which then waits for the witness round; a batch that does not
is refused and kept under `incidents/`. Not built: several fleets per process.

## ctllog (2026-12-07)
The `ctl` log writer and `apiserver.Ledger`: a new epoch at every start (epoch leaf, key file sealed to the
manifest's audit key), records sealed with `objects.ProduceLeaf`, `evidence_read` records built from the verified
receipt and the token's issuer and subject, checkpoints signed with the ctl log key, and witness-cosigned
checkpoints published only when `objects.VerifyCheckpoint` accepts them against the last head. Tests hand the
whole ctl log to the verifier with the audit key. Leaves, key files and the read index are stored through the
fleet's `Sink` (`store`), and the read index comes back through `Config.Reads`. `Ledger.Witness` takes the ctl head and the openers' pending checkpoints to the
witnesses through `witness.Collector` and publishes each at quorum (`PublishOpener` verifies an opener's like the
ctl's). Not built: other ctl record kinds (approval, export). A new epoch starts past every stored ctl epoch key file, so a crash
between a key file and its epoch leaf never reuses an epoch number.
