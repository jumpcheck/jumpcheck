<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/lockup-dark-transparent.svg">
    <img src="brand/lockup-light-transparent.svg" alt="jumpcheck: Every jump, checked." width="440">
  </picture>
</p>

<p align="center">
  <strong>Access evidence your customer, your vendor and your auditor can each verify,<br>without trusting each other or you.</strong>
</p>

<p align="center">
  <a href="https://github.com/jumpcheck/jumpcheck/actions/workflows/ci.yml"><img src="https://github.com/jumpcheck/jumpcheck/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/jumpcheck/jumpcheck"><img src="https://api.scorecard.dev/projects/github.com/jumpcheck/jumpcheck/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-EUPL--1.2-blue" alt="Licence: EUPL-1.2"></a>
  <img src="https://img.shields.io/badge/status-preview-E2B33C" alt="Status: preview">
</p>

> [!WARNING]
> **Pre-release, not for production.** Version 0.1.0 is a preview. The formats, the commands and the evidence it
> writes may change before 1.0, and each change is announced in [`CHANGELOG.md`](CHANGELOG.md) beforehand. No outside
> security review has been done yet; one is planned before the first supported release. See
> [`SECURITY.md`](SECURITY.md) for what is supported and how to report a weakness.

Jumpcheck lets an outside engineer reach a machine, a plant or a client network through a small jump node, with an
approval the asset owner signed and a key that belongs to that person. Every connection leaves evidence that anyone
can check offline with standard tools.

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/readme/how-it-works-dark.svg">
    <img src="docs/readme/how-it-works-light.svg" alt="How Jumpcheck works: the asset owner signs an approval, the vendor engineer connects with a ticket bound to their own key, the jump node forwards only to the host and port a signed rule names, every connection goes into a witnessed log, and an auditor verifies the evidence offline." width="860">
  </picture>
</p>

1. **The asset owner approves** with their own approver key; the vendor cannot approve itself.
2. **The person connects** with their own key or passkey. The ticket is bound to that key, so a copied ticket is
   useless.
3. **The node is jump-only.** It forwards TCP to the exact `host:port` a signed rule names (SSH, RDP, VNC, PLC
   engineering tools), sees no session content and holds no target credentials.
4. **Every connection is logged** in a per-node Merkle log with outside witnesses; reading the evidence is itself
   logged.
5. **The auditor verifies offline**: an auditor bundle checks with `jumpcheck-verify`, or with `sha256sum` and
   `ssh-keygen -Y verify`.

The browser (planned, ADR-0016) is just another client: an SSH client in the page with a key endorsed by the person's
passkey, behind a relay that sees only ciphertext.

## Each party checks the others

| Party | What they get |
|---|---|
| **The customer**, who owns the plant and approves the access | Approves each access on their own key: the vendor cannot write their own ticket. Only the path, target and time window they signed can be used. A revocation closes a live session when the node receives it. |
| **The vendor**, who does the work and carries the liability | Connects with stock OpenSSH and their own key. Holds proof of exactly what was approved and what they did, and cannot be blamed for a session they did not start: every sign-in record carries their signature. |
| **The auditor**, who certifies and investigates | Verifies an evidence bundle on an offline machine, without access to the controller, with standard tools as well as Jumpcheck's own verifier. A deleted or rewritten record makes the verifier refuse the bundle, once a witness has cosigned a checkpoint after it. |

## Try it in two minutes

The demo is a vendor reaching a PLC over two hops with two approvals, delivered as an auditor bundle
([`demo/`](demo/README.md)). With Go installed:

```sh
git clone https://github.com/jumpcheck/jumpcheck && cd jumpcheck
go run ./cmd/jumpcheck-verify bundle \
  -genesis sha256:660b8c040b473366968d6187d2726bf4a3f65294e805802a6acaa8fb54a72ef3 demo/auditor-bundle
```

Or without any Jumpcheck code:

```sh
cd demo/auditor-bundle
sha256sum -c SHA256SUMS && sha256sum -c release/SHA256SUMS
```

The full walk, including the manifest signature with `ssh-keygen -Y verify` and the auditor's own read receipt, is in
[`demo/README.md`](demo/README.md).

## What is built

| Part | State | Where |
|---|---|---|
| Format library and its conformance vectors | built | `formats/`, `spec/vectors/` |
| Jump node with a sealed, checkpointed log that it uploads | built | `node/` |
| The node's monitor and worker split, a sandbox per connection | built | `SPEC-node-split.md` |
| Controller that compiles and signs bundles | built | `controller/` |
| Witnesses and the collector | built | `witness/` |
| Offline verifier | built | `cmd/jumpcheck-verify` |
| Opener: auditor bundles from a running fleet, with a second person's approval | built | `opener/` |
| OCSF export record | built | `SPEC-formats.md` |
| Adapters that bring an existing OpenSSH, Warpgate or Teleport bastion's log into a witnessed log | built | `bastion/` |
| Scripted demo as an auditor bundle | built | `demo/` |
| Issuer and client | not built | `issuer/`, `client/` |

Every case that gates 0.1.0 passes with evidence ([`data/cases.toml`](data/cases.toml),
[`docs/acceptance-criteria.md`](docs/acceptance-criteria.md)). Not in scope: NAC (RADIUS, TACACS+), session recording
on the server, credential vaulting, an MCP gate.

## Read first

- [`SPEC-formats.md`](SPEC-formats.md): the signed formats and the node's checks;
  [`docs/formats-model.md`](docs/formats-model.md) is the one-page reading guide (trust chain, node state, check
  order).
- [`SPEC-node-split.md`](SPEC-node-split.md) and [`SPEC-opener.md`](SPEC-opener.md): the node's monitor and worker
  split, and the opener.
- [`docs/adr/`](docs/adr/): decisions. Key ones: 0005 tickets, 0006 evidence, 0010 tenancy, 0012 identity, 0014
  telemetry, 0015 data surfaces, 0016 browser access, 0017 frontend as an API client with a verifier, 0020 release
  staging.
- [`docs/security.md`](docs/security.md): what the security model covers and which cases guard it.
  [`SECURITY.md`](SECURITY.md): reporting a weakness.
- [`docs/data-protection/`](docs/data-protection/): templates for the personal data in the evidence (ADR-0009).
- [`docs/ux/explainer/`](docs/ux/explainer/): the "How Jumpcheck works" page, built from its sources.
- [`ROADMAP.md`](ROADMAP.md): what comes next.

<details>
<summary><strong>Repository layout</strong></summary>

- `formats/`: the format library (Go): `jcss` (JCS-S acceptor), `sshsig` (SSHSIG verification with the Ed25519 rules
  of section 3.1), `envelope` (the signature envelope and entry classification), `objects` (manifest, topology,
  acceptance, holder and bundle verifiers in the order of section 1.4, and the authentication path: certificate,
  ticket, break-glass, open, time floor), `reason` (the reason-code registry). Fuzz targets are listed in
  `FUZZING.md`.
- `spec/vectors/`: generated conformance vectors (section 17); `go run ./cmd/vecgen -check` proves they match the
  generator, `go run ./cmd/vecharness` runs the library over every vector and lists any verdict that differs.
- `internal/vecgen/`, `cmd/vecgen/`, `cmd/vecharness/`: the generator and the harness.
- `cmd/jumpcheck-verify/`: the offline verifier; `jumpcheck-verify bundle` checks an auditor bundle (SPEC-formats 10.7).
- `demo/`: the scripted demo, a vendor reaching a PLC over two hops with two approvals, as an auditor bundle.
- `node/`, `controller/`: the jump node and the controller (Go, ADR-0002). `bastion/`: the adapters for existing
  bastions. `issuer/`, `client/`: not started.
- `docs/ux/explainer/`: the "How Jumpcheck works" page, built from its sources.
- `docs/readme/`: the drawing on this page; `python docs/readme/diagram.py` writes both themes.
- `data/`: budgets, refuse list, dependencies, case registry.
- `brand/`: mark, wordmark, icons and the brand record (`brand/BRAND.md`).
- `tools/check.py`: fast gate (case registry in step, data files valid, no secrets or internal hosts); install the
  hooks once per clone with `python tools/install_hooks.py`. `tools/lint.py`: vet, tests, and the fuzz smoke.

</details>

<details>
<summary><strong>History</strong></summary>

Jumpcheck was incubated privately from December 2026, and this repository's history starts at its first public
export. The reasoning from before is kept as content rather than commits: the dated decision records
(`docs/decisions/`), the architecture decisions (`docs/adr/`), the evidence behind every passed case (`evidence/`,
pinned by hash in `data/cases.toml`) and `CHANGELOG.md`. From the first public commit on, the work happens here.

</details>

## Contributing

Issues, reports and discussion are welcome. During the preview, outside code contributions are not merged yet: the
contributor licence agreement is still under legal review. Report a weakness through [`SECURITY.md`](SECURITY.md),
never in a public issue.

Licensed under the [EUPL-1.2](LICENSE).
