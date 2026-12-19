# Jumpcheck

<p>
  <a href="https://github.com/jumpcheck/jumpcheck/actions/workflows/ci.yml"><img src="https://github.com/jumpcheck/jumpcheck/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/jumpcheck/jumpcheck"><img src="https://api.scorecard.dev/projects/github.com/jumpcheck/jumpcheck/badge" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-EUPL--1.2-blue" alt="Licence: EUPL-1.2"></a>
</p>

**Access evidence your customer, your vendor and your auditor can each verify, without trusting each other or you.**

Jumpcheck lets an outside engineer reach a machine, a plant or a client network through a small jump node, with an
approval the asset owner signed and a key that belongs to that person. Every connection leaves evidence that anyone
can check offline with standard tools.

- **The person** proves who they are with their own key or passkey; a ticket is bound to it, so a copied ticket is
  useless.
- **The asset owner** approves with their own approver key; the vendor cannot approve itself.
- **The node** is jump-only: it forwards TCP to the exact `host:port` a signed rule names (SSH, RDP, VNC, PLC
  engineering tools), sees no session content and holds no target credentials.
- **The evidence** is a per-node Merkle log with outside witnesses; an auditor bundle verifies offline with
  `jumpcheck-verify` and `ssh-keygen -Y verify`; reading the evidence is itself logged.
- **The browser** (planned, ADR-0016) is just another client: an SSH client in the page with a key endorsed by the
  person's passkey, behind a relay that sees only ciphertext.

> **Pre-release, not for production.** Version 0.1.0 is a preview. The formats, the commands and the evidence it
> writes may change before 1.0, and each change is announced in `CHANGELOG.md` beforehand. No outside security
> review has been done yet; one is planned before the first supported release. See `SECURITY.md` for what is
> supported and how to report a weakness.

Status (2026-12-16): built: the format library with its conformance vectors (`formats/`, `spec/vectors/`), a jump
node with a sealed, checkpointed log that it uploads (`node/`), the node's monitor and worker split with a sandbox
per connection (`SPEC-node-split.md`), a controller that compiles and signs bundles (`controller/`), witnesses and the
collector (`witness/`), the offline verifier (`cmd/jumpcheck-verify`), an opener that makes auditor bundles from a
running fleet with a second person's approval (`opener/`), an OCSF export record, adapters that bring an existing
OpenSSH, Warpgate or Teleport bastion's own log into a witnessed log (`bastion/`), and a scripted demo as an auditor
bundle (`demo/`). Not built: the issuer and the client. Every case that gates 0.1.0 passes with evidence
(`data/cases.toml`, `docs/acceptance-criteria.md`).

History: Jumpcheck was incubated privately from December 2026, and this repository's history starts at its first
public export. The reasoning from before is kept as content rather than commits: the dated decision records
(`docs/decisions/`), the architecture decisions (`docs/adr/`), the evidence behind every passed case (`evidence/`,
pinned by hash in `data/cases.toml`) and `CHANGELOG.md`. From the first public commit on, the work happens here.

## Read first
- `SPEC-formats.md`: the signed formats and the node's checks; `SPEC-node-split.md` and `SPEC-opener.md`: the
  node's monitor and worker split and the opener; `docs/formats-model.md` is the
  one-page reading guide (trust chain, node state, check order).
- `docs/acceptance-criteria.md` and `data/cases.toml`: every case and its phase.
- `docs/adr/`: decisions. Key ones: 0005 tickets, 0006 evidence, 0010 tenancy, 0012 identity, 0014 telemetry,
  0015 data surfaces, 0016 browser access, 0017 frontend as an API client with a verifier, 0020 release staging.
- `docs/security.md`: what the security model covers and which cases guard it. `SECURITY.md`: reporting a weakness.
- `docs/data-protection/`: templates for the personal data in the evidence (ADR-0009).
- `ROADMAP.md`: what comes next.

Not in scope: NAC (RADIUS, TACACS+), session recording on the server, credential vaulting, an MCP gate.

## Layout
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
- `data/`: budgets, refuse list, dependencies, case registry.
- `brand/`: mark, wordmark, icons and the brand record (`brand/BRAND.md`).
- `tools/check.py`: fast gate (case registry in step, data files valid, no secrets or internal hosts); install the
  hooks once per clone with `python tools/install_hooks.py`. `tools/lint.py`: vet, tests, and the fuzz smoke.
