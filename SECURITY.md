# Security

## Reporting a weakness
Report privately, never in a public issue, pull request or discussion, through a private security advisory:
https://github.com/jumpcheck/jumpcheck/security/advisories/new

Include what you found, how to reproduce it, and the impact as you see it. We agree a disclosure timeline with you
before anything is made public, and credit you if you want it.

### Response targets
- We acknowledge a report within 5 working days.
- For a confirmed weakness we give you a fix or a plan with dates within 30 days.

These are targets for a small project, not guarantees; if we need longer we say so and why.

## Supported versions
| Version | Supported |
|---|---|
| 0.1.x (preview) | security fixes in the latest 0.1 patch release, best effort; not for production |
| older | no |

Jumpcheck is a pre-release: no version is yet recommended for production, and the formats may change before 1.0
(ADR-0020). The first supported release follows an outside security review.

## Scope
In scope: this repository's own code and how Jumpcheck composes its components. A weakness in an upstream component
goes to that project; tell us too if the composition makes it worse.

Out of scope here: the full threat model, the residual-risk register and any live deployment. They are kept with the
maintainer; ask privately if a report needs them. `docs/security.md` summarises what the security model covers and
which test cases guard it.

## How this repository is kept
- Hooks are never bypassed; the pre-commit and pre-push checks (`tools/check.py`, `go vet`, `go test`) are the gate.
- No private keys, tokens or internal host names in the repository (checked by `tools/check.py`).
- Public material carries security summaries only: no exploit steps or residual-risk details.
- Every new model or protocol change gets a prior-art review and an adversarial review before it is accepted (ADR).
- Releases are tagged and signed; each release publishes its SHA-256 sums and bills of materials.
- Dependencies are added only through an entry in `data/dependencies.toml` with a reason and an owner.
