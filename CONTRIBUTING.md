# Contributing to Jumpcheck

Thank you for looking. This page says what every change carries and how it moves.

## Before you start
- Open an issue first for anything beyond a typo: What, Why, Done when, References (the issue forms ask for it).
  "Done when" is what the pull request is checked against.
- A security weakness never goes in a public issue: see [SECURITY.md](SECURITY.md).
- Everything posted here is public at once and cannot be withdrawn. Leave out names, addresses, hosts and anything
  from a live system.

## Every change
- Keeps the gate green: `python tools/check.py && go vet ./... && go test ./...`. The pre-push hook in `.githooks/` runs it (install once per clone: `python tools/install_hooks.py`).
- One issue, one branch, one pull request, with `Closes #N`.
- Adds a changelog fragment, `changelog.d/<issue>.<section>.md`, instead of editing `CHANGELOG.md`
  ([changelog.d/README.md](changelog.d/README.md)).
- Comes with tests that fail without it.
- Says what happened, why, and what to do next in every error a user can meet.
- Design decisions go in `docs/adr/`, one record per decision.

## AI-assisted contributions
Welcome, when disclosed and understood by their author. Tick the AI-use level in the pull request template and add an
`Assisted-by: <tool>` trailer to commits an assistant helped write. The level tells the reviewer where to look harder;
it does not decide whether a change is accepted. The maintainer's own work is "Human-designed, AI-coded".

## Licence and contribution terms
Jumpcheck is licensed under EUPL-1.2. During the preview, outside code contributions are not merged yet: the contributor licence agreement is still under legal review. Issues, reports and discussion are welcome.

## Conduct
This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
