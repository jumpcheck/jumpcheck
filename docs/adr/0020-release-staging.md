# ADR-0020: v0.1.0 is a labelled preview; outside review, release soak and two builders gate the first supported release
Status: accepted (operator, 2026-12-12, on the roadmap review of the same day). Amends the release plan (the 2026-12-11
decision and phase 6) and ADR-0008 (reproducible builds compared across two builders before a release).

## Context
The roadmap review of 2026-12-12 found that one gate
carried everything: all 65 cases of phases 1 to 3 and the whole of phase 6 (outside review, 72 h soak on the release
build, two-builder reproducibility, SBOM, data-protection templates, licence, public export). Of the 32 open cases, 19
need lab time, and the plan had no checkpoint in between.

The prior art: WireGuard, age, cosign, Teleport and Sigsum each shipped a
labelled pre-release first; where the timing is known (Teleport) the outside audit came before the production
recommendation, not before the first tag; formats changed during the pre-release period, announced beforehand.
Semantic Versioning says that below 1.0 anything may change. No SLSA level requires reproducible builds; comparing two
builders is stricter than SLSA asks. Some of these facts were not verified.

## Decision
1. **v0.1.0 is a preview.** Its README, release notes and binaries' version output say "pre-release, not for
   production; formats and interfaces may change before 1.0, each change versioned". The CRA testing-period wording
   (article 4(3)) is matched by that notice; whether it applies is not settled.
2. **Its gate** is the cases of phases 1b, 1c, 2 and 3 (`docs/acceptance-criteria.md`), plus: one deterministic build with
   published hashes and an SBOM, a signed tag, EUPL-1.2, the public export without internal material, a public
   security policy with a private reporting route, and the operator's OK.
3. **The first supported release** (the release the README first recommends for production; its number is decided
   then) carries what moves out of v0.1.0: the outside review or audit, the 72 h soak on the release build, and the
   two-builder digest comparison (case P2, moved from phase 2 to phase 6).
4. **What stays on v0.1.0 because it makes the claim true:** tickets and paths (T), evidence that verifies offline
   (V, Q), the monitor model and sandbox (P3 to P7), and the hostile-input soak X4 (crashes and memory growth under
   attack are correctness, not polish).
5. **Milestones with dates** between now and the tag.

## Consequences
- The v0.1.0 scope is 64 cases (P2 leaves it); the explainer's status and `tools/check.py` follow.
- ADR-0008's "compared across two builders before a release" now reads "before the first supported release"; every
  release stays reproducible from one builder, with its hashes published.
- The never-cut list is unchanged: it binds v1, and v0.1.0 comes before v1.
- Risk accepted: v0.1.0 ships without an independent review. The notice says so, and `SECURITY.md` states it.

## Changelog
- 2026-12-12: accepted.
