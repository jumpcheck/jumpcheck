# UX demo run

Plays Day 0 of the walkthrough fleet (Noordkust Zuivel, a fictional fleet) with the real
`jumpcheck-ceremony` and `jumpcheck-verify` binaries, records every terminal exchange, and renders each scene as a
screenshot. `simtoken` stands in for the security keys (deterministic demo keys, never for real use).

    go build -o <work>/bin/ ./tools/uxdemo/simtoken ./cmd/jumpcheck-ceremony ./cmd/jumpcheck-verify
    cp tools/uxdemo/*.py tools/uxdemo/shoot.mjs <work>/; cd <work>
    python drive.py                       # ceremony scenes -> transcript.json
    python drive3.py                      # audit scene (needs bundle/auditor-bundle from the auditor e2e tar)
    python render.py transcript.json shots && node shoot.mjs <chrome.exe> shots prof

Findings of the first run: `docs/ux/ux-run-2026-12-09.md`.
