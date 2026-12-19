# Auditor page

The auditor screen of `docs/ux/operator-and-auditor-screens.md` section 6, built as decided (SQ4 to SQ8): one
self-contained HTML file named by its digest, opened from disk, with the verifier (`cmd/auditor-wasm`, the same
`formats/` code as `jumpcheck-verify`) as WebAssembly in a Web Worker. The page's CSP allows no network; its one
executable script is pinned by hash. Bundle content is only inserted as text.

    python tools/auditorpage/build.py [--version X.Y.Z]   # -> out/auditor/jumpcheck-auditor-<digest>.html (+ .sha256)
    node tools/auditorpage/e2e.mjs cdp|bidi <browser exe> file:///<page> <bundle dir> <bundle.tar> <genesis> <shots dir> <profile dir>

Sources: `web/auditor/` (index.html shell, app.js, worker.js, app.css). The built file is not committed (11.6 MiB);
build it from a tagged commit and publish it with its sha256, so an auditor can check the file they open.

The page: load the bundle by folder, .tar or drag and drop; type the genesis pin (read back in groups of 4; saved
pins stay in the browser and are never filled in from a bundle); verify with live step progress; on accept the
tabs Summary, Checkpoints, Access ledger, Approver decisions, Release (with Check my receipts: logged, pending or
unlogged), Notes and Files; on refusal the step, the plain reason, the code and the location, nothing from the
bundle, and for `genesis_mismatch` the first 8 hex characters of both digests. Save report and the command to
reproduce with `jumpcheck-verify`.

## Walkthrough fixes (2026-12-09, J12)

The Summary tab opens with "What you can rely on" in plain words: the accesses and their dates, the approvals, the
witnesses by name (declared by the fleet), node coverage from the verified topology ("Nodes in this fleet: 3.
Covered: 2 (node-1, node-3). Not covered: node-2.", marked when a node is missing) and custody, with a glossary
behind "What do these words mean?". The verdict says the pin matched in all 16 groups; a pin mismatch says that
only a full match counts. "What this does not prove" names uncovered nodes and what was changed on the target, and
words the ctl log limit without accusing anyone. The saved report adds coverage, witnesses and custody. The
verifier report (`formats/objects` AuditReport) gained `Nodes`, `Custody` and `WitnessNames` for this.
E2E: the accept scenario now also checks the coverage line and the pin sentence; the wrong-pin scenario derives
the expected prefix from the pin argument (it had hard-coded the genesis of an older demo). Chrome and Edge 6 of 6.

## End-to-end result (2026-12-06)

Six scenarios, all passed in headless Chrome 158, Edge 158 and Firefox (Windows 11), page opened from `file://`:
the page loads and its policy refuses a fetch; the demo bundle loaded as a folder is accepted, its ledger shows
alice and both approvers, the release receipt checks as logged and a junk file as a failed check; the same bundle
as a .tar is accepted; a zero pin is refused at step 2 with both 8-hex prefixes and not the full genesis; an
unlisted file is refused at step 1 naming the file; at 390 px wide nothing scrolls sideways. Screenshots in
`shots/`.

Not covered yet: the real folder picker and drag and drop are driven through test hooks (`window.jcTest`), not
the browser's own dialogs; Safari; a screen-reader pass (the markup uses tab roles, `aria-current`, a live region
and focus on the verdict heading, but no assistive technology was run); the access ledger shows one row per hop,
not grouped per ticket as the design note asks.
