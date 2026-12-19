# SQ4 probe: the verifier from one file, no network

Decision SQ4 (`docs/decisions/2026-12-06-operator-and-auditor-screens.md`) delivers the auditor page as one
self-contained HTML file named by its digest, on condition that the verifier runs from `file://` in current browsers.
This probe tests exactly that, with the real verifier: `cmd/wasmprobe` exposes `objects.VerifyAuditorBundle` to
JavaScript; `build.py` embeds the WebAssembly, Go's `wasm_exec.js`, the demo bundle and B612 in one HTML file with a
`<meta>` CSP that allows no network (`connect-src 'none'`, `worker-src blob:`, `'wasm-unsafe-eval'`).

    GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o tools/sq4probe/verifier.wasm ./cmd/wasmprobe
    python tools/sq4probe/build.py
    node tools/sq4probe/shoot.mjs cdp|bidi <browser exe> file:///<path>/jumpcheck-auditor-probe-<digest>.html out.png <profile dir>

Checks: opened from `file://`; a fetch is refused by the page's own policy; a worker starts from a Blob URL; the
verifier instantiates from embedded bytes; the demo bundle is accepted with its pin and refused (`genesis_mismatch`)
with a zero pin.

## Result (2026-12-06)

All six checks passed in headless Chrome 158, Edge 158 and Firefox, on Windows 11. The verifier is 7.1 MiB of
WebAssembly (Go, stripped); it instantiates in 10 to 60 ms and verifies the demo bundle (50 files) in 220 to 310 ms.
Screenshots in `shots/`. Not tested: Safari, and browsers under enterprise policies that restrict `file://`; the
folder picker and drag and drop (the probe embeds the bundle instead).
