"""Build the auditor page (decision SQ4): one self-contained HTML file named by its digest.

    python tools/auditorpage/build.py [--version 0.1.0]

Compiles cmd/auditor-wasm, inlines it with Go's wasm_exec.js, the worker, the app, the stylesheet, the B612 fonts
and the mark, and writes out/auditor/jumpcheck-auditor-<first 16 hex of sha256>.html plus a .sha256 file. The
page's CSP allows no network; its one executable script is pinned by hash.
"""
import argparse
import base64
import hashlib
import os
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
WEB = REPO / "web" / "auditor"
OUT = REPO / "out" / "auditor"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="0.1.0-dev")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    wasm_path = OUT / "verifier.wasm"
    env = dict(os.environ, GOOS="js", GOARCH="wasm")
    r = subprocess.run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(wasm_path), "./cmd/auditor-wasm"],
                       cwd=REPO, env=env)
    if r.returncode:
        return r.returncode
    goroot = subprocess.run(["go", "env", "GOROOT"], capture_output=True, text=True, check=True).stdout.strip()
    wasm_exec = (pathlib.Path(goroot) / "lib" / "wasm" / "wasm_exec.js").read_text(encoding="utf-8")
    worker = wasm_exec + "\n" + (WEB / "worker.js").read_text(encoding="utf-8")
    app = (WEB / "app.js").read_text(encoding="utf-8")
    for name, text in (("worker", worker), ("app", app)):
        if "</script" in text.lower():
            sys.exit(f"{name} contains </script; it cannot be inlined")

    def mark(name: str) -> str:
        svg = (REPO / "brand" / name).read_text(encoding="utf-8").strip()
        return svg.replace("<svg ", '<svg aria-hidden="true" focusable="false" ', 1)

    b64 = lambda p: base64.b64encode(p.read_bytes()).decode()
    app_hash = base64.b64encode(hashlib.sha256(app.encode("utf-8")).digest()).decode()
    csp = ("default-src 'none'; script-src 'sha256-" + app_hash + "' 'wasm-unsafe-eval'; worker-src blob:; "
           "style-src 'unsafe-inline'; font-src data:; img-src 'none'; connect-src 'none'; form-action 'none'; "
           "base-uri 'none'")
    html = (WEB / "index.html").read_text(encoding="utf-8")
    parts = {
        "CSP": csp, "VERSION": a.version, "CSS": (WEB / "app.css").read_text(encoding="utf-8"),
        "FONT400": b64(REPO / "brand" / "fonts" / "b612-latin-400.ttf"),
        "FONT700": b64(REPO / "brand" / "fonts" / "b612-latin-700.ttf"),
        "MARK_LIGHT": mark("mark-small.svg"), "MARK_DARK": mark("mark-small-dark.svg"),
        "WORKER": worker, "WASM": b64(wasm_path), "APP": app,
    }
    for k, v in parts.items():
        assert html.count("{{" + k + "}}") == 1, k
        html = html.replace("{{" + k + "}}", v)
    data = html.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    for old in OUT.glob("jumpcheck-auditor-*.html"):
        old.unlink()
    name = f"jumpcheck-auditor-{digest[:16]}.html"
    (OUT / name).write_bytes(data)
    (OUT / (name + ".sha256")).write_text(f"{digest}  {name}\n", encoding="utf-8", newline="\n")
    print(f"{OUT / name}  {len(data) // 1024} KiB  sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
