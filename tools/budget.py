#!/usr/bin/env python3
"""Measure the node against data/budgets.toml (case P1): binary size, module counts and, on Linux, idle RSS.

    python tools/budget.py [--budgets FILE]

Builds cmd/jumpcheck-node for linux/amd64 as a release would (static, trimmed, stripped) and compares it with the
ceilings in [node]. Exit status 1 when a ceiling is exceeded, 2 when the build fails. Idle RSS is measured only on
Linux, where the binary can run; elsewhere the line says so and the run is not a full P1 run. --budgets reads the
ceilings from another file (to show the failing path without touching the committed one).
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE = "./cmd/jumpcheck-node"


def go(*args: str, env: dict[str, str] | None = None) -> str:
    out = subprocess.run(["go", *args], cwd=ROOT, env={**os.environ, **(env or {})}, capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stderr, file=sys.stderr)
        sys.exit(2)
    return out.stdout


def idle_rss(binary: Path) -> int | None:
    """VmRSS of the node, three seconds after it starts serving the lab kit's node-1 on a loopback port.

    The node runs as deployed: records sealed into its own log (the default since 2026-12-12), workers sandboxed
    (namespaces, or the uid fallback where the host refuses them), and egress bound to loopback because the
    topology's egress address does not exist on the measuring host."""
    if not sys.platform.startswith("linux") or not (ROOT / "cmd/labkit").is_dir():
        return None  # the lab kit is kept with the maintainer; the public repository skips this measurement
    with tempfile.TemporaryDirectory() as kit:
        go("run", "./cmd/labkit", "-out", kit)
        node = Path(kit) / "nodes" / "node-1"
        logdir = Path(kit) / "log"
        logdir.mkdir()
        proc = subprocess.Popen([str(binary), "-config", str(node / "node.json"), "-hostkey", str(node / "hostkey"),
                                 "-listen", "127.0.0.1:0", "-log", str(logdir), "-logkey", str(node / "logkey"),
                                 "-egress-bind", "127.0.0.1", "-worker-uid", "65534:65534"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(3)
            if proc.poll() is not None:
                err = (proc.stderr.read() if proc.stderr else "").strip().splitlines()[-3:]
                print("budget: the node did not stay up for the RSS measurement; it said:", file=sys.stderr)
                for line in err:
                    print("  " + line, file=sys.stderr)
                print("Next: start it the same way by hand (tools/budget.py idle_rss) and fix the flags or the kit",
                      file=sys.stderr)
                sys.exit(2)
            for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
        finally:
            proc.kill()
            proc.wait()
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="Measure the node against its committed budgets (case P1).")
    ap.add_argument("--budgets", type=Path, default=ROOT / "data/budgets.toml", help="ceilings file")
    args = ap.parse_args()
    budget = tomllib.loads(args.budgets.read_text(encoding="utf-8"))["node"]
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "jumpcheck-node"
        go("build", "-trimpath", "-ldflags", "-s -w", "-o", str(binary), NODE,
           env={"GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"})
        size = binary.stat().st_size
        rss = idle_rss(binary)
    env = {"GOOS": "linux", "GOARCH": "amd64"}
    main_mod = go("list", "-m", env=env).strip()
    mods = {m for m in go("list", "-deps", "-f", "{{with .Module}}{{.Path}}{{end}}", NODE, env=env).split()
            if m != main_mod}
    direct = {m for m in go("list", "-deps", "-f",
                            "{{if and .Module (not .Module.Indirect)}}{{.Module.Path}}{{end}}", NODE, env=env).split()
              if m != main_mod}
    rows = [("binary bytes (linux/amd64, stripped)", size, budget["binary_bytes_max"]),
            ("direct modules linked", len(direct), budget["direct_modules_max"]),
            ("total modules linked", len(mods), budget["total_modules_max"])]
    if rss is not None:
        rows.append(("idle RSS bytes", rss, budget["idle_rss_bytes_max"]))
    over = False
    for name, got, ceiling in rows:
        bad = got > ceiling
        over = over or bad
        print(f"{'OVER' if bad else 'ok  '}  {name}: {got} (ceiling {ceiling})")
    if rss is None:
        print("skip  idle RSS: measured on Linux only; this is not a full P1 run")
    if over:
        print("budget: FAILED: cut the node down or have the owner raise the ceiling in data/budgets.toml")
        return 1
    print("budget: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
