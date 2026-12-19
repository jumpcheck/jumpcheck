#!/usr/bin/env python3
"""Go lint and test gate: gofmt, go vet, go test, golangci-lint when installed; --fuzz adds the fuzz smoke.

Usage: python tools/lint.py [--fuzz] [--fuzztime 30s]
Runs from the pre-push hook (without --fuzz) and in CI. Every product package is vetted and tested (operator
2026-12-13: node/ and controller/ were not, and a flaky node test reached main); spikes/ and tools/ are excluded:
throw-away code and page tooling.
"""
import argparse, re, shutil, subprocess, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKGS = ["./api/...", "./ceremony/...", "./cmd/...", "./controller/...", "./data/...", "./formats/...", "./internal/...",
        "./node/...", "./opener/...", "./witness/..."]


def run(cmd):
    print("lint: " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=ROOT).returncode


def fuzz_targets():
    for test in (t for p in PKGS for t in sorted(ROOT.glob(p.split("/")[1] + "/**/*_test.go"))):
        for name in re.findall(r"^func (Fuzz\w+)\(", test.read_text(encoding="utf-8"), re.M):
            yield "./" + test.parent.relative_to(ROOT).as_posix(), name


def probe_free():
    """SR-20: the node built without the tag lacks the probe code; built with it, has it (so the check bites)."""
    import tempfile
    marker = b"node.probeAction"  # function names stay in the binary (pclntab), stripped or not
    with tempfile.TemporaryDirectory() as d:
        for tags, want in (([], False), (["-tags", "probe"], True)):
            exe = pathlib.Path(d) / ("node-probe" if tags else "node-release")
            if subprocess.run(["go", "build", *tags, "-o", str(exe), "./cmd/jumpcheck-node"], cwd=ROOT).returncode:
                return 1
            if (marker in exe.read_bytes()) != want:
                print(f"lint: the {'probe' if tags else 'release'} build {'lacks' if want else 'holds'} the probe code "
                      "(SR-20)", file=sys.stderr)
                return 1
    print("lint: release build holds no probe code (SR-20)", flush=True)
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fuzz", action="store_true", help="run every fuzz target for --fuzztime")
    ap.add_argument("--fuzztime", default="30s")
    # Go minimizes every new interesting input for up to 60 s by default and does not count those runs; in a short
    # smoke run one minimization took the rest of the time (the X3 finding, 2026-12-14).
    ap.add_argument("--fuzzminimizetime", default="2s")
    args = ap.parse_args()
    if not shutil.which("go"):
        print("lint: go not found; install Go to run the gate", file=sys.stderr)
        return 1
    fail = 0
    dirs = [p.split("/")[1] for p in PKGS]
    out = subprocess.run(["gofmt", "-l", *dirs], cwd=ROOT, capture_output=True, text=True)
    if out.returncode or out.stdout.strip():
        print("lint: gofmt would change:\n" + out.stdout + out.stderr, file=sys.stderr)
        fail = 1
    fail |= run(["go", "vet", *PKGS]) != 0
    fail |= run(["go", "test", *PKGS]) != 0
    # The node's suite again through the monitor and worker split (SPEC-node-split.md): both process models must
    # behave the same.
    # Worker processes and their sandbox need Linux: with namespaces where the host allows them, and with the uid
    # fallback.
    modes = ["1", "proc", "procuid"] if sys.platform.startswith("linux") else ["1"]
    for mode in modes:
        print(f"lint: JC_TEST_SPLIT={mode} go test ./node/", flush=True)
        fail |= subprocess.run(["go", "test", "-count=1", "./node/"], cwd=ROOT,
                               env={**__import__("os").environ, "JC_TEST_SPLIT": mode}).returncode != 0
    # The probe build (SPEC-node-split 10): it vets everywhere; its probes run inside sandboxed workers on Linux, with
    # the unconfined mode as the control. A release build holds no probe code (SR-20).
    fail |= run(["go", "vet", "-tags", "probe", "./node/..."]) != 0
    for mode in (["proc", "procuid", "procdev"] if sys.platform.startswith("linux") else []):
        print(f"lint: JC_TEST_SPLIT={mode} go test -tags probe ./node/", flush=True)
        fail |= subprocess.run(["go", "test", "-count=1", "-tags", "probe", "-run", "TestProbes", "./node/"], cwd=ROOT,
                               env={**__import__("os").environ, "JC_TEST_SPLIT": mode}).returncode != 0
    fail |= probe_free() != 0
    # V1: the independent verifier of logs and checkpoints, and its agreement with jumpcheck-verify.
    fail |= run([sys.executable, "verifiers/python/test_jcverify_logs.py"]) != 0
    fail |= run([sys.executable, "tools/test_export_public.py"]) != 0  # the public export: fail-closed, pinned
    fail |= run([sys.executable, "tools/changelog.py", "check"]) != 0
    fail |= run([sys.executable, "tools/logscan.py", "--selftest"]) != 0  # L3: the scanner still finds each kind
    fail |= run([sys.executable, "tools/budget.py"]) != 0  # P1: the node's counted budgets (CI runs lint.py on Linux, with idle RSS)
    if shutil.which("golangci-lint"):
        fail |= run(["golangci-lint", "run", *PKGS]) != 0
    else:
        print("lint: golangci-lint not installed here; skipped (.golangci.yml holds its settings)")
    if args.fuzz:
        for pkg, name in fuzz_targets():
            fail |= run(["go", "test", pkg, "-run", "^$", "-fuzz", f"^{name}$", "-fuzztime", args.fuzztime,
                         "-fuzzminimizetime", args.fuzzminimizetime]) != 0
    print("lint: ok" if not fail else "lint: FAILED", flush=True)
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
