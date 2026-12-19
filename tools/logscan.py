#!/usr/bin/env python3
"""L3: no ticket, certificate, key or token in debug and operational logs.

Usage:
  python tools/logscan.py --run            run every product package's tests verbosely, then scan their output
  python tools/logscan.py FILE...          scan log files (for example a lab run's node logs)
  python tools/logscan.py --run FILE...    both

Two kinds of finding:
  shape   text that has the form of a secret object: a PEM or OpenSSH private key, an SSH signature, an OpenSSH
          certificate (as a key line or as its base64 blob), a ticket container or route, a bearer token;
  value   the secret of a known test key: every derivation label in spec/vectors/keys/keys.json plus the key names
          written literally in the code, each seed searched as hex and as base64 (standard and URL-safe). A Go
          ed25519 private key is the seed followed by the public key, so this also finds a whole private key.
Public keys and fingerprints are not secrets and are not reported. A finding prints the file, the line and the rule,
never the matched text. Exit 0 = clean, 1 = findings, 2 = the scan could not run.

Limits: tokens are found by their Bearer form and the development token shape only; keys with a name built at run
time and not in keys.json are found by shape only; logs the tests do not print (a callback that discards them) are
not seen here and are covered by the lab run's node logs.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import lint  # noqa: E402  (one list of product packages)

KEY_LABEL_PREFIXES = {"Ed": "jumpcheck-test-key-v1:", "SK": "jumpcheck-test-key-v1:",
                      "X25519": "jumpcheck-test-x25519-v1:"}


def b64_forms(raw: bytes) -> list[str]:
    """The base64 text that raw produces at each of the three alignments, trimmed to the stable middle."""
    out = []
    for pad in range(3):
        enc = base64.b64encode(b"\0" * pad + raw).decode()
        body = enc[-(-8 * pad // 6):8 * (pad + len(raw)) // 6]  # only the characters raw alone decides
        if len(body) >= 16:
            out.append(body)
    return out


def shape_rules() -> list[tuple[str, re.Pattern]]:
    rules = [
        ("private key (PEM or OpenSSH)", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
        ("SSH signature (SSHSIG armour)", re.compile(r"-----BEGIN SSH SIGNATURE-----")),
        ("OpenSSH certificate", re.compile(r"[a-z0-9.-]+-cert-v01@openssh\.com\s+AAAA[A-Za-z0-9+/]{40}")),
        ("ticket container or route", re.compile(r"jumpcheck-(ticket-container|route)-v1")),
        ("bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}")),
        ("development token", re.compile(r"\b[a-z]+-dev-token-[0-9a-z]{8,}")),
    ]
    for name, raw in (("OpenSSH certificate (base64 blob)", b"-cert-v01@openssh.com"),
                      ("ticket container (base64)", b"jumpcheck-ticket-container-v1"),
                      ("route (base64)", b"jumpcheck-route-v1")):
        rules.append((name, re.compile("|".join(re.escape(f) for f in b64_forms(raw)))))
    return rules


def key_labels() -> set[str]:
    labels = set()
    kj = ROOT / "spec" / "vectors" / "keys" / "keys.json"
    try:
        for k in json.loads(kj.read_text(encoding="utf-8"))["keys"]:
            labels.add(k["derivation"])
    except (OSError, KeyError, ValueError) as e:
        raise SystemExit(f"logscan: cannot read {kj}: {e}. Next: regenerate the vectors (go run ./cmd/vecgen)")
    lit = re.compile(r'\.(Ed|SK|X25519)\("([^"]+)"')
    for pkg in lint.PKGS:
        for f in (ROOT / pkg.split("/")[1]).rglob("*.go"):
            for kind, name in lit.findall(f.read_text(encoding="utf-8", errors="replace")):
                labels.add(KEY_LABEL_PREFIXES[kind] + name)
    return labels


def value_rule(labels: set[str]) -> re.Pattern:
    forms = set()
    for label in labels:
        seed = hashlib.sha256(label.encode()).digest()
        forms.add(seed.hex())
        forms.add(seed.hex().upper())
        for f in b64_forms(seed):
            forms.add(f)
            forms.add(f.replace("+", "-").replace("/", "_"))
    return re.compile("|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True)))


def scan(path: Path, rules) -> list[str]:
    found = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            for name, rx in rules:
                if rx.search(line):
                    found.append(f"{path}:{n}: {name}")
    return found


def run_tests(out: Path) -> int:
    cmd = ["go", "test", "-count=1", "-v", *lint.PKGS]
    print("logscan: " + " ".join(cmd), flush=True)
    with out.open("w", encoding="utf-8") as fh:
        rc = subprocess.run(cmd, cwd=ROOT, stdout=fh, stderr=subprocess.STDOUT, env=os.environ).returncode
    return rc


def selftest(rules) -> int:
    """Each rule must find a planted sample of its own kind, and a clean log must give nothing."""
    nul = bytes(1)
    seed = hashlib.sha256(b"jumpcheck-test-key-v1:agent-a-node-1").digest()
    cert = base64.b64encode(nul * 3 + b"\x1cssh-ed25519-cert-v01@openssh.com" + bytes(40)).decode()
    planted = {
        "private key (PEM or OpenSSH)": "-----BEGIN OPENSSH " + "PRIVATE KEY-----",  # assembled: no key material
        "SSH signature (SSHSIG armour)": "-----BEGIN SSH SIGNATURE-----",
        "OpenSSH certificate": "ssh-ed25519-cert-v01@openssh.com " + cert,
        "OpenSSH certificate (base64 blob)": "cert=" + cert,
        "ticket container or route": '{"typ":"jumpcheck-ticket-container-v1"}',
        "ticket container (base64)": base64.b64encode(b'{"typ":"jumpcheck-ticket-container-v1"}').decode(),
        "route (base64)": base64.b64encode(b'xx{"typ":"jumpcheck-route-v1"}').decode(),
        "bearer token": "Authorization: Bearer abcdefghijklmnop",
        "development token": "token erin-dev-token-0123456789",
        "seed of a test key": "priv=" + base64.b64encode(nul + seed + bytes(32)).decode(),
    }
    clean = "\n".join([
        "2026/12/13 08:10:57 node node-1 listening on 10.0.1.10:22",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDzgkkE6QhNr9toc3ZJhZ9D65XWkvdJaV7KsKtlmZLxQ",
        '{"refused":"clock_regress","src":"10.0.9.5"}'])
    bad = 0
    for name, rx in rules:
        if name not in planted:
            print(f"logscan selftest: no sample for rule {name}")
            bad = 1
        elif not rx.search(planted[name]):
            print(f"logscan selftest: rule {name} missed its sample")
            bad = 1
        if rx.search(clean):
            print(f"logscan selftest: rule {name} fired on a clean log")
            bad = 1
    print("logscan selftest: ok" if not bad else "logscan selftest: FAILED")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", action="store_true", help="run the product tests verbosely and scan their output")
    ap.add_argument("--selftest", action="store_true", help="check every rule against planted samples and exit")
    ap.add_argument("files", nargs="*", type=Path)
    a = ap.parse_args()
    labels = key_labels()
    rules = shape_rules() + [("seed of a test key", value_rule(labels))]
    if a.selftest:
        return selftest(rules)
    if not a.run and not a.files:
        ap.error("give --run, files, or both")
    targets = list(a.files)
    with tempfile.TemporaryDirectory(prefix="jc-logscan-") as tmp:
        if a.run:
            out = Path(tmp) / "go-test-v.log"
            if run_tests(out) != 0:
                print("logscan: the test run failed; scanning its output anyway (tail below)", file=sys.stderr)
                print("".join(out.read_text(encoding="utf-8", errors="replace").splitlines(True)[-15:]),
                      file=sys.stderr)
            targets.append(out)
        missing = [str(t) for t in targets if not t.is_file()]
        if missing:
            print("logscan: not a file: " + ", ".join(missing), file=sys.stderr)
            return 2
        lines = sum(1 for t in targets for _ in t.open(encoding="utf-8", errors="replace"))
        found = [f for t in targets for f in scan(t, rules)]
        print(f"logscan: {len(targets)} file(s), {lines} lines, {len(labels)} test keys, {len(rules)} rules: "
              f"{len(found)} finding(s)")
        for f in found[:200]:
            print("  " + f)
        if found and a.run:
            keep = ROOT / "lab" / "work" / "logscan-go-test-v.log"
            keep.parent.mkdir(parents=True, exist_ok=True)
            keep.write_bytes((Path(tmp) / "go-test-v.log").read_bytes())
            print(f"logscan: test output kept in {keep.relative_to(ROOT)} (ignored by git) to read the findings")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
