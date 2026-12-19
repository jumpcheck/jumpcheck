#!/usr/bin/env python3
"""Fast repository gate (pre-commit and pre-push). Stdlib only. Exit 1 with reasons and the next step on failure."""
import hashlib
import os
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LEAKS = [
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("openssh key body", re.compile(r"b3BlbnNzaC1rZXktdjE")),
    ("age key", re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{50,}")),
    ("token", re.compile(r"(glpat-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
]
# Patterns that would themselves say what must stay private (hosts, paths, addresses) live outside the public tree:
# in tools/check-private.toml, which the public export holds back, and in the JUMPCHECK_PRIVATE_PATTERNS secret
# (one regular expression per line) for the public repository's CI.
PRIVATE_PATTERNS = "tools/check-private.toml"


def private_leaks() -> list[tuple[str, "re.Pattern[str]"]]:
    out = []
    f = ROOT / PRIVATE_PATTERNS
    if f.is_file():
        for e in tomllib.loads(f.read_text(encoding="utf-8")).get("pattern", []):
            out.append((e["label"], re.compile(e["regex"])))
    for line in os.environ.get("JUMPCHECK_PRIVATE_PATTERNS", "").splitlines():
        if line.strip():
            out.append(("private", re.compile(line.strip())))
    return out


def private_plan() -> str | None:
    """The phase plan's file name, from the private patterns file; None in the public repository."""
    f = ROOT / PRIVATE_PATTERNS
    if f.is_file():
        return tomllib.loads(f.read_text(encoding="utf-8")).get("plan")
    return None


SKIP = {"tools/check.py", PRIVATE_PATTERNS}
CASE_RE = re.compile(r"^- ([A-Z]\d+)[:,]", re.M)
GATE_RE = re.compile(r"^## Phase (\d)[a-z]?:.*?^Gate: (.+?)(?=\n\n|\n## |\Z)", re.M | re.S)
ID_RE = re.compile(r"\b([A-Z]\d+)(?:-([A-Z]\d+))?\b")


def tracked() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True)
    return [f for f in out.stdout.splitlines() if f and f not in SKIP]


def staged() -> dict[str, str]:
    """Staged blobs (what the commit will contain), read from the index, not the working tree."""
    names = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"], cwd=ROOT,
                           capture_output=True, text=True).stdout.split("\n")
    out = {}
    for n in filter(None, names):
        if n in SKIP:
            continue
        blob = subprocess.run(["git", "show", f":{n}"], cwd=ROOT, capture_output=True).stdout
        out[n] = blob.decode("utf-8", errors="replace")
    return out


def gate_ids(text: str) -> dict[str, int]:
    """Case ids named on each phase's Gate line in the phase plan, expanding ranges like Z1-Z5."""
    out: dict[str, int] = {}
    for m in GATE_RE.finditer(text):
        phase = int(m.group(1))
        for a, b in ID_RE.findall(m.group(2)):
            if b and a[0] == b[0]:
                for n in range(int(a[1:]), int(b[1:]) + 1):
                    out[f"{a[0]}{n}"] = phase
            else:
                out[a] = phase
    return out


def check_cases(errors: list[str]) -> None:
    ids = CASE_RE.findall((ROOT / "docs/acceptance-criteria.md").read_text(encoding="utf-8"))
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        errors.append(f"duplicate acceptance ids {dup}: renumber in docs/acceptance-criteria.md")
    cases = tomllib.loads((ROOT / "data/cases.toml").read_text(encoding="utf-8"))
    for i in sorted(set(ids) - set(cases)):
        errors.append(f"case {i} missing from data/cases.toml: add [{i}] with phase and status = \"open\"")
    for i in sorted(set(cases) - set(ids)):
        errors.append(f"data/cases.toml has {i}, not in docs/acceptance-criteria.md: remove it or add the case")
    pname = private_plan()
    plan = ROOT / pname if pname else None
    if plan is None or not plan.is_file():
        # the public repository has no phase plan (kept with the maintainer); the phases in data/cases.toml stand alone
        print("check: note: no phase plan here; phase gates not compared")
        gates = None
    else:
        gates = gate_ids(plan.read_text(encoding="utf-8"))
    for i in sorted(set(gates or {}) - set(ids)):
        errors.append(f"{pname} gate names {i}, which is not an acceptance case: fix the gate line")
    for i, c in cases.items():
        status = c.get("status")
        if status not in {"open", "pass", "fail", "n/a"}:
            errors.append(f"case {i}: status must be open|pass|fail|n/a")
        phase = c.get("phase")
        if not isinstance(phase, int):
            errors.append(f"case {i}: phase must be an integer")
        elif gates is not None and i not in gates:
            errors.append(f"case {i}: no {pname} gate requires it; add it to phase {phase}'s Gate line")
        elif gates is not None and gates[i] != phase:
            errors.append(f"case {i}: phase {phase} in data/cases.toml but {pname} gates it in phase {gates[i]}")
        if status == "pass":
            m = re.fullmatch(r"(.+)@([0-9a-f]{64})", str(c.get("evidence", "")))
            if not m:
                errors.append(f"case {i}: a pass needs evidence = \"<path>@<sha256>\"")
            else:
                f = ROOT / m.group(1)
                if not f.is_file() or hashlib.sha256(f.read_bytes()).hexdigest() != m.group(2):
                    errors.append(f"case {i}: evidence {m.group(1)} is missing or its sha256 differs")
                elif b"\r" in f.read_bytes():
                    # git stores text with LF (.gitattributes): a CR here means the hash is of bytes no clone has
                    errors.append(f"case {i}: evidence {m.group(1)} has CR line ends; write it with LF and rehash")


def check_data(errors: list[str]) -> None:
    budgets = tomllib.loads((ROOT / "data/budgets.toml").read_text(encoding="utf-8"))
    for key in ("binary_bytes_max", "idle_rss_bytes_max", "total_modules_max"):
        if not isinstance(budgets.get("node", {}).get(key), int):
            errors.append(f"data/budgets.toml: [node] {key} must be an integer")
    refuse = tomllib.loads((ROOT / "data/refuse-list.toml").read_text(encoding="utf-8")).get("refuse", [])
    if not refuse or any(not r.get("what") or not r.get("why") for r in refuse):
        errors.append("data/refuse-list.toml: every [[refuse]] needs what and why")
    tomllib.loads((ROOT / "data/dependencies.toml").read_text(encoding="utf-8"))
    doc = ROOT / REFUSE_DOC
    if not doc.exists() or doc.read_text(encoding="utf-8") != render_refuse_doc():
        errors.append(f"{REFUSE_DOC} is not what data/refuse-list.toml renders to: run python tools/check.py --write")
    check_counters(errors)


REFUSE_DOC = "docs/refuse-list.md"


def render_refuse_doc() -> str:
    """The documentation of the refuse list, rendered from the one data file the compiler embeds (case K4)."""
    refuse = tomllib.loads((ROOT / "data/refuse-list.toml").read_text(encoding="utf-8")).get("refuse", [])
    lines = [
        "# What the bundle compiler refuses",
        "",
        "Rendered from `data/refuse-list.toml` by `python tools/check.py --write`; do not edit by hand. The compiler",
        "(`ceremony/policy.go`) embeds the same file, so this page and the compiler cannot disagree (case K4).",
        "",
        "A target on a listed TCP port is refused whatever its rule kind. An entry without ports is refused by what",
        "it is: a UDP address, or an `rdp` target without `nla_tls = true`.",
        "",
        "| Refused | TCP ports | Why |",
        "|---|---|---|",
    ]
    for r in refuse:
        ports = ", ".join(str(p) for p in r.get("ports", [])) or "-"
        lines.append(f"| {r['what']} | {ports} | {r['why']} |")
    return "\n".join(lines) + "\n"


COUNTER_NAME = re.compile(r"^[a-z][a-z0-9_]{0,47}$")


def check_counters(errors: list[str]) -> None:
    """data/counters.toml: the heartbeat counter registry SPEC-formats 8 refers to."""
    where = "data/counters.toml"
    counters = tomllib.loads((ROOT / where).read_text(encoding="utf-8")).get("counter", [])
    codes = set(re.findall(r'=\s*"([a-z0-9_]+)"', (ROOT / "formats/reason/reason.go").read_text(encoding="utf-8")))
    if not counters or len(counters) > 48:
        errors.append(f"{where}: needs 1 to 48 counters (the heartbeat allows at most 48), has {len(counters)}")
    seen: set[str] = set()
    claimed: dict[str, str] = {}
    for c in counters:
        name, kind = c.get("name", ""), c.get("kind")
        if not COUNTER_NAME.match(name) or name in seen:
            errors.append(f"{where}: counter name {name!r} is malformed or repeated")
        seen.add(name)
        if kind not in ("verdict", "event", "preauth") or not isinstance(c.get("detection"), str):
            errors.append(f"{where}: {name}: kind must be verdict, event or preauth, and detection a string")
        reasons = c.get("reason", [])
        if (kind == "verdict") != bool(reasons):
            errors.append(f"{where}: {name}: a verdict counter needs reason codes, and only a verdict counter has them")
        for r in reasons:
            if r not in codes:
                errors.append(f"{where}: {name}: reason {r!r} is not a code in formats/reason")
            elif r in claimed:
                errors.append(f"{where}: reason {r!r} is counted by both {claimed[r]} and {name}")
            claimed[r] = name


def check_leaks(errors: list[str]) -> None:
    texts: dict[str, str] = {}
    for name in tracked():
        path = ROOT / name
        if path.is_file():
            texts[name] = path.read_bytes().decode("utf-8", errors="replace")
    for name, text in staged().items():
        texts[f"{name} (staged)"] = text
    patterns = LEAKS + private_leaks()
    for name, text in texts.items():
        for label, rx in patterns:
            for m in rx.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                errors.append(f"{name}:{line}: {label} pattern: remove it (secrets via the secret store, "
                              "hosts as placeholders)")


def check_xcrypto(errors: list[str]) -> None:
    """third_party/x-crypto is upstream plus the one patch (ADR-0002): never edited by hand."""
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "xcrypto_sync.py"), "--check"], cwd=ROOT,
                       capture_output=True, text=True)
    out = (r.stdout + r.stderr).strip()
    if r.returncode == 0:
        return
    if "not in the module cache" in out:
        print(f"check: note: {out} (third_party/x-crypto not compared)")
        return
    errors.append(f"{out}: rerun python tools/xcrypto_sync.py and review the diff")


def check_explainer(errors: list[str]) -> None:
    """The explainer page states the register's own count, and the built page carries it."""
    d = ROOT / "docs/ux/explainer"
    status = tomllib.loads((d / "explainer.toml").read_text(encoding="utf-8"))["status"]
    cases = tomllib.loads((ROOT / "data/cases.toml").read_text(encoding="utf-8"))
    scope = [c for c in cases.values() if c.get("phase") in status["phases"]]
    passed = sum(1 for c in scope if c.get("status") == "pass")
    if (status["passed"], status["total"]) != (passed, len(scope)):
        errors.append(f"docs/ux/explainer/explainer.toml: [status] says {status['passed']} of {status['total']}, "
                      f"data/cases.toml has {passed} of {len(scope)} in phases {status['phases']}: update passed, "
                      f"total and asof, then rebuild the page")
    elif f">{passed} of {len(scope)}<" not in (d / "index.html").read_text(encoding="utf-8"):
        errors.append("docs/ux/explainer/index.html does not show the count in explainer.toml: rebuild it "
                      "with the explainer build tool (see explainer.toml)")


def check_boms(errors: list[str]) -> None:
    """docs/crypto.toml covers every use of public-key cryptography and TLS, and no runtime AI goes unlisted
    (tools/bom.py check; the CBOM and AIBOM of a release are made from these)."""
    sys.path.insert(0, str(ROOT / "tools"))
    import bom  # noqa: E402
    errors.extend("boms: " + e for e in bom.crypto_check.check(ROOT) + bom.check_ai(ROOT))


def main() -> int:
    if sys.argv[1:] == ["--write"]:
        (ROOT / REFUSE_DOC).write_text(render_refuse_doc(), encoding="utf-8", newline="\n")
        print("wrote", REFUSE_DOC)
        return 0
    errors: list[str] = []
    for step in (check_cases, check_data, check_explainer, check_leaks, check_xcrypto, check_boms):
        try:
            step(errors)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"{step.__name__}: {exc}")
    if errors:
        print("check: FAILED", *errors, sep="\n  ")
        print("Fix the items above; never bypass with --no-verify.")
        return 1
    print("check: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
