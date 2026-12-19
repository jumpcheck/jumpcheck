#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Export the public repository from this one: an allowlist, file by file, each approved by its SHA-256.

  python tools/export_public.py status [--list]          every tracked file classified? approvals current?
  python tools/export_public.py approve PATH...          record the committed bytes of PATH as approved (read it first)
  python tools/export_public.py approve --tree DIR       approve a generated tree as a whole (vectors, vendored code)
  python tools/export_public.py export OUT               write the public tree to OUT (OUT must not exist)

Rules:
- Every tracked file is classified, public or private; a file in no class fails the export (fail-closed).
  Private entries may be globs; public entries are single files or whole approved trees, never a wildcard.
- An approval pins the committed bytes (HEAD): an edit to an approved file stops the export until it is read and
  approved again.
- Private wins: a file that matches a private entry is never exported, and a public entry it also matches is an error.
- The exported text is scanned with the gate's leak patterns, the held-back private patterns and the deny concepts
  (tools/check-private.toml, the JUMPCHECK_PRIVATE_PATTERNS secret); a hit deletes OUT, never leaving half an export.
- A public file under export/public/ is a public variant: it is exported without that prefix (the public CI and
  dependabot live there, inert in the private repository and its mirror). Its target may not also be exported.
- EXPORT.txt in OUT records the commit and every file's SHA-256, so a public commit traces to what was exported.

The manifest, data/public-manifest.toml, is itself private: it names what is held back.
Making the public git commit from OUT and pushing it are the maintainer's steps.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = "data/public-manifest.toml"
VARIANTS = "export/public/"


def target(path: str) -> str:
    """Where a public file lands in the export."""
    return path[len(VARIANTS):] if path.startswith(VARIANTS) else path


def die(msg: str, hint: str = "") -> None:
    print("export: " + msg + (("\n  next: " + hint) if hint else ""), file=sys.stderr)
    sys.exit(1)


def git(root: pathlib.Path, *args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, check=True).stdout


_BLOBS: dict[tuple[str, str], bytes] = {}


def committed(root: pathlib.Path) -> dict[str, str]:
    """path -> sha256 of the committed blob (HEAD), for every tracked file; one git process for all blobs."""
    listing = [e for e in git(root, "ls-tree", "-r", "-z", "HEAD").split(b"\0") if e]
    entries = []
    for e in listing:
        meta, name = e.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if kind == b"blob":
            entries.append((name.decode("utf-8"), oid.decode()))
    stdin = "".join(oid + "\n" for _, oid in entries).encode()
    raw = subprocess.run(["git", "cat-file", "--batch"], cwd=root, input=stdin, capture_output=True,
                         check=True).stdout
    out: dict[str, str] = {}
    pos = 0
    for name, oid in entries:
        nl = raw.index(b"\n", pos)
        size = int(raw[pos:nl].split()[2])
        data = raw[nl + 1: nl + 1 + size]
        pos = nl + 1 + size + 1
        _BLOBS[(str(root), name)] = data
        out[name] = hashlib.sha256(data).hexdigest()
    return out


def blob(root: pathlib.Path, name: str) -> bytes:
    if (str(root), name) not in _BLOBS:
        committed(root)
    return _BLOBS[(str(root), name)]


def tree_hash(files: dict[str, str], prefix: str, m: dict) -> str:
    """One digest over a tree: the sorted lines 'path sha256' of every file under prefix that is not private."""
    lines = [f"{p} {h}\n" for p, h in sorted(files.items())
             if p.startswith(prefix.rstrip("/") + "/") and not is_private(m, p)]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def load_manifest(root: pathlib.Path) -> dict:
    f = root / MANIFEST
    if not f.is_file():
        die(f"{MANIFEST} is missing", "create it with a private list and an empty [public] table")
    m = tomllib.loads(f.read_text(encoding="utf-8"))
    m.setdefault("private", [])
    m.setdefault("public", {})
    m.setdefault("public_tree", {})
    for p in m["public"]:
        if any(c in p for c in "*?["):
            die(f"{MANIFEST}: public entry {p!r} is a wildcard", "list public files one by one, or approve a tree")
    return m


def is_private(m: dict, path: str) -> bool:
    return any(fnmatch.fnmatchcase(path, g) or path.startswith(g.rstrip("/") + "/") for g in m["private"])


def tree_of(m: dict, path: str) -> str | None:
    for t in m["public_tree"]:
        if path.startswith(t.rstrip("/") + "/"):
            return t
    return None


def classify(root: pathlib.Path, m: dict) -> dict[str, list[str]]:
    files = committed(root)
    res: dict[str, list[str]] = {"private": [], "public": [], "stale": [], "unclassified": [], "conflict": []}
    stale_trees = {t for t, h in m["public_tree"].items() if tree_hash(files, t, m) != h}
    for path, h in sorted(files.items()):
        priv = is_private(m, path)
        tree = tree_of(m, path)
        if priv and path in m["public"]:
            res["conflict"].append(path)          # approved by name and held back: decide which
        elif priv:
            res["private"].append(path)
        elif path in m["public"]:
            res["public" if m["public"][path] == h else "stale"].append(path)
        elif tree:
            res["stale" if tree in stale_trees else "public"].append(path)
        else:
            res["unclassified"].append(path)
    for p in m["public"]:
        if p not in files:
            res["stale"].append(f"{p} (approved, no longer tracked)")
    seen: dict[str, str] = {}
    for p in res["public"] + res["stale"]:
        t = target(p)
        if t in seen:
            res["conflict"].append(f"{p} and {seen[t]} both export to {t}")
        seen[t] = p
    return res


def deny_patterns(root: pathlib.Path) -> list[tuple[str, re.Pattern]]:
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    try:
        import check  # noqa: E402  (the gate's own patterns, and its private ones)
        pats = list(check.LEAKS) + list(check.private_leaks())
    finally:
        sys.path.pop(0)
    f = root / "tools/check-private.toml"
    if f.is_file():
        for e in tomllib.loads(f.read_text(encoding="utf-8")).get("deny", []):
            pats.append((e["label"], re.compile(e["regex"], re.I)))
    return pats


GENERIC_LABELS = {"private key", "openssh key body", "age key", "token"}   # check.LEAKS, defined in tools/check.py


def scan(name: str, data: bytes, pats) -> list[str]:
    text = data.decode("utf-8", errors="replace")
    hits = []
    for label, rx in pats:
        if name == "tools/check.py" and label in GENERIC_LABELS:
            continue   # the gate states the generic patterns it checks for; everything else still applies to it
        for mt in rx.finditer(text):
            hits.append(f"{name}:{text.count(chr(10), 0, mt.start()) + 1}: {label}")
    return hits


def cmd_status(root: pathlib.Path, show: bool) -> int:
    m = load_manifest(root)
    r = classify(root, m)
    print("export status: " + ", ".join(f"{k} {len(v)}" for k, v in r.items()))
    bad = r["unclassified"] or r["stale"] or r["conflict"]
    for k in ("conflict", "stale", "unclassified"):
        for p in r[k][: None if show else 20]:
            print(f"  {k}: {p}")
        if not show and len(r[k]) > 20:
            print(f"  ... {len(r[k]) - 20} more {k} (--list shows all)")
    if bad:
        print("next: read each stale or unclassified file in full, then approve it or add it to the private list")
    return 1 if bad else 0


def cmd_approve(root: pathlib.Path, paths: list[str], tree: bool) -> int:
    f = root / MANIFEST
    m = load_manifest(root)
    files = committed(root)
    for p in paths:
        p = p.replace("\\", "/").rstrip("/")
        if is_private(m, p):
            die(f"{p} is on the private list", "remove it there first if it really is public")
        if tree:
            if not any(x.startswith(p + "/") for x in files):
                die(f"{p}: no committed files under it", "commit first; approvals pin HEAD")
            m["public_tree"][p] = tree_hash(files, p, m)
        else:
            if p not in files:
                die(f"{p} is not committed", "commit first; approvals pin HEAD")
            m["public"][p] = files[p]
    write_manifest(f, m)
    print(f"approved {len(paths)} {'tree(s)' if tree else 'file(s)'}")
    return 0


def q(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_manifest(f: pathlib.Path, m: dict) -> None:
    head = f.read_text(encoding="utf-8").split("\nprivate = [", 1)[0] if f.is_file() else ""
    out = [head.rstrip("\n"), "", "private = ["]
    out += [f"  {q(g)}," for g in m["private"]]
    out += ["]", "", "[public_tree]"]
    out += [f"{q(k)} = {q(v)}" for k, v in sorted(m["public_tree"].items())]
    out += ["", "[public]"]
    out += [f"{q(k)} = {q(v)}" for k, v in sorted(m["public"].items())]
    text = "\n".join(out).lstrip("\n") + "\n"
    tmp = f.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, f)


def cmd_export(root: pathlib.Path, out: pathlib.Path) -> int:
    if out.exists():
        die(f"{out} exists", "give a new directory; an export never writes over another")
    if git(root, "status", "--porcelain", "--untracked-files=no").strip():
        die("the working tree has uncommitted changes", "commit or stash; the export is made from HEAD")
    m = load_manifest(root)
    r = classify(root, m)
    if r["unclassified"] or r["stale"] or r["conflict"]:
        cmd_status(root, False)
        die("not every file is classified and approved", "run status, read, approve, then export again")
    pats = deny_patterns(root)
    hits: list[str] = []
    lines = [f"commit {git(root, 'rev-parse', 'HEAD').decode().strip()}", f"files {len(r['public'])}"]
    out.mkdir(parents=True)
    try:
        for p in r["public"]:
            data = blob(root, p)
            hits += scan(p, data, pats)
            dst = out / target(p)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {target(p)}")
        if hits:
            raise RuntimeError("\n  ".join(hits))
        (out / "EXPORT.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    except BaseException as exc:
        shutil.rmtree(out, ignore_errors=True)
        die(f"refused, nothing exported:\n  {exc}", "remove the text or move the file to the private list")
    print(f"exported {len(r['public'])} files to {out} (EXPORT.txt records the commit and the digests)")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status")
    s.add_argument("--list", action="store_true")
    a = sub.add_parser("approve")
    a.add_argument("--tree", action="store_true")
    a.add_argument("paths", nargs="+")
    e = sub.add_parser("export")
    e.add_argument("out")
    ap.add_argument("--root", default=str(ROOT), help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    root = pathlib.Path(args.root)
    if args.cmd == "status":
        return cmd_status(root, args.list)
    if args.cmd == "approve":
        return cmd_approve(root, args.paths, args.tree)
    return cmd_export(root, pathlib.Path(args.out))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
