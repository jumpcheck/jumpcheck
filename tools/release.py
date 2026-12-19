#!/usr/bin/env python3
"""Reproducible release builds: binaries, one CycloneDX SBOM per binary, the CBOM and AIBOM, SHA256SUMS, a build record.

  python tools/release.py build --version 0.1.0 [--out out/release] [--allow-dirty]
  python tools/release.py compare A/release.json B/release.json   # two builders, same commit: digests must match
  python tools/release.py verify out/release/0.1.0                  # recompute every digest against SHA256SUMS

The build refuses a dirty tree (the binaries embed the commit and a "modified" flag), pins nothing it cannot see
(the Go version is recorded, and compare refuses records from different Go versions), and builds with
CGO_ENABLED=0, -trimpath and an empty build id, so two machines on the same commit and Go version produce identical
bytes. The CBOM and AIBOM come from docs/crypto.toml and docs/ai.toml (tools/bom.py); the build refuses to finish
while either inventory has a finding or the three kinds do not describe this version. The release record is not the signed release manifest: that object is not specified in SPEC-formats.md yet
(ADR-0008 R3), and signing stays an operator step with the release key.
"""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
# what v0.1.0 ships (operator decision 2026-12-11): the node, the verifier, the controller
TARGETS = {
    "jumpcheck-node": [("linux", "amd64"), ("linux", "arm64")],
    "jumpcheck-verify": [("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64"), ("darwin", "arm64")],
    "jumpcheck-controller": [("linux", "amd64"), ("linux", "arm64")],
}


def die(msg, hint=""):
    print("release: " + msg + (("\n  next: " + hint) if hint else ""), file=sys.stderr)
    sys.exit(1)


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_atomic(path, data):
    path = pathlib.Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        pathlib.Path(tmp).unlink(missing_ok=True)
        raise


def build_info(binary):
    """`go version -m`: main module, dependencies with their sums, and build settings."""
    out = subprocess.run(["go", "version", "-m", str(binary)], capture_output=True, text=True, check=True).stdout
    info = {"go": "", "path": "", "main": None, "deps": [], "settings": {}}
    for line in out.splitlines():
        f = line.strip().split("\t")
        if not line.startswith("\t"):
            info["go"] = line.split(": ", 1)[-1].strip()
        elif f[0] == "path":
            info["path"] = f[1]
        elif f[0] == "mod":
            info["main"] = {"path": f[1], "version": f[2] if len(f) > 2 else ""}
        elif f[0] == "dep":
            info["deps"].append({"path": f[1], "version": f[2], "sum": f[3] if len(f) > 3 else ""})
        elif f[0] == "build" and "=" in f[1]:
            k, v = f[1].split("=", 1)
            info["settings"][k] = v
    return info


def sbom(name, version, digest, info):
    """CycloneDX 1.6 JSON: the binary, the Go toolchain, and every module linked in."""
    comps = [{"type": "library", "name": d["path"], "version": d["version"],
              "purl": "pkg:golang/%s@%s" % (d["path"], d["version"]),
              "hashes": [{"alg": "SHA-256", "content": d["sum"]}] if d["sum"] else []} for d in info["deps"]]
    comps.append({"type": "platform", "name": "go", "version": info["go"]})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "name": name, "version": version,
                                   "hashes": [{"alg": "SHA-256", "content": digest}],
                                   "licenses": [{"license": {"id": "EUPL-1.2"}}]},
                     "properties": [{"name": "go:build:" + k, "value": v} for k, v in sorted(info["settings"].items())]},
        "components": comps,
    }


def product_boms(out, version, built):
    """The CBOM and AIBOM of the product, dated at the commit, then the kit's check over all three kinds."""
    sys.path.insert(0, str(ROOT / "tools"))
    import bom
    errors = bom.crypto_check.check(ROOT) + bom.check_ai(ROOT)
    if errors:
        die("the inventories have %d finding(s):\n  %s" % (len(errors), "\n  ".join(errors)),
            "list each use in docs/crypto.toml or docs/ai.toml (python tools/bom.py check), commit, rebuild")
    os.environ["SOURCE_DATE_EPOCH"] = built
    made = []
    for kind, fn in (("cbom", bom.cbom), ("aibom", bom.aibom)):
        name = "jumpcheck-%s.%s.cdx.json" % (version, kind)
        doc = json.dumps(fn(ROOT, "jumpcheck", version), indent=2, sort_keys=True, ensure_ascii=True).encode() + b"\n"
        write_atomic(out / name, doc)
        made.append({"name": name, "kind": kind, "sha256": sha256(out / name)})
    errors = bom.verify(out)
    if errors:
        die("the bills of materials do not agree:\n  %s" % "\n  ".join(errors), "fix the build, then rebuild")
    return made


def build(args):
    if not args.version or args.version.startswith("v"):
        die("--version takes a bare version such as 0.1.0", "the tag is v<version>; the record names the version")
    dirty = git("status", "--porcelain")
    if dirty and not args.allow_dirty:
        die("the working tree is not clean: a release is built from a commit",
            "commit or stash, or pass --allow-dirty for a trial build (marked as such in the record)")
    commit = git("rev-parse", "HEAD")
    # The node's build time is the commit time, so the build stays reproducible; no time reset goes below it.
    built = git("show", "-s", "--format=%ct", "HEAD")
    gov = subprocess.run(["go", "env", "GOVERSION"], capture_output=True, text=True, check=True).stdout.strip()
    out = pathlib.Path(args.out) / args.version
    out.mkdir(parents=True, exist_ok=True)
    arts = []
    for cmd, plats in TARGETS.items():
        for goos, goarch in plats:
            name = "%s_%s_%s_%s%s" % (cmd, args.version, goos, goarch, ".exe" if goos == "windows" else "")
            env = dict(os.environ, CGO_ENABLED="0", GOOS=goos, GOARCH=goarch, GOFLAGS="", GOTOOLCHAIN="local")
            r = subprocess.run(["go", "build", "-trimpath",
                                "-ldflags=-buildid= -X github.com/jumpcheck/jumpcheck/node.buildTime=" + built, "-o", str(out / name), "./cmd/" + cmd],
                               cwd=ROOT, env=env, capture_output=True, text=True)
            if r.returncode != 0:
                die("build %s failed:\n%s" % (name, r.stderr.strip()), "fix the build on this commit, then rebuild")
            digest = sha256(out / name)
            info = build_info(out / name)
            doc = json.dumps(sbom(cmd, args.version, digest, info), indent=2, sort_keys=True).encode() + b"\n"
            write_atomic(out / (name + ".sbom.cdx.json"), doc)
            arts.append({"name": name, "cmd": cmd, "goos": goos, "goarch": goarch, "size": (out / name).stat().st_size,
                         "sha256": digest, "sbom": name + ".sbom.cdx.json", "sbom_sha256": sha256(out / (name + ".sbom.cdx.json")),
                         "vcs_modified": info["settings"].get("vcs.modified", "")})
            print("release: %s %s" % (digest[:16], name), flush=True)
    boms = product_boms(out, args.version, built)
    sums = "".join("%s  %s\n" % (a[k], a[n]) for a in arts for k, n in (("sha256", "name"), ("sbom_sha256", "sbom")))
    sums += "".join("%s  %s\n" % (b["sha256"], b["name"]) for b in boms)
    write_atomic(out / "SHA256SUMS", sums.encode())
    rec = {"kind": "jumpcheck-release-build-record", "version": args.version, "commit": commit, "go": gov,
           "clean_tree": not dirty, "artifacts": arts, "boms": boms,
           "note": "not the signed release manifest (ADR-0008 R3, not yet in SPEC-formats.md)"}
    write_atomic(out / "release.json", json.dumps(rec, indent=2, sort_keys=True).encode() + b"\n")
    print("release: %d artifacts in %s; commit %s, %s%s" % (len(arts), out, commit[:12], gov,
                                                          "" if not dirty else ", TRIAL (dirty tree)"))


def compare(args):
    a, b = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in (args.a, args.b))
    for k in ("version", "commit", "go"):
        if a[k] != b[k]:
            die("the records differ in %s (%s against %s): not a comparison of the same build" % (k, a[k], b[k]),
                "build both from the same commit with the same Go version")
    if not (a["clean_tree"] and b["clean_tree"]):
        die("a record comes from a dirty tree", "rebuild both from a clean checkout")
    da = {x["name"]: x["sha256"] for x in a["artifacts"]}
    db = {x["name"]: x["sha256"] for x in b["artifacts"]}
    bad = sorted(n for n in set(da) | set(db) if da.get(n) != db.get(n))
    for n in bad:
        print("release: DIFFERS %s: %s against %s" % (n, da.get(n, "missing")[:16], db.get(n, "missing")[:16]))
    if bad:
        die("%d of %d artifacts differ between the two builders" % (len(bad), len(set(da) | set(db))),
            "diff the two binaries' `go version -m` output first; then the toolchains")
    print("release: %d artifacts identical on both builders (commit %s, %s)" % (len(da), a["commit"][:12], a["go"]))


def verify(args):
    d = pathlib.Path(args.dir)
    bad = 0
    for line in (d / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        want, name = line.split("  ", 1)
        got = sha256(d / name) if (d / name).exists() else "missing"
        if got != want:
            bad += 1
            print("release: MISMATCH %s" % name)
    if bad:
        die("%d file(s) do not match SHA256SUMS" % bad, "rebuild, or find what changed the files")
    print("release: every file matches SHA256SUMS")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="mode", required=True)
    b = sub.add_parser("build")
    b.add_argument("--version", required=True)
    b.add_argument("--out", default=str(ROOT / "out" / "release"))
    b.add_argument("--allow-dirty", action="store_true")
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    v = sub.add_parser("verify")
    v.add_argument("dir")
    args = ap.parse_args()
    {"build": build, "compare": compare, "verify": verify}[args.mode](args)


if __name__ == "__main__":
    main()
