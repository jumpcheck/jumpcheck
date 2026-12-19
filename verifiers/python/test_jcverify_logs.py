#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Tests of the independent log verifier (case V1): RFC 8032 vectors, the Ed25519 rules of SPEC-formats 3.1, and
tampered copies of the demo bundle, on which this verifier and jumpcheck-verify must reach the same refusal code.

Run from the repository root: python verifiers/python/test_jcverify_logs.py
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import jcverify_logs as jv  # noqa: E402

DEMO = os.path.join(ROOT, "demo", "auditor-bundle")
with open(os.path.join(ROOT, "demo", "README.md"), encoding="utf-8") as f:
    GENESIS = re.search(r"sha256:[0-9a-f]{64}", f.read()).group(0)


def resum(d):
    """Rewrite SHA256SUMS so a tampered bundle reaches the log checks in jumpcheck-verify too."""
    paths = []
    for base, _, files in os.walk(d):
        for n in files:
            p = os.path.relpath(os.path.join(base, n), d).replace(os.sep, "/")
            if p not in ("SHA256SUMS", "README.md") and not p.startswith("release/"):
                paths.append(p)
    lines = []
    for p in sorted(paths):
        with open(os.path.join(d, *p.split("/")), "rb") as f:
            lines.append(hashlib.sha256(f.read()).hexdigest() + "  " + p + "\n")
    with open(os.path.join(d, "SHA256SUMS"), "w", newline="\n") as f:
        f.write("".join(lines))


class Ed25519(unittest.TestCase):
    PUB = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    SIG = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701c"
                        "f9b46bd25bf5f0595bbe24655141438e7a100b")

    def test_rfc8032_test1(self):
        self.assertTrue(jv.ed25519_verify(self.PUB, b"", self.SIG))
        self.assertFalse(jv.ed25519_verify(self.PUB, b"x", self.SIG))

    def test_s_not_below_l(self):
        s = int.from_bytes(self.SIG[32:], "little") + jv.L
        self.assertFalse(jv.ed25519_verify(self.PUB, b"", self.SIG[:32] + s.to_bytes(32, "little")))

    def test_small_order_and_noncanonical_keys(self):
        identity = (1).to_bytes(32, "little")
        self.assertFalse(jv.ed25519_verify(identity, b"", identity + bytes(32)))  # R = A = identity, S = 0
        noncanon = (jv.P + 1).to_bytes(32, "little")  # y = p + 1 encodes y = 1 non-canonically
        self.assertFalse(jv.ed25519_verify(noncanon, b"", self.SIG))


class MLDSA44Vectors(unittest.TestCase):
    """The ML-DSA-44 checkpoint vectors (SPEC-formats J8), made by the Go generator, judged by this verifier."""

    def test_vectors(self):
        vdir = os.path.join(ROOT, "spec", "vectors")
        with open(os.path.join(vdir, "expected.jsonl"), encoding="utf-8") as f:
            expected = {e["id"]: e for e in map(json.loads, f)}
        seen = 0
        for sub in ("valid", "invalid"):
            for name in sorted(os.listdir(os.path.join(vdir, "checkpoint", sub))):
                with open(os.path.join(vdir, "checkpoint", sub, name), encoding="utf-8") as f:
                    vec = json.load(f)
                if "mldsa" not in vec["id"]:
                    continue
                with open(os.path.join(vdir, "context", vec["context"] + ".json"), encoding="utf-8") as f:
                    ctx = json.load(f)
                man = json.loads(base64.b64decode(ctx["manifests"][-1]))
                topo = json.loads(base64.b64decode(ctx["topologies"][-1]))
                note = base64.b64decode(vec["input"])
                log = note.split(b"\n", 1)[0].decode().rsplit("/", 1)[1]
                origin = man["log_origin"] + "/" + log
                key = jv.parse_vkey(jv.find_log_vkey(topo, log), 0x01)
                witnesses = [jv.parse_witness_vkey(v) for v in man["witnesses"]["keys"]]
                want = expected[vec["id"]]
                with self.subTest(vec["id"]):
                    try:
                        jv.verify_checkpoint(note, origin, key, witnesses, man["witnesses"]["k"], vec["id"])
                        got = "accept"
                    except jv.Refusal as r:
                        got = r.code
                    self.assertEqual(got, want.get("reason", "accept"))
                seen += 1
        self.assertEqual(seen, 7)


class Merkle(unittest.TestCase):
    def test_consistency_every_pair(self):
        leaves = [jv.leaf_hash(bytes([i])) for i in range(9)]

        def proof(m, n):  # RFC 9162 2.1.4.1 SUBPROOF, written out here
            def sub(m, hs, b):
                n = len(hs)
                if m == n:
                    return [] if b else [jv.mth(hs)]
                k = 1
                while k * 2 < n:
                    k *= 2
                if m <= k:
                    return sub(m, hs[:k], b) + [jv.mth(hs[k:])]
                return sub(m - k, hs[k:], False) + [jv.mth(hs[:k])]
            return sub(m, leaves[:n], True)

        for n in range(1, 10):
            for m in range(1, n + 1):
                pr = proof(m, n)
                self.assertTrue(jv.verify_consistency(m, n, jv.mth(leaves[:m]), jv.mth(leaves[:n]), pr), (m, n))
                if pr:
                    bad = pr[:-1] + [jv.leaf_hash(b"x")]
                    self.assertFalse(jv.verify_consistency(m, n, jv.mth(leaves[:m]), jv.mth(leaves[:n]), bad), (m, n))


class Bundle(unittest.TestCase):
    go = None

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        exe = os.path.join(cls.tmp, "jumpcheck-verify" + (".exe" if os.name == "nt" else ""))
        r = subprocess.run(["go", "build", "-o", exe, "./cmd/jumpcheck-verify"], cwd=ROOT, capture_output=True)
        if r.returncode != 0:  # the agreement half of every test needs the reference verifier
            raise RuntimeError("go build ./cmd/jumpcheck-verify failed: " + r.stderr.decode(errors="replace"))
        cls.go = exe

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def copy(self):
        d = tempfile.mkdtemp(dir=self.tmp)
        shutil.rmtree(d)
        shutil.copytree(DEMO, d)
        return d

    def verdicts(self, d):
        try:
            jv.verify_bundle(d, GENESIS)
            mine = "accept"
        except jv.Refusal as r:
            mine = r.code
        theirs = None
        if self.go:
            out = subprocess.run([self.go, "bundle", "-genesis", GENESIS, d], capture_output=True, text=True).stdout
            theirs = "accept" if out.startswith("accept") else out.split("\n")[0].removeprefix("refused: ")
        return mine, theirs

    def edit(self, d, path, fn):
        p = os.path.join(d, *path.split("/"))
        with open(p, "rb") as f:
            b = f.read()
        with open(p, "wb") as f:
            f.write(fn(b))

    def test_demo_accepted_by_both(self):
        self.assertEqual(self.verdicts(DEMO), ("accept", "accept" if self.go else None))

    def check(self, path, fn, want):
        d = self.copy()
        self.edit(d, path, fn)
        resum(d)
        mine, theirs = self.verdicts(d)
        self.assertEqual(mine, want)
        if self.go:
            self.assertEqual(theirs, want, "jumpcheck-verify disagrees")

    def test_altered_leaf(self):
        # One bit of the stored leaf changed: it no longer hashes to the checkpoint's root.
        self.check("logs/node-1/leaves/2.json", lambda b: b[:-2] + bytes([b[-2] ^ 1]) + b[-1:], "inclusion_invalid")

    def test_log_signature_broken(self):
        def flip(b):
            t = b.decode()
            i = t.index("\n\n— ") + 3
            line_end = t.index("\n", i)
            sig = t[i:line_end]
            name, b64 = sig.rsplit(" ", 1)
            raw = bytearray(jv.base64.b64decode(b64))
            raw[10] ^= 1
            return (t[:i] + name + " " + jv.base64.b64encode(bytes(raw)).decode() + t[line_end:]).encode()
        self.check("logs/node-3/checkpoints/5.txt", flip, "sig_invalid")

    def test_witness_line_removed(self):
        self.check("logs/node-3/checkpoints/5.txt",
                   lambda b: b"\n".join(x for x in b.split(b"\n") if b"witness-a1" not in x), "sig_threshold")

    def test_consistency_proof_altered(self):
        def alter(b):
            first = b.split(b"\n")[0]
            raw = bytearray(jv.base64.b64decode(first))
            raw[0] ^= 1
            return jv.base64.b64encode(bytes(raw)) + b[len(first):]
        self.check("logs/node-1/consistency/3-5.txt", alter, "checkpoint_inconsistent")

    def test_checkpoint_of_another_log(self):
        with open(os.path.join(DEMO, "logs", "node-1", "checkpoints", "5.txt"), "rb") as f:
            other = f.read()
        self.check("logs/node-3/checkpoints/5.txt", lambda _: other, "checkpoint_origin")

    def test_crlf_checkpoint(self):
        self.check("logs/ctl/checkpoints/3.txt", lambda b: b.replace(b"\n", b"\r\n"), "checkpoint_format")

    def test_wrong_genesis(self):
        with self.assertRaises(jv.Refusal) as r:
            jv.verify_bundle(DEMO, "sha256:" + "0" * 64)
        self.assertEqual(r.exception.code, "genesis_mismatch")


if __name__ == "__main__":
    unittest.main(verbosity=1)
