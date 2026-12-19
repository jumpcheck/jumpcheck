#!/usr/bin/env python3
"""Make or check third_party/x-crypto: the packages of golang.org/x/crypto that the ssh package needs, copied from the
local Go module cache at the pinned version, with one hook added (ADR-0002, node decision 2026-12-07).

    python tools/xcrypto_sync.py          # (re)write third_party/x-crypto from the module cache
    python tools/xcrypto_sync.py --check  # fail when the tree differs from cache + patch

The only change to upstream is PATCH below: ServerConfig.AuthSignatureCallback, called with the user's publickey-auth
signature exactly as sent, once it verified. The node stores it in its auth_ok record (SPEC-formats 10.3). Drop this
copy when upstream offers such a hook. Nothing is downloaded: the version must already be in the module cache.
"""
import hashlib
import os
import shutil
import subprocess
import sys

VERSION = "v0.60.0"
PACKAGES = ["ssh", "ssh/internal/bcrypt_pbkdf", "blowfish", "chacha20", "cryptobyte", "cryptobyte/asn1",
            "curve25519", "internal/poly1305", "internal/alias"]
TOP = ["LICENSE", "PATENTS"]
GOMOD = """module golang.org/x/crypto

go 1.26.0

require golang.org/x/sys v0.50.0
"""
README = """# x-crypto (carried copy)
Packages of golang.org/x/crypto %s that golang.org/x/crypto/ssh needs, from the Go module cache, with one hook added:
`ServerConfig.AuthSignatureCallback` (ADR-0002, node decision 2026-12-07). Made and checked by
`tools/xcrypto_sync.py`; never edit by hand. BSD-3-Clause, see LICENSE.
""" % VERSION

# (file, anchor, replacement): each anchor must occur exactly once in upstream.
PATCH = [
    ("ssh/server.go",
     """	VerifiedPublicKeyCallback func(conn ConnMetadata, key PublicKey, permissions *Permissions,
		signatureAlgorithm string) (*Permissions, error)
""",
     """	VerifiedPublicKeyCallback func(conn ConnMetadata, key PublicKey, permissions *Permissions,
		signatureAlgorithm string) (*Permissions, error)

	// AuthSignatureCallback, if non-nil, is called once a publickey
	// authentication signature verified for a key PublicKeyCallback accepted,
	// before VerifiedPublicKeyCallback,
	// with the signature exactly as the client sent it (the SSH wire
	// encoding: string format, string blob, and for sk keys the flags and
	// counter). jumpcheck carried patch (ADR-0002): the node stores it as
	// evidence of the login.
	AuthSignatureCallback func(conn ConnMetadata, key PublicKey, signature []byte)
"""),
    ("ssh/server.go",
     """				sig, payload, ok := parseSignature(payload)
""",
     """				sigWire := payload
				sig, payload, ok := parseSignature(payload)
"""),
    ("ssh/server.go",
     """				if err := pubKeyForVerify.Verify(signedData, sig); err != nil {
					return nil, err
				}
""",
     """				if err := pubKeyForVerify.Verify(signedData, sig); err != nil {
					return nil, err
				}
				if candidate.result == nil && config.AuthSignatureCallback != nil {
					// sigWire is the signature field: a string holding the signature;
					// parseSignature left nothing after it.
					config.AuthSignatureCallback(s, pubKey, append([]byte(nil), sigWire[4:]...))
				}
"""),
]

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEST = os.path.join(ROOT, "third_party", "x-crypto")


def source():
    cache = subprocess.run(["go", "env", "GOMODCACHE"], capture_output=True, text=True, check=True).stdout.strip()
    src = os.path.join(cache, "golang.org", "x", "crypto@" + VERSION)
    if not os.path.isdir(src):
        sys.exit("xcrypto_sync: %s is not in the module cache (go mod download is a download: ask first)" % VERSION)
    return src


def wanted(src):
    """Relative path -> bytes of the carried tree."""
    out = {}
    for name in TOP:
        out[name] = open(os.path.join(src, name), "rb").read()
    for pkg in PACKAGES:
        d = os.path.join(src, *pkg.split("/"))
        for f in sorted(os.listdir(d)):
            p = os.path.join(d, f)
            if os.path.isfile(p) and (f.endswith(".go") or f.endswith(".s")) and not f.endswith("_test.go"):
                out[pkg + "/" + f] = open(p, "rb").read()
    for f, anchor, repl in PATCH:
        text = out[f].decode("utf-8")
        if text.count(anchor) != 1:
            sys.exit("xcrypto_sync: patch anchor not found once in %s: %r" % (f, anchor[:60]))
        out[f] = text.replace(anchor, repl).encode("utf-8")
    out["go.mod"] = GOMOD.encode()
    out["README.md"] = README.encode()
    return out


def present():
    out = {}
    for d, _, files in os.walk(DEST):
        for f in files:
            p = os.path.join(d, f)
            out[os.path.relpath(p, DEST).replace(os.sep, "/")] = open(p, "rb").read()
    return out


def main():
    want = wanted(source())
    if "--check" in sys.argv:
        have = present()
        bad = sorted(set(want) ^ set(have)) + sorted(k for k in want if k in have and want[k] != have[k])
        if bad:
            sys.exit("xcrypto_sync: third_party/x-crypto differs from %s + patch: %s" % (VERSION, ", ".join(bad[:10])))
        digest = hashlib.sha256(b"".join(k.encode() + want[k] for k in sorted(want))).hexdigest()
        print("xcrypto_sync: ok (%d files, sha256 %s)" % (len(want), digest[:16]))
        return
    if os.path.isdir(DEST):
        shutil.rmtree(DEST)
    for rel, b in want.items():
        p = os.path.join(DEST, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(b)
    print("xcrypto_sync: wrote %d files to third_party/x-crypto" % len(want))


if __name__ == "__main__":
    main()
