#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Independent verifier of Jumpcheck logs and checkpoints (case V1).

Written from SPEC-formats.md sections 3.1 (Ed25519 rules), 10.7 (auditor bundle layout) and 11 (checkpoints and
cosignatures), RFC 8032 (Ed25519), RFC 6962 and RFC 9162 (Merkle trees), and the C2SP signed-note,
tlog-checkpoint and tlog-cosignature texts. It shares no code with the Go implementation and uses the Python
standard library only.

What it checks, per log of an auditor bundle: every checkpoint's form, its origin, the signature by the log key,
the witness cosignatures against the manifest's quorum, the consistency proof between consecutive checkpoints, and
that the stored leaves 0 .. size-1 hash to the last checkpoint's root.

Witness keys: both types section 11 accepts, Ed25519 cosignature/v1 (type 0x04) and ML-DSA-44 over the
CosignedSubtree message (type 0x06, J8). ML-DSA-44 is checked by mldsa44.py, written from FIPS 204 for this tool.

What it does not check: the signatures of the manifest and topology chains (it only compares the first manifest
with the pinned genesis digest and then takes the log origin, the log keys and the witnesses from the newest
manifest and topology files as they are), the records inside the leaves, leaf keys, and the release. Use
jumpcheck-verify for those; this tool is a second, independent opinion on the logs.

Usage: python jcverify_logs.py --genesis sha256:<hex> BUNDLE_DIR
Exit 0 accept, 1 refusal (the reason code of SPEC-formats section 11 or 10.7), 2 usage or I/O error.
"""
import base64
import hashlib
import json
import os
import re
import sys

import mldsa44

# ---------------------------------------------------------------- Ed25519 (RFC 8032, SPEC-formats 3.1)
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1, 1, 0)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa = (y1 - x1) * (y2 - x2) % P
    bb = (y1 + x1) * (y2 + x2) % P
    cc = 2 * t1 * t2 * D % P
    dd = 2 * z1 * z2 % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(s, pt):
    q = IDENTITY
    while s > 0:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _neg(pt):
    x, y, z, t = pt
    return ((P - x) % P, y, z, (P - t) % P)


def _encode(pt):
    x, y, z, _ = pt
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(b):
    """A canonical encoding of a point on the curve, or None (rule 1 and rule 2 for R)."""
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        if sign:
            return None
        return (0, y, 1, 0)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, x * y % P)


_GY = 4 * pow(5, P - 2, P) % P
BASE = _decode(_GY.to_bytes(32, "little"))
_ID_ENC = _encode(IDENTITY)


def ed25519_verify(pub, msg, sig):
    a = _decode(pub)
    if a is None or _encode(_mul(8, a)) == _ID_ENC:  # rule 1: canonical, on the curve, not of small order
        return False
    if len(sig) != 64 or _decode(sig[:32]) is None:  # rule 2: R canonical and on the curve
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:  # rule 2: S below L
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    r = _add(_mul(s, BASE), _neg(_mul(k, a)))  # rule 3, without the cofactor
    return _encode(r) == sig[:32]


# ---------------------------------------------------------------- Merkle trees (RFC 6962, RFC 9162)
def leaf_hash(b):
    return hashlib.sha256(b"\x00" + b).digest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def mth(hashes):
    if len(hashes) == 1:
        return hashes[0]
    k = 1
    while k * 2 < len(hashes):
        k *= 2
    return node_hash(mth(hashes[:k]), mth(hashes[k:]))


def verify_consistency(first, second, first_hash, second_hash, proof):
    """RFC 9162 section 2.1.4.2."""
    if first == second:
        return not proof and first_hash == second_hash
    if first == 0 or first > second or not proof:
        return False
    if first & (first - 1) == 0:
        proof = [first_hash] + proof
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_hash and sr == second_hash


# ---------------------------------------------------------------- signed notes and checkpoints (section 11)
class Refusal(Exception):
    def __init__(self, code, where):
        super().__init__(code)
        self.code, self.where = code, where


def parse_vkey(vkey, want_type):
    parts = vkey.split("+", 2)  # names hold no "+", base64 may
    if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{8}", parts[1]):
        return None
    name, kid, raw = parts[0], bytes.fromhex(parts[1]), base64.b64decode(parts[2], validate=True)
    if len(raw) != 33 or raw[0] != want_type:
        return None
    if hashlib.sha256(name.encode() + b"\n" + raw).digest()[:4] != kid:
        return None
    return name, kid, raw[1:]


def parse_witness_vkey(vkey):
    """A witness key of type 0x04 (Ed25519) or 0x06 (ML-DSA-44, 1312 bytes): (name, kid, pub, type) or None."""
    parts = vkey.split("+", 2)
    if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{8}", parts[1]):
        return None
    name, kid, raw = parts[0], bytes.fromhex(parts[1]), base64.b64decode(parts[2], validate=True)
    if not raw or (raw[0], len(raw)) not in ((0x04, 33), (0x06, 1313)):
        return None
    if hashlib.sha256(name.encode() + b"\n" + raw).digest()[:4] != kid:
        return None
    return name, kid, raw[1:], raw[0]


B64_32 = re.compile(r"[A-Za-z0-9+/]{43}=")
SIZE = re.compile(r"0|[1-9][0-9]{0,18}")
PREFIX = "— "


def cosigned_subtree(name, t, origin, start, end, root):
    """The message an ML-DSA-44 witness signs (C2SP tlog-cosignature), or None when a length is out of range."""
    n, o = name.encode(), origin.encode()
    if not 0 < len(n) <= 255 or not 0 < len(o) <= 255 or len(root) != 32:
        return None
    return (b"subtree/v1\n\x00" + bytes([len(n)]) + n + t.to_bytes(8, "big") + bytes([len(o)]) + o
            + start.to_bytes(8, "big") + end.to_bytes(8, "big") + root)


def verify_checkpoint(note, origin, log_key, witnesses, k, where):
    """Returns (size, root, cosigned). Refusals in the order of section 11."""
    try:
        text = note.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("checkpoint_format", where)
    if "\r" in text or not text.endswith("\n") or "\n\n" not in text:
        raise Refusal("checkpoint_format", where)
    body, sigs = text.split("\n\n", 1)
    lines = body.split("\n")
    if len(lines) != 3 or not SIZE.fullmatch(lines[1]) or not B64_32.fullmatch(lines[2]):
        raise Refusal("checkpoint_format", where)
    signed = (body + "\n").encode()
    sig_lines = sigs[:-1].split("\n")
    if len(sig_lines) > 16 or any(not s.startswith(PREFIX) for s in sig_lines):
        raise Refusal("checkpoint_format", where)
    if lines[0] != origin:
        raise Refusal("checkpoint_origin", where)
    log_name, log_kid, log_pub = log_key
    by_log, cosigned = 0, set()
    for s in sig_lines:
        name, _, b = s[len(PREFIX):].partition(" ")
        try:
            raw = base64.b64decode(b, validate=True)
        except ValueError:
            raise Refusal("checkpoint_format", where)
        if name == log_name and raw[:4] == log_kid:
            if len(raw) == 68 and ed25519_verify(log_pub, signed, raw[4:]):
                by_log += 1
            continue
        for w_name, w_kid, w_pub, w_type in witnesses:
            if name == w_name and raw[:4] == w_kid and w_type == 0x06 and len(raw) == 12 + mldsa44.SIG_SIZE:
                t = int.from_bytes(raw[4:12], "big")
                msg = cosigned_subtree(w_name, t, lines[0], 0, int(lines[1]), base64.b64decode(lines[2]))
                if msg is not None and mldsa44.verify(w_pub, msg, raw[12:]):
                    cosigned.add(w_kid)
            if name == w_name and raw[:4] == w_kid and w_type == 0x04 and len(raw) == 76:
                t = int.from_bytes(raw[4:12], "big")
                msg = b"cosignature/v1\ntime " + str(t).encode() + b"\n" + signed
                if ed25519_verify(w_pub, msg, raw[12:]):
                    cosigned.add(w_kid)  # two lines by one witness count once
    if by_log != 1:
        raise Refusal("sig_invalid", where)
    if len(cosigned) < k:
        raise Refusal("sig_threshold", where)
    return int(lines[1]), base64.b64decode(lines[2]), len(cosigned)


# ---------------------------------------------------------------- the bundle
def read(d, p):
    with open(os.path.join(d, *p.split("/")), "rb") as f:
        return f.read()


def newest(d, sub):
    names = sorted(n for n in os.listdir(os.path.join(d, sub)) if re.fullmatch(r"[0-9]{4,}\.json", n))
    return json.loads(read(d, sub + "/" + names[-1]))


def find_log_vkey(obj, log):
    if isinstance(obj, dict):
        if log in (obj.get("id"), obj.get("node")) and isinstance(obj.get("log_vkey"), str):
            return obj["log_vkey"]
        vals = obj.values()
    elif isinstance(obj, list):
        vals = obj
    else:
        return None
    for v in vals:
        r = find_log_vkey(v, log)
        if r:
            return r
    return None


def verify_bundle(d, genesis):
    """Returns report lines; raises Refusal."""
    if "sha256:" + hashlib.sha256(read(d, "manifests/0001.json")).hexdigest() != genesis:
        raise Refusal("genesis_mismatch", "manifests/0001.json")
    man, topo = newest(d, "manifests"), newest(d, "topologies")
    stmt = json.loads(read(d, "statement.json"))
    wit = man["witnesses"]
    witnesses = []
    for v in wit["keys"]:
        w = parse_witness_vkey(v)
        if w is None:
            raise Refusal("field_invalid", "manifest witnesses")
        witnesses.append(w)
    out = []
    for entry in stmt["logs"]:
        log, size = entry["log"], entry["size"]
        if log == "ctl":
            vkey = man["ctl_log_vkey"]
        else:
            vkey = find_log_vkey(topo, log) or find_log_vkey(man.get("openers", []), log)
        key = parse_vkey(vkey or "", 0x01)
        origin = man["log_origin"] + "/" + log
        if key is None or key[0] != origin:
            raise Refusal("field_invalid", "log key of " + log)
        cdir = "logs/" + log + "/checkpoints"
        sizes = sorted(int(n[:-4]) for n in os.listdir(os.path.join(d, *cdir.split("/"))) if n.endswith(".txt"))
        if not sizes or sizes[-1] != size:
            raise Refusal("auditor_bundle_invalid", cdir)
        prev = None
        for s in sizes:
            where = cdir + "/" + str(s) + ".txt"
            n, root, c = verify_checkpoint(read(d, where), origin, key, witnesses, wit["k"], where)
            if n != s:
                raise Refusal("checkpoint_format", where)
            if prev is not None:
                pname = "logs/" + log + "/consistency/" + str(prev[0]) + "-" + str(s) + ".txt"
                try:
                    proof = [base64.b64decode(x, validate=True) for x in read(d, pname).decode().split("\n")[:-1]]
                except (OSError, ValueError):
                    raise Refusal("checkpoint_inconsistent", pname)
                if not verify_consistency(prev[0], s, prev[1], root, proof):
                    raise Refusal("checkpoint_inconsistent", pname)
            prev = (s, root)
            out.append("  %-8s size %-4d cosigned %d of %d, quorum %d" % (log, s, c, len(witnesses), wit["k"]))
        leaves = [leaf_hash(read(d, "logs/%s/leaves/%d.json" % (log, i))) for i in range(size)]
        if len(os.listdir(os.path.join(d, "logs", log, "leaves"))) != size or mth(leaves) != prev[1]:
            raise Refusal("inclusion_invalid", "logs/" + log + "/leaves")
    return out


def main(argv):
    if len(argv) != 3 or argv[0] != "--genesis":
        print(__doc__.strip().split("\n\n")[-2], file=sys.stderr)
        return 2
    try:
        lines = verify_bundle(argv[2], argv[1])
    except Refusal as r:
        print("refused: %s (%s)" % (r.code, r.where))
        return 1
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("jcverify_logs: cannot read the bundle: %s" % e, file=sys.stderr)
        return 2
    print("accept: logs and checkpoints (the manifest chain's signatures are not checked by this tool)")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
