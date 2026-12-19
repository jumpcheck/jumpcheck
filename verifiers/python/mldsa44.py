#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""ML-DSA-44 signature verification, written from FIPS 204 (August 2024) alone, Python standard library only.

Only what a verifier needs: ML-DSA.Verify with an empty context (FIPS 204 Algorithm 3 and Algorithm 8) and its
encodings, sampling and NTT. It shares no code with the Go implementation; the tests check the two agree on the
Jumpcheck vectors. Not constant time: it handles public data only.
"""
import hashlib

Q = 8380417
N = 256
D = 13
TAU = 39
LAMBDA = 128
GAMMA1 = 1 << 17
GAMMA2 = (Q - 1) // 88
K, L = 4, 4
ETA = 2
BETA = TAU * ETA
OMEGA = 80
PK_SIZE = 32 + K * 320
SIG_SIZE = LAMBDA // 4 + L * 576 + OMEGA + K


def _brv8(x):
    return int(format(x, "08b")[::-1], 2)


ZETAS = [pow(1753, _brv8(i), Q) for i in range(256)]
N_INV = 8347681  # 256^-1 mod q


def _shake256(data, n):
    return hashlib.shake_256(data).digest(n)


def _bits_le(data):
    """The bits of data, least significant bit of each byte first (BytesToBits)."""
    for byte in data:
        for i in range(8):
            yield (byte >> i) & 1


def _unpack(data, width):
    """256 integers of width bits each, packed least significant bit first (SimpleBitUnpack)."""
    out, acc, nbits = [], 0, 0
    for byte in data:
        acc |= byte << nbits
        nbits += 8
        while nbits >= width and len(out) < N:
            out.append(acc & ((1 << width) - 1))
            acc >>= width
            nbits -= width
    return out


def _pack(coeffs, width):
    """SimpleBitPack: the inverse of _unpack."""
    acc, nbits, out = 0, 0, bytearray()
    for c in coeffs:
        acc |= c << nbits
        nbits += width
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    return bytes(out)


def _ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _intt(w):
    w = list(w)
    m, length = 256, 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = -ZETAS[m] % Q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
            start += 2 * length
        length *= 2
    return [x * N_INV % Q for x in w]


def _rej_ntt_poly(seed):
    """RejNTTPoly (Algorithm 30): coefficients below q from 3-byte groups of SHAKE128."""
    stream = hashlib.shake_128(seed).digest(3 * 1024)
    out, pos = [], 0
    while len(out) < N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2] & 0x7F
        pos += 3
        z = (b2 << 16) | (b1 << 8) | b0
        if z < Q:
            out.append(z)
    return out


def _sample_in_ball(seed):
    """SampleInBall (Algorithm 29)."""
    stream = hashlib.shake_256(seed).digest(8 + 4096)
    signs = list(_bits_le(stream[:8]))
    pos = 8
    c = [0] * N
    for i in range(N - TAU, N):
        while True:
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = Q - 1 if signs[i + TAU - N] else 1
    return c


def _hint_unpack(y):
    """HintBitUnpack (Algorithm 21): None when the encoding is malformed."""
    h = [[0] * N for _ in range(K)]
    index = 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[i] != 0 for i in range(index, OMEGA)):
        return None
    return h


def _decompose(r):
    r = r % Q
    r0 = r % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * GAMMA2), r0


def _use_hint(h, r):
    m = (Q - 1) // (2 * GAMMA2)
    r1, r0 = _decompose(r)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def verify(pk, message, sig, ctx=b""):
    """ML-DSA.Verify (Algorithm 3) for ML-DSA-44: True when sig is a valid signature of message under pk."""
    if len(pk) != PK_SIZE or len(sig) != SIG_SIZE or len(ctx) > 255:
        return False
    m_prime = bytes([0, len(ctx)]) + ctx + message
    rho = pk[:32]
    t1 = [_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(K)]
    c_tilde = sig[:LAMBDA // 4]
    zoff = LAMBDA // 4
    z = []
    for i in range(L):
        packed = _unpack(sig[zoff + 576 * i:zoff + 576 * (i + 1)], 18)
        z.append([GAMMA1 - v for v in packed])  # BitUnpack with a = gamma1 - 1, b = gamma1
    h = _hint_unpack(sig[zoff + 576 * L:])
    if h is None:
        return False
    if any(abs(c) >= GAMMA1 - BETA for poly in z for c in poly):
        return False
    a_hat = [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]
    tr = _shake256(pk, 64)
    mu = _shake256(tr + m_prime, 64)
    c_hat = _ntt(_sample_in_ball(c_tilde))
    z_hat = [_ntt([x % Q for x in poly]) for poly in z]
    w1 = []
    for r in range(K):
        acc = [0] * N
        for s in range(L):
            a = a_hat[r][s]
            zs = z_hat[s]
            for j in range(N):
                acc[j] += a[j] * zs[j]
        t_hat = _ntt([(x << D) % Q for x in t1[r]])
        acc = [(acc[j] - c_hat[j] * t_hat[j]) % Q for j in range(N)]
        w_approx = _intt(acc)
        w1.append([_use_hint(h[r][j], w_approx[j]) for j in range(N)])
    w1_enc = b"".join(_pack(poly, 6) for poly in w1)
    return _shake256(mu + w1_enc, LAMBDA // 4) == c_tilde
