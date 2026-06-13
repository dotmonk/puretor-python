"""Minimal Ed25519 group arithmetic — just enough for Tor v3 onion-service key
blinding (rend-spec-v3 appendix [KEYBLIND]).

``cryptography`` exposes Ed25519 signing/verification but not the underlying
group operations, and onion addressing needs to compute a *blinded* public key
``A' = [h] A`` where ``h`` is a per-time-period scalar.  This module implements
point decompression, scalar multiplication (extended/projective coordinates,
one modular inverse at the end), and re-compression, plus the blinding helper.

This is standard textbook Ed25519; it is not constant-time and is used only on
public keys, so timing side-channels are not a concern here.
"""

from __future__ import annotations

import hashlib

q = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, q - 2, q)) % q
I = pow(2, (q - 1) // 4, q)  # sqrt(-1)


def _inv(x: int) -> int:
    return pow(x, q - 2, q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(d * y * y + 1)
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * I) % q
    if x % 2 != 0:
        x = q - x
    return x


# Base point (unused for blinding but handy / for sanity).
_By = (4 * _inv(5)) % q
_Bx = _xrecover(_By)
B = (_Bx % q, _By % q, 1, (_Bx * _By) % q)


def _edwards_add(P, Q):
    # Extended homogeneous coordinates (X, Y, Z, T) with T = XY/Z.
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = ((y1 - x1) * (y2 - x2)) % q
    b = ((y1 + x1) * (y2 + x2)) % q
    c = (t1 * 2 * d * t2) % q
    dd = (z1 * 2 * z2) % q
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    x3 = (e * f) % q
    y3 = (g * h) % q
    t3 = (e * h) % q
    z3 = (f * g) % q
    return (x3, y3, z3, t3)


def _scalarmult(P, e: int):
    if e == 0:
        return (0, 1, 1, 0)  # neutral element
    Q = _scalarmult(P, e // 2)
    Q = _edwards_add(Q, Q)
    if e & 1:
        Q = _edwards_add(Q, P)
    return Q


def _encodepoint(P) -> bytes:
    x, y, z, t = P
    zi = _inv(z)
    x = (x * zi) % q
    y = (y * zi) % q
    bits = bytearray(y.to_bytes(32, "little"))
    bits[31] = (bits[31] & 0x7F) | ((x & 1) << 7)
    return bytes(bits)


def _decodepoint(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = _xrecover(y)
    if (x & 1) != ((s[31] >> 7) & 1):
        x = q - x
    P = (x % q, y % q, 1, (x * y) % q)
    return P


def blind_public_key(master_pub: bytes, param: bytes) -> bytes:
    """Return the 32-byte blinded public key ``A' = [clamp(param)] A``.

    *param* is the 32-byte blinding factor (the SHA3-256 output computed by the
    caller); it is clamped here exactly as Tor does before the multiplication.
    """
    h = bytearray(param)
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    e = int.from_bytes(h, "little")
    A = _decodepoint(master_pub)
    return _encodepoint(_scalarmult(A, e))


# Convenience SHA3-256 (Tor's H() for the onion-service subsystem).
def sha3_256(*chunks: bytes) -> bytes:
    h = hashlib.sha3_256()
    for c in chunks:
        h.update(c)
    return h.digest()
