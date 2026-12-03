"""Hashing and digital signatures.

SHA-256 comes from the standard library.  The signatures are **ECDSA on secp256k1** (the curve of Bitcoin), written here with Python's big
integers: point addition in Jacobian coordinates (no division until the end), deterministic nonces by RFC 6979 (so that a signature never
depends on a good random number generator, the failure that has emptied real wallets), and *low-S* signatures only (``s`` and ``n - s``
both verify; accepting only one makes a transaction id impossible to change from outside).

This is for learning.  Python's integer arithmetic is not constant-time, so a secret key used here can leak through timing; do not
protect anything real with it.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from typing import Optional, Tuple

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F      # the field: 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141      # the order of the group
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
HALF_N = N // 2

Point = Optional[Tuple[int, int]]           # None is the point at infinity


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    """SHA-256 of SHA-256: what Bitcoin uses for block and transaction hashes (it protects against length-extension)."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


# ------------------------------------------------------------------------------------------------------------------------------ the curve y^2 = x^3 + 7


def _jac_double(p: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x, y, z = p
    if y == 0:
        return (0, 1, 0)
    s = 4 * x * y * y % P
    m = 3 * x * x % P
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * y * y * y * y) % P
    return (nx, ny, 2 * y * z % P)


def _jac_add(p: Tuple[int, int, int], q: Tuple[int, int, int]) -> Tuple[int, int, int]:
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    z1z1 = p[2] * p[2] % P
    z2z2 = q[2] * q[2] % P
    u1 = p[0] * z2z2 % P
    u2 = q[0] * z1z1 % P
    s1 = p[1] * q[2] * z2z2 % P
    s2 = q[1] * p[2] * z1z1 % P
    if u1 == u2:
        return _jac_double(p) if s1 == s2 else (0, 1, 0)
    h = u2 - u1
    r = s2 - s1
    h2 = h * h % P
    h3 = h * h2 % P
    v = u1 * h2 % P
    nx = (r * r - h3 - 2 * v) % P
    ny = (r * (v - nx) - s1 * h3) % P
    return (nx, ny, h * p[2] * q[2] % P)


def _to_affine(p: Tuple[int, int, int]) -> Point:
    if p[2] == 0:
        return None
    zi = pow(p[2], -1, P)
    zi2 = zi * zi % P
    return (p[0] * zi2 % P, p[1] * zi2 * zi % P)


def point_add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    return _to_affine(_jac_add((a[0], a[1], 1), (b[0], b[1], 1)))


def point_mul(k: int, point: Point) -> Point:
    """``k * point``, by double-and-add."""
    if point is None or k % N == 0:
        return None
    k %= N
    acc = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _to_affine(acc)


def _mul2(k1: int, p1: Tuple[int, int], k2: int, p2: Tuple[int, int]) -> Point:
    """``k1*p1 + k2*p2`` with one shared run of doublings (Shamir's trick): what verification needs, in about 60% of the time of two multiplications."""
    table = {1: (p1[0], p1[1], 1), 2: (p2[0], p2[1], 1)}
    table[3] = _jac_add(table[1], table[2])
    acc = (0, 1, 0)
    for i in range(max(k1.bit_length(), k2.bit_length()) - 1, -1, -1):
        acc = _jac_double(acc)
        idx = ((k1 >> i) & 1) | (((k2 >> i) & 1) << 1)
        if idx:
            acc = _jac_add(acc, table[idx])
    return _to_affine(acc)


def on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - x * x * x - 7) % P == 0


# ------------------------------------------------------------------------------------------------------------------------------ keys


def generate_private_key() -> int:
    while True:
        d = int.from_bytes(os.urandom(32), "big")
        if 1 <= d < N:
            return d


def public_key(d: int) -> bytes:
    """The 33-byte compressed public key: ``02`` or ``03`` (the parity of y) and the 32 bytes of x."""
    if not 1 <= d < N:
        raise ValueError("a private key is a number from 1 to n-1")
    pt = point_mul(d, (GX, GY))
    assert pt is not None
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def decompress(pub: bytes) -> Tuple[int, int]:
    if len(pub) != 33 or pub[0] not in (2, 3):
        raise ValueError("a public key is 33 bytes starting with 02 or 03 (uncompressed keys are not accepted)")
    x = int.from_bytes(pub[1:], "big")
    if x >= P:
        raise ValueError("x is not a field element")
    y2 = (x * x * x + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise ValueError("this x is not on the curve")
    if (y & 1) != (pub[0] & 1):
        y = P - y
    return x, y


def pubkey_hash(pub: bytes) -> bytes:
    """What an output is locked to: 20 bytes of the SHA-256 of the public key (the key itself is revealed only when the coin is spent)."""
    return sha256(pub)[:20]


# ------------------------------------------------------------------------------------------------------------------------------ ECDSA


def _rfc6979_k(d: int, msg_hash: bytes) -> int:
    """The nonce of RFC 6979 section 3.2 with HMAC-SHA256: derived from the key and the message, so it is unique per message and never reused."""
    x = d.to_bytes(32, "big")
    h1 = (int.from_bytes(msg_hash, "big") % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign(d: int, msg_hash: bytes) -> bytes:
    """A 64-byte signature ``r || s`` (big-endian, fixed size: there is no DER to be malleable) of a 32-byte hash, with ``s <= n/2``."""
    if len(msg_hash) != 32:
        raise ValueError("sign a 32-byte hash")
    z = int.from_bytes(msg_hash, "big")
    k = _rfc6979_k(d, msg_hash)
    while True:
        pt = point_mul(k, (GX, GY))
        assert pt is not None
        r = pt[0] % N
        if r:
            s = pow(k, -1, N) * (z + r * d) % N
            if s:
                break
        k = _rfc6979_k((d + 1) % N or 1, msg_hash)          # (astronomically rare) try again
    if s > HALF_N:
        s = N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(pub: bytes, msg_hash: bytes, sig: bytes, *, low_s: bool = True) -> bool:
    """Does ``sig`` sign ``msg_hash`` under ``pub``?  With ``low_s`` (the default, and the rule of this chain) a signature whose ``s`` is in the upper
    half is refused even though it is mathematically valid, so that nobody can turn one valid signature into another."""
    if len(msg_hash) != 32 or len(sig) != 64:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < N and 1 <= s < N) or (low_s and s > HALF_N):
        return False
    try:
        q = decompress(pub)
    except ValueError:
        return False
    z = int.from_bytes(msg_hash, "big")
    w = pow(s, -1, N)
    pt = _mul2(z * w % N, (GX, GY), r * w % N, q)
    return pt is not None and pt[0] % N == r
