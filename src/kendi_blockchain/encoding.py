"""Bytes in, bytes out: variable-length integers, a reader that refuses to run off the end, hash display, and Bech32 addresses (BIP 173).

Everything on the wire of a blockchain is a number of bytes that somebody else chose, so the reader here is strict: a short input, a
length that points past the end, or a non-canonical integer is a :class:`DecodeError`, never an ``IndexError`` or a silent wrong value.
"""
from __future__ import annotations

import struct
from typing import List, Optional, Sequence, Tuple


class DecodeError(ValueError):
    """The bytes are not a valid encoding of what was expected."""


def varint(n: int) -> bytes:
    """Bitcoin's CompactSize: 1 byte below 0xfd, else a marker byte and 2, 4 or 8 bytes little-endian."""
    if n < 0:
        raise ValueError("negative length")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def varbytes(data: bytes) -> bytes:
    return varint(len(data)) + data


class Reader:
    """Reads from bytes, front to back; every read is checked against the end."""

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data = data
        self.pos = pos

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise DecodeError("wanted %d bytes at offset %d of %d" % (n, self.pos, len(self.data)))
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.read(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.read(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def varint(self, limit: int = 1 << 32) -> int:
        """A CompactSize integer.  It must be written the shortest way (``fd 05 00`` for 5 is refused: two encodings of one number are two
        ways to give one block two different hashes) and must not exceed ``limit``."""
        first = self.u8()
        if first < 0xFD:
            n = first
        elif first == 0xFD:
            n = self.u16()
            if n < 0xFD:
                raise DecodeError("a CompactSize that could have been shorter")
        elif first == 0xFE:
            n = self.u32()
            if n <= 0xFFFF:
                raise DecodeError("a CompactSize that could have been shorter")
        else:
            n = self.u64()
            if n <= 0xFFFFFFFF:
                raise DecodeError("a CompactSize that could have been shorter")
        if n > limit:
            raise DecodeError("a length of %d is more than the limit %d" % (n, limit))
        return n

    def varbytes(self, limit: int = 1 << 24) -> bytes:
        return self.read(self.varint(limit))

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos

    def end(self) -> None:
        if self.pos != len(self.data):
            raise DecodeError("%d bytes after the end" % (len(self.data) - self.pos))


def hash_hex(h: bytes) -> str:
    """How a hash is shown: the bytes reversed (a convention inherited from Bitcoin, where a hash is a little-endian number)."""
    return h[::-1].hex()


def hex_hash(s: str) -> bytes:
    b = bytes.fromhex(s)
    if len(b) != 32:
        raise ValueError("a hash is 32 bytes")
    return b[::-1]


# ------------------------------------------------------------------------------------------------------------------------------ Bech32

_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values: Sequence[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= _GEN[i] if (top >> i) & 1 else 0
    return chk


def _hrp_expand(hrp: str) -> List[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32_encode(hrp: str, data: Sequence[int]) -> str:
    """BIP 173: the human-readable part, a ``1``, the 5-bit data and a 6-character checksum that catches every error of up to 4 characters."""
    values = _hrp_expand(hrp) + list(data)
    polymod = _polymod(values + [0] * 6) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in list(data) + checksum)


def bech32_decode(text: str) -> Tuple[str, List[int]]:
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        raise DecodeError("a character outside the printable ASCII range")
    if text.lower() != text and text.upper() != text:
        raise DecodeError("mixed upper and lower case")
    text = text.lower()
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text) or len(text) > 90:
        raise DecodeError("bad separator position or length")
    if not all(c in _CHARSET for c in text[pos + 1 :]):
        raise DecodeError("a character that is not in the Bech32 alphabet")
    data = [_CHARSET.find(c) for c in text[pos + 1 :]]
    if _polymod(_hrp_expand(text[:pos]) + data) != 1:
        raise DecodeError("bad checksum")
    return text[:pos], data[:-6]


def convertbits(data: Sequence[int], frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc = 0
    bits = 0
    out: List[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or value >> frombits:
            raise DecodeError("value out of range")
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or (acc << (tobits - bits)) & maxv:
        raise DecodeError("invalid padding")
    return out


def encode_address(hrp: str, program: bytes, version: int = 0) -> str:
    """A witness-style address: ``hrp`` + ``1`` + version + the 20- or 32-byte program, with a checksum.  This chain pays to a 20-byte hash
    of a public key."""
    return bech32_encode(hrp, [version] + convertbits(program, 8, 5))


def decode_address(text: str, hrp: Optional[str] = None) -> Tuple[str, int, bytes]:
    """``(hrp, version, program)``; with ``hrp`` given, any other prefix is refused (an address of another network is not ours)."""
    got_hrp, data = bech32_decode(text)
    if hrp is not None and got_hrp != hrp:
        raise DecodeError("this address is for %r, not %r" % (got_hrp, hrp))
    if not data:
        raise DecodeError("empty data")
    version = data[0]
    if version > 16:
        raise DecodeError("bad version")
    program = bytes(convertbits(data[1:], 5, 8, False))
    if len(program) < 2 or len(program) > 40:
        raise DecodeError("bad program length")
    if version == 0 and len(program) not in (20, 32):
        raise DecodeError("a version-0 program is 20 or 32 bytes")
    return got_hrp, version, program
