"""Blocks: the 80-byte header, the proof-of-work target, the Merkle tree, and what is in a block.

The header is **Bitcoin's**, byte for byte: version, the hash of the previous header, the Merkle root of the transactions, a timestamp, the
difficulty in a compact form (``bits``) and a nonce, 80 bytes, hashed twice with SHA-256.  A block is valid proof of work when that hash,
read as a 256-bit little-endian number, is not greater than the *target* that ``bits`` stands for.  That makes this code checkable against
Bitcoin's real blocks, which the tests do.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import List, Sequence, Tuple

from .crypto import sha256d
from .encoding import DecodeError, Reader, hash_hex, varint
from .transaction import Transaction

HEADER_SIZE = 80


# ------------------------------------------------------------------------------------------------------------------------------ difficulty


def compact_to_target(bits: int) -> Tuple[int, bool, bool]:
    """``(target, negative, overflow)`` of a compact difficulty: one byte of size and a 3-byte mantissa, ``mantissa * 256**(size-3)``.  The top bit
    of the mantissa is a sign (a negative target is meaningless; Bitcoin has it because the format came from OpenSSL's big numbers)."""
    size = bits >> 24
    word = bits & 0x007FFFFF
    if size <= 3:
        word >>= 8 * (3 - size)
        target = word
    else:
        target = word << (8 * (size - 3))
    negative = word != 0 and bool(bits & 0x00800000)
    overflow = word != 0 and (size > 34 or (word > 0xFF and size > 33) or (word > 0xFFFF and size > 32))
    return target, negative, overflow


def target_to_compact(target: int) -> int:
    """The compact form of a target (it keeps the top three bytes: the rest is lost, which is why a retargeted difficulty is slightly rounded)."""
    size = (target.bit_length() + 7) // 8
    compact = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if compact & 0x00800000:                  # the mantissa would look negative: take one more byte of size instead
        compact >>= 8
        size += 1
    return compact | (size << 24)


def bits_to_target(bits: int, pow_limit: int) -> int:
    """The target for ``bits`` or ``ValueError`` if the number is not a legal difficulty (negative, zero, overflowing, or easier than the limit)."""
    target, negative, overflow = compact_to_target(bits)
    if negative or overflow or target == 0 or target > pow_limit:
        raise ValueError("bits %08x is not a legal difficulty" % bits)
    return target


def work_for_target(target: int) -> int:
    """How many hashes, on average, one block of this target costs: ``2**256 / (target + 1)``.  The chain with the most *total work* wins, not the longest."""
    return (1 << 256) // (target + 1)


def difficulty(bits: int, reference_bits: int = 0x1D00FFFF) -> float:
    """How many times harder than the reference target (Bitcoin's difficulty 1 is ``0x1d00ffff``)."""
    return compact_to_target(reference_bits)[0] / compact_to_target(bits)[0]


def next_bits(last_bits: int, first_time: int, last_time: int, spacing: int, interval: int, pow_limit: int) -> int:
    """The difficulty of the block after a retarget interval, as Bitcoin computes it: the old target is scaled by how long the interval really
    took compared with how long it should have (``spacing * interval``), the ratio kept within 1/4 .. 4, and the result never easier than the limit.

    ``first_time`` is the timestamp of the first block of the interval and ``last_time`` of its last (``interval - 1`` blocks later: Bitcoin
    measures ``interval - 1`` gaps but divides by ``interval`` gaps' worth of time, a famous off-by-one that is part of the consensus rules)."""
    expected = spacing * interval
    actual = min(max(last_time - first_time, expected // 4), expected * 4)
    target = compact_to_target(last_bits)[0] * actual // expected
    return target_to_compact(min(target, pow_limit))


# ------------------------------------------------------------------------------------------------------------------------------ header


@dataclass(frozen=True)
class Header:
    version: int
    prev_hash: bytes
    merkle_root: bytes
    time: int
    bits: int
    nonce: int

    def serialize(self) -> bytes:
        return struct.pack("<i32s32sIII", self.version, self.prev_hash, self.merkle_root, self.time, self.bits, self.nonce)

    @staticmethod
    def parse(data: bytes) -> "Header":
        if len(data) != HEADER_SIZE:
            raise DecodeError("a header is %d bytes, not %d" % (HEADER_SIZE, len(data)))
        version, prev, merkle, t, bits, nonce = struct.unpack("<i32s32sIII", data)
        return Header(version, prev, merkle, t, bits, nonce)

    def hash(self) -> bytes:
        return sha256d(self.serialize())

    @property
    def hash_hex(self) -> str:
        return hash_hex(self.hash())

    def meets_target(self, pow_limit: int) -> bool:
        """Is this header a valid proof of work for the difficulty it claims?  (And is that difficulty legal?)"""
        try:
            target = bits_to_target(self.bits, pow_limit)
        except ValueError:
            return False
        return int.from_bytes(self.hash(), "little") <= target

    def work(self) -> int:
        return work_for_target(compact_to_target(self.bits)[0])


# ------------------------------------------------------------------------------------------------------------------------------ Merkle tree


def merkle_root(hashes: Sequence[bytes]) -> Tuple[bytes, bool]:
    """``(root, mutated)``: the root of the Merkle tree of 32-byte hashes, and whether two sibling hashes were equal anywhere.

    Pairs of hashes are hashed together, level by level; a level with an odd number of hashes pairs its last one with itself.  That rule has a
    flaw (CVE-2012-2459): ``[a, b, c]`` and ``[a, b, c, c]`` have the same root, so a block could be changed into an "equal" one with a repeated
    transaction.  A block whose tree had equal siblings (``mutated``) is therefore refused."""
    if not hashes:
        return bytes(32), False
    level = list(hashes)
    mutated = False
    while len(level) > 1:
        for i in range(0, len(level) - 1, 2):
            if level[i] == level[i + 1]:
                mutated = True
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0], mutated


def merkle_branch(hashes: Sequence[bytes], index: int) -> List[Tuple[bytes, bool]]:
    """The proof that ``hashes[index]`` is in the tree: the sibling at each level, and whether the sibling is on the right."""
    level = list(hashes)
    proof: List[Tuple[bytes, bool]] = []
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = index ^ 1
        proof.append((level[sibling], sibling > index))
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        index //= 2
    return proof


def verify_branch(leaf: bytes, proof: Sequence[Tuple[bytes, bool]], root: bytes) -> bool:
    h = leaf
    for sibling, right in proof:
        h = sha256d(h + sibling) if right else sha256d(sibling + h)
    return h == root


# ------------------------------------------------------------------------------------------------------------------------------ block


@dataclass(frozen=True)
class Block:
    header: Header
    transactions: Tuple[Transaction, ...]

    def serialize(self) -> bytes:
        return self.header.serialize() + varint(len(self.transactions)) + b"".join(t.serialize() for t in self.transactions)

    @staticmethod
    def parse(data: bytes) -> "Block":
        r = Reader(data)
        header = Header.parse(r.read(HEADER_SIZE))
        n = r.varint(limit=100_000)
        txs = tuple(Transaction.read(r) for _ in range(n))
        r.end()
        return Block(header, txs)

    def hash(self) -> bytes:
        return self.header.hash()

    @property
    def size(self) -> int:
        return len(self.serialize())

    def compute_merkle_root(self) -> Tuple[bytes, bool]:
        return merkle_root([t.txid() for t in self.transactions])
