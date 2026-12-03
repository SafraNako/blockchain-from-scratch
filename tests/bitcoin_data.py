"""Real Bitcoin data, used as an oracle for the parts of this chain that are Bitcoin's own: the header format, double SHA-256, the compact
difficulty, the Merkle tree and the retargeting rule.  Nothing here is a wallet or a network connection: the blocks are history, a few hundred
bytes each, fetched once from a public block explorer and checked against their well-known hashes."""
from __future__ import annotations

import os
from typing import List, Tuple

from kendi_blockchain.block import Header
from kendi_blockchain.crypto import sha256d
from kendi_blockchain.encoding import Reader, hex_hash

DATA = os.path.join(os.path.dirname(__file__), "data")


def fixture(height: int) -> Tuple[str, bytes]:
    """``(block hash as displayed, raw block bytes)`` of one of the five saved real blocks."""
    with open(os.path.join(DATA, "hash_%d.txt" % height)) as fh:
        h = fh.read().strip()
    with open(os.path.join(DATA, "block_%d.hex" % height)) as fh:
        return h, bytes.fromhex(fh.read().strip())


def split_bitcoin_block(raw: bytes) -> Tuple[Header, List[bytes]]:
    """The header and the *raw bytes* of each transaction of a real Bitcoin block.  A Bitcoin transaction (version, inputs with scripts and
    sequence numbers, outputs with scripts, lock time) is only walked, not interpreted: all that is needed is where it ends, to hash it."""
    r = Reader(raw)
    header = Header.parse(r.read(80))
    txs = []
    for _ in range(r.varint()):
        start = r.pos
        r.read(4)                                           # version
        segwit = r.data[r.pos : r.pos + 2] == b"\x00\x01"
        if segwit:
            raise ValueError("a segwit transaction: the blocks used here are older than that")
        for _ in range(r.varint()):
            r.read(36)
            r.varbytes()
            r.read(4)
        for _ in range(r.varint()):
            r.read(8)
            r.varbytes()
        r.read(4)                                           # lock time
        txs.append(raw[start : r.pos])
    r.end()
    return header, txs


def bitcoin_txid(raw_tx: bytes) -> bytes:
    return sha256d(raw_tx)


GENESIS_HASH = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
GENESIS_MERKLE = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
GENESIS_TX = bytes.fromhex(
    "01000000" "01" + "00" * 32 + "ffffffff" "4d" "04ffff001d0104" "45" + b"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks".hex() + "ffffffff"
    "01" "00f2052a01000000" "43" "41" "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f" "ac" "00000000"
)
GENESIS_HEADER = Header(1, bytes(32), hex_hash(GENESIS_MERKLE), 1231006505, 0x1D00FFFF, 2083236893)
