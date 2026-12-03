"""Transactions: coins are *unspent outputs*, a transaction destroys some and creates others.

An output is a value locked to the 20-byte hash of a public key.  An input names one earlier output (the id of the transaction that made
it and its position) and unlocks it by showing the public key (whose hash must be the one in the output) and a signature, with that key, of
the whole transaction.  Whatever the inputs hold and the outputs do not take is the *fee*, which the miner of the block may keep.  The first
transaction of a block, the **coinbase**, has no real input: it creates the block's reward out of nothing, and is how coins come to exist.

Rules that make an id impossible to change from outside: signatures are a fixed 64 bytes, public keys a fixed 33, ``s`` is in the lower half
(see :mod:`crypto`), and a byte string may be written in only one way.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional, Tuple

from . import crypto
from .encoding import DecodeError, Reader, varbytes, varint

COIN = 100_000_000                       # the smallest unit is 1/100,000,000 of a coin
MAX_MONEY = 21_000_000 * COIN            # no amount, and no sum of amounts, may exceed this: it also keeps every sum within 64 bits
COINBASE_PREV_INDEX = 0xFFFFFFFF
MAX_COINBASE_DATA = 100
MAX_TX_BYTES = 100_000
SIGHASH_DOMAIN = b"kendi-blockchain sighash v1"


@dataclass(frozen=True)
class OutPoint:
    txid: bytes
    index: int

    def __repr__(self) -> str:
        return "%s:%d" % (self.txid[::-1].hex()[:12], self.index)


@dataclass(frozen=True)
class TxIn:
    prev_txid: bytes
    prev_index: int
    sig: bytes = b""          # 64 bytes (r||s); in a coinbase: the height and any message
    pubkey: bytes = b""       # 33 bytes, compressed; empty in a coinbase

    @property
    def outpoint(self) -> OutPoint:
        return OutPoint(self.prev_txid, self.prev_index)


@dataclass(frozen=True)
class TxOut:
    value: int
    recipient: bytes          # 20 bytes: the hash of the public key that may spend this

    def serialize(self) -> bytes:
        return struct.pack("<Q", self.value) + self.recipient


@dataclass(frozen=True)
class Transaction:
    inputs: Tuple[TxIn, ...]
    outputs: Tuple[TxOut, ...]

    # -------------------------------------------------------------------------------------------------- bytes
    def serialize(self, *, blank_signatures: bool = False) -> bytes:
        out = [varint(len(self.inputs))]
        for i in self.inputs:
            out.append(i.prev_txid + struct.pack("<I", i.prev_index))
            out.append(varbytes(b"" if blank_signatures else i.sig))
            out.append(varbytes(b"" if blank_signatures else i.pubkey))
        out.append(varint(len(self.outputs)))
        for o in self.outputs:
            out.append(o.serialize())
        return b"".join(out)

    @staticmethod
    def read(r: Reader) -> "Transaction":
        n_in = r.varint(limit=10_000)
        ins = []
        for _ in range(n_in):
            prev = r.read(32)
            (index,) = struct.unpack("<I", r.read(4))
            ins.append(TxIn(prev, index, r.varbytes(limit=MAX_COINBASE_DATA), r.varbytes(limit=64)))
        n_out = r.varint(limit=10_000)
        outs = []
        for _ in range(n_out):
            value = r.u64()
            outs.append(TxOut(value, r.read(20)))
        return Transaction(tuple(ins), tuple(outs))

    @staticmethod
    def parse(data: bytes) -> "Transaction":
        r = Reader(data)
        tx = Transaction.read(r)
        r.end()
        return tx

    def txid(self) -> bytes:
        return crypto.sha256d(self.serialize())

    @property
    def size(self) -> int:
        return len(self.serialize())

    # -------------------------------------------------------------------------------------------------- coinbase
    @property
    def is_coinbase(self) -> bool:
        return len(self.inputs) == 1 and self.inputs[0].prev_txid == bytes(32) and self.inputs[0].prev_index == COINBASE_PREV_INDEX

    @staticmethod
    def make_coinbase(height: int, value: int, recipient: bytes, extra: bytes = b"") -> "Transaction":
        """The reward transaction of the block at ``height``.  The height is written into it so that two coinbases never have the same id (otherwise
        the reward of one block could replace the reward of another in the set of unspent outputs)."""
        if len(extra) > MAX_COINBASE_DATA - 4:
            raise ValueError("too much coinbase data")
        return Transaction((TxIn(bytes(32), COINBASE_PREV_INDEX, struct.pack("<I", height) + extra, b""),), (TxOut(value, recipient),))

    def coinbase_height(self) -> Optional[int]:
        if not self.is_coinbase or len(self.inputs[0].sig) < 4:
            return None
        return struct.unpack("<I", self.inputs[0].sig[:4])[0]

    # -------------------------------------------------------------------------------------------------- signing
    def sighash(self, index: int, spent: TxOut) -> bytes:
        """What input ``index`` signs: the whole transaction with every signature blanked, which input this is, and the value and lock of the output
        being spent (so a signature also commits to *how much* is spent, and cannot be reused for another input or another coin)."""
        return crypto.sha256d(SIGHASH_DOMAIN + self.serialize(blank_signatures=True) + struct.pack("<I", index) + spent.serialize())

    def sign(self, index: int, private_key: int, spent: TxOut) -> "Transaction":
        pub = crypto.public_key(private_key)
        if crypto.pubkey_hash(pub) != spent.recipient:
            raise ValueError("this key does not own that output")
        signature = crypto.sign(private_key, self.sighash(index, spent))
        ins = list(self.inputs)
        old = ins[index]
        ins[index] = TxIn(old.prev_txid, old.prev_index, signature, pub)
        return Transaction(tuple(ins), self.outputs)

    def verify_input(self, index: int, spent: TxOut) -> bool:
        i = self.inputs[index]
        return len(i.pubkey) == 33 and crypto.pubkey_hash(i.pubkey) == spent.recipient and crypto.verify(i.pubkey, self.sighash(index, spent), i.sig)


def check_transaction(tx: Transaction) -> Optional[str]:
    """The rules that need no knowledge of the chain.  ``None`` if the transaction is well formed, else what is wrong."""
    if not tx.inputs:
        return "no inputs"
    if not tx.outputs:
        return "no outputs"
    if tx.size > MAX_TX_BYTES:
        return "too big"
    total = 0
    for o in tx.outputs:
        if o.value <= 0 or o.value > MAX_MONEY:
            return "an output value outside 1..MAX_MONEY"
        if len(o.recipient) != 20:
            return "a recipient is not 20 bytes"
        total += o.value
        if total > MAX_MONEY:
            return "the outputs add up to more than MAX_MONEY"
    if tx.is_coinbase:
        if not 4 <= len(tx.inputs[0].sig) <= MAX_COINBASE_DATA or tx.inputs[0].pubkey:
            return "a malformed coinbase input"
        return None
    seen = set()
    for i in tx.inputs:
        if i.prev_txid == bytes(32) and i.prev_index == COINBASE_PREV_INDEX:
            return "a coinbase input in an ordinary transaction"
        if len(i.prev_txid) != 32:
            return "a bad previous txid"
        if i.outpoint in seen:
            return "the same output is spent twice by one transaction"
        seen.add(i.outpoint)
        if len(i.sig) != 64 or len(i.pubkey) != 33:
            return "a signature or key of the wrong size"
    return None


__all__ = ["COIN", "MAX_MONEY", "OutPoint", "TxIn", "TxOut", "Transaction", "check_transaction", "DecodeError"]
