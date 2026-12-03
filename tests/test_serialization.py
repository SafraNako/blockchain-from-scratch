import dataclasses
import random

import pytest

from chainutil import fund, make_block, new_chain, pay
from kendi_blockchain.block import Block, Header
from kendi_blockchain.encoding import DecodeError, varint
from kendi_blockchain.transaction import COIN, Transaction


def a_block():
    c = new_chain()
    fund(c, "alice")
    return c, make_block(c, c.tip, [pay(c, "alice", "bob", COIN), ], fees=2000)


def test_transactions_and_blocks_roundtrip_byte_for_byte():
    c, block = a_block()
    for tx in block.transactions:
        assert Transaction.parse(tx.serialize()) == tx and Transaction.parse(tx.serialize()).txid() == tx.txid()
    assert Block.parse(block.serialize()) == block and Block.parse(block.serialize()).hash() == block.hash()
    assert Header.parse(block.header.serialize()) == block.header and block.size == len(block.serialize())


def test_the_id_depends_on_everything_including_the_signature():
    c, block = a_block()
    tx = block.transactions[1]
    other = dataclasses.replace(tx, outputs=tuple(dataclasses.replace(o, value=o.value - 1) for o in tx.outputs))
    assert other.txid() != tx.txid()
    s = bytearray(tx.inputs[0].sig)
    s[0] ^= 1
    assert dataclasses.replace(tx, inputs=(dataclasses.replace(tx.inputs[0], sig=bytes(s)),)).txid() != tx.txid()
    blank = tx.serialize(blank_signatures=True)
    assert len(blank) < len(tx.serialize())


def test_truncation_trailing_bytes_and_bad_lengths_are_decode_errors_never_crashes():
    c, block = a_block()
    raw = block.serialize()
    for cut in (0, 1, 79, 80, 81, 100, len(raw) - 1):
        with pytest.raises(DecodeError):
            Block.parse(raw[:cut])
    with pytest.raises(DecodeError):
        Block.parse(raw + b"\x00")
    with pytest.raises(DecodeError):
        Block.parse(raw[:80] + b"\xfd\x01\x00" + raw[81:])                                 # a CompactSize that could be shorter
    with pytest.raises(DecodeError):
        Block.parse(raw[:80] + varint(10 ** 9) + raw[81:])                                  # a transaction count that cannot be true
    with pytest.raises(DecodeError):
        Header.parse(raw[:79])


def test_random_garbage_and_random_bit_flips_never_crash_the_parsers():
    c, block = a_block()
    raw = block.serialize()
    rng = random.Random(5)
    for _ in range(1500):
        data = bytearray(raw)
        for _ in range(rng.randrange(1, 5)):
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        try:
            parsed = Block.parse(bytes(data))
            parsed.compute_merkle_root()
        except DecodeError:
            pass
    for _ in range(1500):
        try:
            Block.parse(rng.randbytes(rng.randrange(0, 400)))
        except DecodeError:
            pass
        try:
            Transaction.parse(rng.randbytes(rng.randrange(0, 300)))
        except DecodeError:
            pass


def test_merkle_proofs_of_a_block_of_ours():
    from kendi_blockchain.block import merkle_branch, merkle_root, verify_branch
    c, block = a_block()
    ids = [t.txid() for t in block.transactions]
    root, mutated = merkle_root(ids)
    assert root == block.header.merkle_root and not mutated
    for i in range(len(ids)):
        assert verify_branch(ids[i], merkle_branch(ids, i), root)
    assert merkle_root([]) == (bytes(32), False) and merkle_root([ids[0]]) == (ids[0], False)
