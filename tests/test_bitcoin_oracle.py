"""The parts of this chain that are Bitcoin's own, checked against Bitcoin's real history.

These are not tests of "does my code do what I think": the expected values were produced in 2009-2011 by a network of strangers.  If the
header layout, the double hash, the compact difficulty, the Merkle tree or the retargeting rule were wrong by one bit, a real block would not
verify here.
"""
import pytest

from bitcoin_data import GENESIS_HASH, GENESIS_HEADER, GENESIS_MERKLE, GENESIS_TX, bitcoin_txid, fixture, split_bitcoin_block
from kendi_blockchain.block import (
    Header, bits_to_target, compact_to_target, difficulty, merkle_branch, merkle_root, next_bits, target_to_compact, verify_branch, work_for_target,
)
from kendi_blockchain.crypto import sha256d
from kendi_blockchain.encoding import hash_hex, hex_hash

BITCOIN_POW_LIMIT = 0x00000000FFFF0000000000000000000000000000000000000000000000000000


# ------------------------------------------------------------------------------------------------------------------------------ compact difficulty


# the vectors of Bitcoin Core's own test suite (src/test/arith_uint256_tests.cpp): bits -> (target, negative, overflow)
@pytest.mark.parametrize("bits, target, negative, overflow", [
    (0x00000000, 0, False, False), (0x00123456, 0, False, False), (0x01003456, 0, False, False), (0x02000056, 0, False, False),
    (0x03000000, 0, False, False), (0x04000000, 0, False, False), (0x00923456, 0, False, False), (0x01803456, 0, False, False),
    (0x01123456, 0x12, False, False), (0x01FEDCBA, 0x7E, True, False), (0x02123456, 0x1234, False, False), (0x03123456, 0x123456, False, False),
    (0x04123456, 0x12345600, False, False), (0x04923456, 0x12345600, True, False), (0x05009234, 0x92340000, False, False),
    (0x20123456, 0x12345600 << (8 * 28), False, False), (0xFF123456, None, False, True),
])
def test_compact_to_target_matches_bitcoin_cores_test_vectors(bits, target, negative, overflow):
    t, neg, over = compact_to_target(bits)
    if target is not None:
        assert (t, neg) == (target, negative)
    assert over == overflow


@pytest.mark.parametrize("target, bits", [(0x12, 0x01120000), (0x1234, 0x02123400), (0x123456, 0x03123456), (0x12345600, 0x04123456), (0x92340000, 0x05009234),
                                           (0x12345600 << (8 * 28), 0x20123456), (0, 0)])
def test_target_to_compact_matches_bitcoin_cores_test_vectors(target, bits):
    assert target_to_compact(target) == bits


def test_the_famous_difficulty_one_and_the_wiki_examples():
    assert compact_to_target(0x1D00FFFF)[0] == 0xFFFF << (8 * (0x1D - 3)) == BITCOIN_POW_LIMIT
    assert bits_to_target(0x1D00FFFF, BITCOIN_POW_LIMIT) == BITCOIN_POW_LIMIT
    # the Bitcoin wiki's example: bits 0x1b0404cb is the target 0x0404cb * 256**(0x1b-3)
    assert compact_to_target(0x1B0404CB)[0] == 0x0404CB * 256 ** (0x1B - 3)
    assert abs(difficulty(0x1B0404CB) - 16307.42) < 0.01
    assert target_to_compact(compact_to_target(0x1B0404CB)[0]) == 0x1B0404CB
    # the work of the genesis block, as every Bitcoin node reports it (chainwork 0x100010001)
    assert work_for_target(BITCOIN_POW_LIMIT) == 0x100010001
    for bad in (0x00000000, 0x1D00FFFF + 0x00800000, 0xFF123456, 0x207FFFFF):
        with pytest.raises(ValueError):
            bits_to_target(bad, BITCOIN_POW_LIMIT)


# ------------------------------------------------------------------------------------------------------------------------------ the genesis block


def test_the_genesis_block_hashes_to_its_famous_hash():
    assert hash_hex(GENESIS_HEADER.hash()) == GENESIS_HASH
    assert GENESIS_HEADER.meets_target(BITCOIN_POW_LIMIT)
    assert len(GENESIS_HEADER.serialize()) == 80 and Header.parse(GENESIS_HEADER.serialize()) == GENESIS_HEADER


def test_the_genesis_coinbase_has_the_txid_that_is_the_merkle_root():
    assert hash_hex(bitcoin_txid(GENESIS_TX)) == GENESIS_MERKLE
    root, mutated = merkle_root([bitcoin_txid(GENESIS_TX)])
    assert hash_hex(root) == GENESIS_MERKLE and not mutated                  # a tree of one transaction is that transaction's id


def test_one_changed_bit_anywhere_breaks_the_proof_of_work():
    raw = bytearray(GENESIS_HEADER.serialize())
    for i in range(0, 80, 7):
        bad = bytearray(raw)
        bad[i] ^= 0x01
        assert not Header.parse(bytes(bad)).meets_target(BITCOIN_POW_LIMIT)


def test_block_125552_the_example_of_the_bitcoin_wiki():
    h = Header(1, hex_hash("00000000000008a3a41b85b8b29ad444def299fee21793cd8b9e567eab02cd81"),
               hex_hash("2b12fcf1b09288fcaff797d71e950e71ae42b91e8bdb2304758dfcffc2b620e3"), 1305998791, 0x1A44B9F2, 2504433986)
    assert hash_hex(h.hash()) == "00000000000000001e8d6829a8a21adc5d38d0a473b144b6765798e61f98bd1d"
    assert h.meets_target(BITCOIN_POW_LIMIT)


# ------------------------------------------------------------------------------------------------------------------------------ real blocks


@pytest.mark.parametrize("height, ntx", [(170, 2), (100000, 4), (30240, 1), (32255, 1), (32256, 1)])
def test_real_blocks_hash_pass_their_proof_of_work_and_have_the_merkle_root_we_compute(height, ntx):
    block_hash, raw = fixture(height)
    header, txs = split_bitcoin_block(raw)
    assert hash_hex(header.hash()) == block_hash                             # the header format and the double SHA-256
    assert header.meets_target(BITCOIN_POW_LIMIT)                            # the compact target and the comparison
    assert len(txs) == ntx
    txids = [bitcoin_txid(t) for t in txs]
    root, mutated = merkle_root(txids)
    assert root == header.merkle_root and not mutated                        # the Merkle tree, with 1, 2 and 4 leaves
    for i, txid in enumerate(txids):                                         # and the proofs that a transaction is in the block
        branch = merkle_branch(txids, i)
        assert verify_branch(txid, branch, root)
        assert not verify_branch(sha256d(txid), branch, root)


def test_block_170_holds_the_first_bitcoin_payment_between_people():
    block_hash, raw = fixture(170)
    assert block_hash == "00000000d1145790a8694403d4063f323d499e655c83426834d4ce2f8dd4a2ee"
    header, txs = split_bitcoin_block(raw)
    assert hash_hex(bitcoin_txid(txs[1])) == "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"       # Satoshi to Hal Finney
    assert header.time == 1231731025


def test_block_100000_has_the_hash_every_bitcoin_node_knows():
    block_hash, raw = fixture(100000)
    assert block_hash == "000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506"
    assert hash_hex(split_bitcoin_block(raw)[0].hash()) == block_hash


def test_a_duplicated_transaction_makes_a_mutated_tree_that_the_tree_function_reports():
    _, raw = fixture(100000)
    header, txs = split_bitcoin_block(raw)
    ids = [bitcoin_txid(t) for t in txs]
    root3, m3 = merkle_root(ids[:3])
    root4, m4 = merkle_root(ids[:3] + [ids[2]])          # [a, b, c] and [a, b, c, c]: the same root (CVE-2012-2459)
    assert root3 == root4 and not m3 and m4


# ------------------------------------------------------------------------------------------------------------------------------ the retarget


def test_the_first_real_difficulty_change_of_bitcoin_is_reproduced():
    """Block 32256 was the first retarget of Bitcoin (2016 blocks after 30240).  The new difficulty was computed by the network from the timestamps of
    blocks 30240 and 32255; our rule, run on those two numbers, must land on exactly the bits that block 32256 carries."""
    _, first_raw = fixture(30240)
    _, last_raw = fixture(32255)
    _, new_raw = fixture(32256)
    first, last, new = split_bitcoin_block(first_raw)[0], split_bitcoin_block(last_raw)[0], split_bitcoin_block(new_raw)[0]
    assert last.bits == 0x1D00FFFF and new.bits != last.bits                       # the difficulty really changed here
    assert new.prev_hash == last.hash()                                           # and the blocks really are neighbours
    got = next_bits(last.bits, first.time, last.time, spacing=600, interval=2016, pow_limit=BITCOIN_POW_LIMIT)
    assert got == new.bits, "%08x != %08x" % (got, new.bits)
    assert new.meets_target(BITCOIN_POW_LIMIT)


def test_the_retarget_rule_clamps_and_never_goes_below_difficulty_one():
    limit = BITCOIN_POW_LIMIT
    week2 = 600 * 2016
    old = compact_to_target(0x1B0404CB)[0]
    assert next_bits(0x1B0404CB, 0, week2 // 100, 600, 2016, limit) == target_to_compact(old // 4)          # 100 times too fast: at most 4 times harder
    assert next_bits(0x1B0404CB, 0, week2 * 100, 600, 2016, limit) == target_to_compact(old * 4)            # 100 times too slow: at most 4 times easier
    assert next_bits(0x1D00FFFF, 0, week2 * 10, 600, 2016, limit) == 0x1D00FFFF                              # already as easy as allowed
    assert next_bits(0x1B0404CB, 0, week2, 600, 2016, limit) == 0x1B0404CB                                   # exactly on schedule: unchanged
    assert compact_to_target(next_bits(0x1B0404CB, 0, week2 * 2, 600, 2016, limit))[0] // 10 ** 40 == (old * 2) // 10 ** 40   # twice too slow: twice as easy
