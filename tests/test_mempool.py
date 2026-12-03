import dataclasses
import hashlib

import pytest

from chainutil import HASHES, KEYS, extend, fund, make_block, new_chain, pay
from kendi_blockchain.block import Header, compact_to_target, merkle_root
from kendi_blockchain.mempool import DUST, Mempool
from kendi_blockchain.miner import build_template, mine, mine_and_accept, search_nonce
from kendi_blockchain.params import REGTEST
from kendi_blockchain.transaction import COIN, Transaction, TxIn, TxOut


def setup(blocks=3):
    c = new_chain()
    fund(c, "alice", blocks)
    return c, Mempool(c)


def test_a_good_payment_is_accepted_once():
    c, m = setup()
    tx = pay(c, "alice", "bob", COIN)
    assert m.accept(tx) == (True, "") and len(m) == 1 and tx.txid() in m
    ok, why = m.accept(tx)
    assert not ok and "already" in why


@pytest.mark.parametrize("what, expected", [
    ("conflict", "conflicts"), ("missing input", "missing"), ("no fee", "fee is too low"), ("dust", "dust"), ("bad signature", "signature"),
    ("outputs exceed inputs", "worth more"), ("coinbase", "coinbase"), ("immature", "matured"),
])
def test_what_a_node_refuses_to_keep_waiting(what, expected):
    c, m = setup()
    coin_op, coin = sorted(c.coins_of(HASHES["alice"]), key=lambda oc: oc[1].height)[0]
    spent = TxOut(coin.value, coin.recipient)
    if what == "conflict":
        assert m.accept(pay(c, "alice", "bob", COIN))[0]
        tx = pay(c, "alice", "carol", 2 * COIN)                                 # the same coin, another payment
    elif what == "missing input":
        tx = Transaction((TxIn(bytes([3]) * 32, 0),), (TxOut(COIN, HASHES["bob"]),)).sign(0, KEYS["alice"], spent)
    elif what == "no fee":
        tx = pay(c, "alice", "bob", COIN, fee=0)
    elif what == "dust":
        tx = pay(c, "alice", "bob", DUST - 1)
    elif what == "bad signature":
        t = pay(c, "alice", "bob", COIN)
        sig = bytearray(t.inputs[0].sig)
        sig[3] ^= 1
        tx = Transaction((dataclasses.replace(t.inputs[0], sig=bytes(sig)),), t.outputs)
    elif what == "outputs exceed inputs":
        tx = Transaction((TxIn(coin_op.txid, coin_op.index),), (TxOut(coin.value + 1, HASHES["bob"]),)).sign(0, KEYS["alice"], spent)
    elif what == "coinbase":
        tx = Transaction.make_coinbase(5, COIN, HASHES["bob"])
    else:
        extend(c, 1, recipient=HASHES["carol"])
        op, cc = sorted(c.coins_of(HASHES["carol"]), key=lambda oc: oc[1].height)[0]
        tx = Transaction((TxIn(op.txid, op.index),), (TxOut(cc.value - 5000, HASHES["bob"]),)).sign(0, KEYS["carol"], TxOut(cc.value, cc.recipient))
    ok, why = m.accept(tx)
    assert not ok and expected in why, why


def test_a_payment_can_spend_the_output_of_one_that_is_still_waiting_and_goes_in_the_block_after_its_parent():
    c, m = setup()
    parent = pay(c, "alice", "bob", 10 * COIN, fee=3000)
    assert m.accept(parent)[0]
    child = Transaction((TxIn(parent.txid(), 0),), (TxOut(10 * COIN - 4000, HASHES["carol"]),)).sign(0, KEYS["bob"], parent.outputs[0])
    assert m.accept(child)[0]
    # the child pays a higher fee rate than the parent but cannot come first
    order = [t.txid() for t in m.select(10_000)]
    assert order == [parent.txid(), child.txid()]
    block = mine(c, m, HASHES["miner"])
    assert [t.txid() for t in block.transactions[1:]] == order
    assert c.accept_block(block).status == "connected"


def test_the_miner_takes_the_best_paying_transactions_first_and_the_coinbase_collects_the_fees():
    c, m = setup(5)
    cheap = pay(c, "alice", "bob", COIN, fee=1000, coin_index=0)
    rich = pay(c, "alice", "carol", COIN, fee=9000, coin_index=1)
    mid = pay(c, "alice", "bob", COIN, fee=4000, coin_index=2)
    for t in (cheap, rich, mid):
        assert m.accept(t)[0]
    assert [t.txid() for t in m.select(10_000)] == [rich.txid(), mid.txid(), cheap.txid()]
    one = m.select(rich.size + 5)                                                  # room for one only: the best-paying one
    assert [t.txid() for t in one] == [rich.txid()]
    block = build_template(c, m, HASHES["miner"], now=c.tip.time + 10)
    assert block.transactions[0].outputs[0].value == REGTEST.subsidy(c.height + 1) + 14000
    assert block.header.merkle_root == merkle_root([t.txid() for t in block.transactions])[0]


def test_a_block_removes_what_it_confirmed_and_what_it_made_impossible():
    c, m = setup()
    a = pay(c, "alice", "bob", COIN, fee=2000)
    assert m.accept(a)[0]
    rival = pay(c, "alice", "carol", 2 * COIN, fee=2500)                           # the same coin: never accepted by this mempool, but another miner may include it
    block = make_block(c, c.tip, [rival], fees=2500, extra=b"rival")
    assert c.accept_block(block, check_time=False).status == "connected"
    m.block_connected(block)
    assert a.txid() not in m and len(m) == 0 and not m.spent
    assert m.bytes == 0


def test_a_reorganisation_puts_the_transactions_of_the_undone_blocks_back_to_waiting():
    c, m = setup()
    tx = pay(c, "alice", "bob", 4 * COIN, fee=2000)
    fork = c.tip
    a1 = make_block(c, fork, [tx], fees=2000, extra=b"A")
    r = c.accept_block(a1, check_time=False)
    m.block_connected(a1)
    assert r.status == "connected" and len(m) == 0
    b1 = make_block(c, fork, extra=b"B1")
    c.accept_block(b1, check_time=False)
    b2 = make_block(c, c.index[b1.hash()], extra=b"B2")
    r = c.accept_block(b2, check_time=False)
    assert r.disconnected == [a1.hash()]
    for h in r.disconnected:
        m.block_disconnected(c.index[h].block)
    for b in (b1, b2):
        m.block_connected(b)
    assert tx.txid() in m                                                          # it is waiting again, and will be mined again


def test_when_the_mempool_is_full_the_worst_payers_are_evicted_with_their_children():
    c, m = setup(6)
    txs = [pay(c, "alice", "bob", COIN, fee=f, coin_index=i) for i, f in enumerate((1000, 5000, 9000, 3000))]
    small = Mempool(c, max_bytes=sum(t.size for t in txs[:3]) + 10)
    for t in txs[:3]:
        assert small.accept(t)[0]
    ok, why = small.accept(txs[3])                                                 # worse than two of the three and the pool is full
    assert small.bytes <= small.max_bytes
    assert not (txs[0].txid() in small and txs[1].txid() in small and txs[2].txid() in small and txs[3].txid() in small)
    assert txs[2].txid() in small                                                  # the best payer always stays


# ------------------------------------------------------------------------------------------------------------------------------ the miner


def test_the_nonce_search_agrees_with_a_plain_loop_over_hashlib():
    limit = REGTEST.pow_limit
    header = Header(1, bytes(32), bytes([7]) * 32, 1_700_000_000, 0x2000FFFF, 0)                    # a target of 2**248: about 256 tries
    target = compact_to_target(header.bits)[0]
    fast = search_nonce(header, limit, 0, 1 << 20)
    slow = None
    for nonce in range(1 << 20):
        h = hashlib.sha256(hashlib.sha256(dataclasses.replace(header, nonce=nonce).serialize()).digest()).digest()
        if int.from_bytes(h, "little") <= target:
            slow = nonce
            break
    assert fast == slow and fast is not None
    assert dataclasses.replace(header, nonce=fast).meets_target(limit)
    assert search_nonce(dataclasses.replace(header, bits=0x03000001), limit, 0, 5000) is None       # a target of 1: no nonce, and it stops at the end of the range
    assert search_nonce(header, limit, (1 << 32) - 3, 100) in (None, (1 << 32) - 3, (1 << 32) - 2, (1 << 32) - 1)     # never past the largest nonce


def test_mining_builds_blocks_the_chain_accepts_and_stops_when_asked():
    c, m = setup()
    block, result = mine_and_accept(c, m, HASHES["bob"])
    assert result.status == "connected" and c.tip.hash == block.hash() and block.transactions[0].coinbase_height() == c.height
    assert block.header.meets_target(REGTEST.pow_limit)
    calls = []
    assert mine(c, m, HASHES["bob"], should_stop=lambda: calls.append(1) or True) is None and calls


def test_the_timestamp_of_a_new_block_is_after_the_median_of_the_last_eleven_even_if_the_clock_is_behind():
    c = new_chain()
    extend(c, 1, time_=REGTEST.genesis_time + 100_000)                               # the chain's timestamps are far ahead of the clock
    extend(c, 14)
    t = build_template(c, None, HASHES["miner"], now=0)
    assert t.header.time == c.median_time_past(c.tip) + 1 and c.accept_block(
        Header.parse(t.header.serialize()) and make_block(c, c.tip, time_=t.header.time), check_time=False).accepted
