import dataclasses

import pytest

from chainutil import HASHES, KEYS, PUBS, extend, fund, make_block, new_chain, pay
from kendi_blockchain import crypto
from kendi_blockchain.block import Block, Header, merkle_root
from kendi_blockchain.chain import Chain, check_block
from kendi_blockchain.miner import search_nonce
from kendi_blockchain.params import NETWORKS, REGTEST
from kendi_blockchain.transaction import COIN, MAX_MONEY, Transaction, TxIn, TxOut


def test_every_network_has_a_valid_genesis_block_that_nobody_can_spend():
    for p in NETWORKS.values():
        g = p.genesis_block()
        assert check_block(g, p) is None and g.header.meets_target(p.pow_limit)
        c = Chain(p)
        assert c.height == 0 and c.utxo == {} and c.total_supply() == 0 and c.tip.hash == g.hash()


def test_mining_creates_coins_and_the_supply_is_exactly_the_sum_of_the_rewards():
    c = new_chain()
    extend(c, 12, recipient=HASHES["alice"])
    assert c.height == 12 and c.total_supply() == sum(REGTEST.subsidy(h) for h in range(1, 13)) == 12 * 50 * COIN
    assert c.balance_of(HASHES["alice"]) == 600 * COIN


def test_the_reward_halves_and_ends():
    p = REGTEST
    assert [p.subsidy(h) for h in (0, 149, 150, 299, 300, 450)] == [50 * COIN, 50 * COIN, 25 * COIN, 25 * COIN, 12 * COIN + COIN // 2, 6 * COIN + COIN // 4]
    assert p.subsidy(150 * 64) == 0 and p.subsidy(150 * 70) == 0
    total = sum(p.subsidy(h) for h in range(0, 150 * 64))
    assert total < MAX_MONEY                                                   # the supply is finite and below the cap
    small = REGTEST.with_(halving_interval=3)
    c = new_chain(small)
    extend(c, 9)
    assert [small.subsidy(h) for h in range(1, 10)] == [50 * COIN, 50 * COIN, 25 * COIN, 25 * COIN, 25 * COIN, 12 * COIN + COIN // 2, 12 * COIN + COIN // 2,
                                                          12 * COIN + COIN // 2, 6 * COIN + COIN // 4]
    assert c.total_supply() == 2 * 50 * COIN + 3 * 25 * COIN + 3 * (25 * COIN // 2) + 25 * COIN // 4


def test_a_payment_moves_coins_and_the_miner_keeps_the_fee():
    c = new_chain()
    fund(c, "alice")
    tx = pay(c, "alice", "bob", 10 * COIN, fee=5000)
    r = c.accept_block(make_block(c, c.tip, [tx], recipient=HASHES["carol"], fees=5000, extra=b"pay"), check_time=False)
    assert r.status == "connected"
    assert c.balance_of(HASHES["bob"]) == 10 * COIN
    assert c.balance_of(HASHES["alice"]) == 50 * COIN - 10 * COIN - 5000
    assert c.balance_of(HASHES["carol"]) == 50 * COIN + 5000
    assert c.total_supply() == sum(REGTEST.subsidy(h) for h in range(1, c.height + 1))     # fees move coins, they do not create them


def test_a_mined_reward_cannot_be_spent_until_it_has_matured():
    c = new_chain()
    extend(c, 1, recipient=HASHES["alice"])
    for blocks_after in range(REGTEST.maturity - 1):                            # still immature
        tx = pay(c, "alice", "bob", COIN)
        r = c.accept_block(make_block(c, c.tip, [tx], fees=2000, extra=b"early%d" % blocks_after), check_time=False)
        assert r.status == "invalid" and "matured" in r.reason
        extend(c, 1)
    tx = pay(c, "alice", "bob", COIN)                                           # now height 1 + maturity - 1: the next block is the first that may
    assert c.accept_block(make_block(c, c.tip, [tx], fees=2000, extra=b"ok"), check_time=False).status == "connected"


# ------------------------------------------------------------------------------------------------------------------------------ rejecting blocks


EXPECTED_REASON = {
    "bad pow": "proof of work", "bad merkle": "Merkle root", "no coinbase": "not a coinbase", "two coinbases": "more than one coinbase",
    "greedy coinbase": "claims more than", "wrong height": "commit to the height", "bad bits": "difficulty", "old timestamp": "median", "oversize": "too big",
    "same tx twice": "same transaction twice", "spends nothing": "does not exist", "double spend in a block": "already spent", "spends a spent coin": "already spent",
    "bad signature": "signature", "someone else's coin": "signature", "outputs exceed inputs": "worth more", "zero output": "output value", "huge output": "output value",
    "overflowing outputs": "more than MAX_MONEY", "no inputs": "no inputs", "no outputs": "no outputs", "high s": "signature", "uncompressed key": "wrong size",
    "signature of another tx": "signature", "coinbase input in a tx": "more than one coinbase", "duplicate input": "spent twice", "mutated merkle": "same transaction twice",
    "bad version": "version", "too far in the future": "future",
}


def ctx():
    c = new_chain()
    fund(c, "alice", 2)
    return c


def verdict(c, **kw):
    kw.setdefault("extra", b"t")
    block = kw.pop("block", None) or make_block(c, c.tip, **kw)
    r = c.accept_block(block, check_time=kw.pop("check_time", False))
    return r.status, r.reason


@pytest.mark.parametrize("what", ["bad pow", "bad merkle", "no coinbase", "two coinbases", "greedy coinbase", "wrong height", "bad bits", "old timestamp", "oversize",
                                   "same tx twice", "spends nothing", "double spend in a block", "spends a spent coin", "bad signature", "someone else's coin",
                                   "outputs exceed inputs", "zero output", "huge output", "overflowing outputs", "no inputs", "no outputs", "high s", "uncompressed key",
                                   "signature of another tx", "coinbase input in a tx", "duplicate input", "mutated merkle", "bad version", "orphan", "too far in the future"])
def test_every_kind_of_bad_block_is_refused_and_changes_nothing(what):
    c = ctx()
    before = (c.tip.hash, c.utxo_commitment(), len(c.index))
    good_tx = pay(c, "alice", "bob", COIN)
    coin_op, coin = sorted(c.coins_of(HASHES["alice"]), key=lambda oc: oc[1].height)[0]
    spent_out = TxOut(coin.value, coin.recipient)
    parent = c.tip

    def signed(outs, index=0, key="alice", ins=None):
        tx = Transaction(tuple(ins or [TxIn(coin_op.txid, coin_op.index)]), tuple(outs))
        return tx.sign(0, KEYS[key], spent_out) if key else tx

    if what == "bad pow":
        b = make_block(c, parent, solve=False)
        b = Block(Header(1, parent.hash, b.header.merkle_root, b.header.time, 0x1D00FFFF, 0), b.transactions)       # a much harder target than any nonce satisfies
        status, reason = verdict(c, block=b)
    elif what == "bad merkle":
        status, reason = verdict(c, mutate_root=True)
    elif what == "no coinbase":
        b = make_block(c, parent, [good_tx], fees=2000)
        txs = b.transactions[1:]
        root, _ = merkle_root([t.txid() for t in txs])
        h = Header(1, parent.hash, root, b.header.time, b.header.bits, 0)
        h = dataclasses.replace(h, nonce=search_nonce(h, REGTEST.pow_limit))
        status, reason = verdict(c, block=Block(h, txs))
    elif what == "two coinbases":
        cb2 = Transaction.make_coinbase(c.height + 1, 1, HASHES["bob"], b"second")
        status, reason = verdict(c, txs=[cb2])
    elif what == "greedy coinbase":
        status, reason = verdict(c, value=REGTEST.subsidy(c.height + 1) + 1)
    elif what == "wrong height":
        status, reason = verdict(c, height=c.height + 5)
    elif what == "bad bits":
        status, reason = verdict(c, bits=0x2000FFFF)
    elif what == "old timestamp":
        status, reason = verdict(c, time_=c.median_time_past(parent))
    elif what == "oversize":
        limit = len(REGTEST.genesis_block().serialize()) + 5                       # room for the genesis block and not much more
        small = new_chain(REGTEST.with_(max_block_bytes=limit))
        status, reason = verdict(small, txs=[], extra=b"x" * 90)
        assert "too big" in reason
        before = (small.tip.hash, small.utxo_commitment(), len(small.index))
        c = small
    elif what == "same tx twice":
        status, reason = verdict(c, txs=[good_tx, good_tx], fees=4000)
    elif what == "spends nothing":
        ghost = Transaction((TxIn(bytes([7]) * 32, 0),), (TxOut(COIN, HASHES["bob"]),)).sign(0, KEYS["alice"], TxOut(50 * COIN, HASHES["alice"]))
        status, reason = verdict(c, txs=[ghost], fees=0)
    elif what == "double spend in a block":
        other = signed([TxOut(COIN, HASHES["carol"]), TxOut(coin.value - COIN - 2000, HASHES["alice"])])
        status, reason = verdict(c, txs=[good_tx, other], fees=4000)
    elif what == "spends a spent coin":
        extend(c, 1, txs=[good_tx], fees=2000)
        before = (c.tip.hash, c.utxo_commitment(), len(c.index))
        status, reason = verdict(c, txs=[good_tx], fees=2000)
    elif what == "bad signature":
        t = good_tx
        sig = bytearray(t.inputs[0].sig)
        sig[10] ^= 1
        bad = Transaction((TxIn(t.inputs[0].prev_txid, t.inputs[0].prev_index, bytes(sig), t.inputs[0].pubkey),), t.outputs)
        status, reason = verdict(c, txs=[bad], fees=2000)
    elif what == "someone else's coin":
        thief = Transaction((TxIn(coin_op.txid, coin_op.index),), (TxOut(coin.value - 2000, HASHES["bob"]),))
        thief = Transaction((TxIn(coin_op.txid, coin_op.index, crypto.sign(KEYS["bob"], thief.sighash(0, spent_out)), PUBS["bob"]),), thief.outputs)
        status, reason = verdict(c, txs=[thief], fees=2000)
    elif what == "outputs exceed inputs":
        status, reason = verdict(c, txs=[signed([TxOut(coin.value + 1, HASHES["bob"])])])
    elif what == "zero output":
        status, reason = verdict(c, txs=[signed([TxOut(0, HASHES["bob"]), TxOut(coin.value, HASHES["alice"])])])
    elif what == "huge output":
        status, reason = verdict(c, txs=[signed([TxOut(MAX_MONEY + 1, HASHES["bob"])])])
    elif what == "overflowing outputs":
        status, reason = verdict(c, txs=[signed([TxOut(MAX_MONEY, HASHES["bob"]), TxOut(MAX_MONEY, HASHES["bob"])])])
    elif what == "no inputs":
        status, reason = verdict(c, txs=[Transaction((), (TxOut(COIN, HASHES["bob"]),))])
    elif what == "no outputs":
        status, reason = verdict(c, txs=[signed([])])
    elif what == "high s":
        t = good_tx
        s = int.from_bytes(t.inputs[0].sig[32:], "big")
        flipped = t.inputs[0].sig[:32] + (crypto.N - s).to_bytes(32, "big")
        bad = Transaction((TxIn(t.inputs[0].prev_txid, t.inputs[0].prev_index, flipped, t.inputs[0].pubkey),), t.outputs)
        status, reason = verdict(c, txs=[bad], fees=2000)
    elif what == "uncompressed key":
        t = good_tx
        bad = Transaction((TxIn(t.inputs[0].prev_txid, t.inputs[0].prev_index, t.inputs[0].sig, b"\x04" + bytes(64)),), t.outputs)
        status, reason = verdict(c, txs=[bad], fees=2000)
    elif what == "signature of another tx":
        a = pay(c, "alice", "bob", COIN)
        b2 = pay(c, "alice", "carol", COIN)
        bad = Transaction((TxIn(b2.inputs[0].prev_txid, b2.inputs[0].prev_index, a.inputs[0].sig, a.inputs[0].pubkey),), b2.outputs)
        status, reason = verdict(c, txs=[bad], fees=2000)
    elif what == "coinbase input in a tx":
        status, reason = verdict(c, txs=[Transaction((TxIn(bytes(32), 0xFFFFFFFF, b"\0" * 8, b""),), (TxOut(COIN, HASHES["bob"]),))])
    elif what == "duplicate input":
        status, reason = verdict(c, txs=[signed([TxOut(COIN, HASHES["bob"])], ins=[TxIn(coin_op.txid, coin_op.index), TxIn(coin_op.txid, coin_op.index)])])
    elif what == "mutated merkle":
        a, b2 = pay(c, "alice", "bob", COIN, fee=2000), pay(c, "alice", "carol", COIN, fee=2000, coin_index=1)
        cb = Transaction.make_coinbase(c.height + 1, 50 * COIN + 4000, HASHES["miner"], b"m")
        ids = [cb.txid(), a.txid(), b2.txid(), b2.txid()]
        root, mutated = merkle_root(ids)
        assert mutated
        h = Header(1, parent.hash, root, parent.time + 1, parent.bits, 0)
        h = dataclasses.replace(h, nonce=search_nonce(h, REGTEST.pow_limit))
        status, reason = verdict(c, block=Block(h, (cb, a, b2, b2)))
    elif what == "bad version":
        b = make_block(c, parent, solve=False)
        h = dataclasses.replace(b.header, version=0)
        h = dataclasses.replace(h, nonce=search_nonce(h, REGTEST.pow_limit))
        status, reason = verdict(c, block=Block(h, b.transactions))
    elif what == "orphan":
        b = make_block(c, parent)
        h = dataclasses.replace(b.header, prev_hash=bytes([9]) * 32)
        h = dataclasses.replace(h, nonce=search_nonce(h, REGTEST.pow_limit))
        status, reason = verdict(c, block=Block(h, b.transactions))
        assert status == "orphan"
    elif what == "too far in the future":
        b = make_block(c, parent, time_=int(c.clock()) + REGTEST.max_future + 100)
        r = c.accept_block(b, check_time=True)
        status, reason = r.status, r.reason
    else:  # pragma: no cover
        raise AssertionError(what)
    if what != "orphan":
        assert status == "invalid", (what, status, reason)
        assert EXPECTED_REASON[what] in reason, (what, reason)
    assert c.tip.hash == before[0] and c.utxo_commitment() == before[1], what                # nothing about the chain changed


# ------------------------------------------------------------------------------------------------------------------------------ forks and reorganisations


def snapshot(c):
    return c.tip.hash, c.utxo_commitment(), c.total_supply()


def test_blocks_out_of_order_and_twice():
    c = new_chain()
    other = new_chain()
    extend(other, 3)
    blocks = [other.active[i].block for i in (1, 2, 3)]
    assert c.accept_block(blocks[2], check_time=False).status == "orphan"          # a child before its parent
    assert c.accept_block(blocks[1], check_time=False).status == "orphan"
    assert c.accept_block(blocks[0], check_time=False).status == "connected"
    assert c.accept_block(blocks[0], check_time=False).status == "duplicate"
    assert c.accept_block(blocks[1], check_time=False).status == "connected"
    assert c.accept_block(blocks[2], check_time=False).status == "connected" and c.tip.hash == other.tip.hash


def test_a_longer_branch_replaces_the_chain_and_the_coins_follow():
    c = new_chain()
    fund(c, "alice")
    tx = pay(c, "alice", "bob", 7 * COIN)
    fork_point = c.tip
    first = c.accept_block(make_block(c, fork_point, [tx], fees=2000, extra=b"A1"), check_time=False)           # branch A: alice pays bob
    assert first.status == "connected" and c.balance_of(HASHES["bob"]) == 7 * COIN
    a_tip = c.tip.hash
    # branch B: from the same parent, no payment, and it grows longer
    b1 = make_block(c, fork_point, extra=b"B1", recipient=HASHES["carol"])
    assert c.accept_block(b1, check_time=False).status == "side"                                                # same work: no switch
    assert c.tip.hash == a_tip
    b2 = make_block(c, c.index[b1.hash()], extra=b"B2", recipient=HASHES["carol"])
    r = c.accept_block(b2, check_time=False)
    assert r.status == "connected" and r.disconnected == [a_tip] and r.connected == [b1.hash(), b2.hash()]
    assert c.tip.hash == b2.hash() and c.balance_of(HASHES["bob"]) == 0                                        # the payment is undone
    assert c.balance_of(HASHES["alice"]) == 50 * COIN and c.balance_of(HASHES["carol"]) == 100 * COIN
    assert c.total_supply() == sum(REGTEST.subsidy(h) for h in range(1, c.height + 1))
    # and the old branch can come back if it grows past the new one
    a2 = make_block(c, c.index[a_tip], extra=b"A2")
    assert c.accept_block(a2, check_time=False).status == "side"
    a3 = make_block(c, c.index[a2.hash()], extra=b"A3")
    r = c.accept_block(a3, check_time=False)
    assert r.status == "connected" and c.tip.hash == a3.hash() and c.balance_of(HASHES["bob"]) == 7 * COIN


def test_the_chain_with_the_most_work_wins_not_the_longest():
    """Difficulty doubles the work of a block.  A branch with fewer, harder blocks has more total work than a longer, easier one."""
    params = REGTEST.with_(no_retarget=False, interval=4, spacing=100)
    c = new_chain(params)
    fast = new_chain(params)
    cur = fast.tip
    for i in range(1, 5):                                                       # branch F: blocks one second apart: the 4th block's difficulty rises
        b = make_block(fast, cur, extra=b"F%d" % i, time_=cur.time + 1)
        assert fast.accept_block(b, check_time=False).accepted
        cur = fast.index[b.hash()]
    assert cur.bits != fast.active[3].bits                                      # the difficulty really rose at height 4
    slow_blocks = []
    cur = c.tip
    for i in range(1, 6):                                                       # branch S: five blocks, an hour apart: the difficulty cannot fall below the limit
        b = make_block(c, cur, extra=b"S%d" % i, time_=cur.time + 3600)
        assert c.accept_block(b, check_time=False).accepted
        slow_blocks.append(b)
        cur = c.index[b.hash()]
    assert c.height == 5 and c.tip.hash == slow_blocks[-1].hash()
    for i in range(1, 5):
        c.accept_block(fast.active[i].block, check_time=False)
    assert fast.tip.chainwork > c.index[slow_blocks[-1].hash()].chainwork        # 4 hard blocks outweigh 5 easy ones
    assert c.tip.hash == fast.tip.hash and c.height == 4                            # so the chain switched to the SHORTER one


def build_branch(c, fork, n, tag, accept=True):
    """``n`` valid blocks on ``fork`` (all accepted: they are side blocks until they outweigh the chain)."""
    blocks, cur = [], fork
    for i in range(n):
        b = make_block(c, cur, extra=b"%s%d" % (tag, i), recipient=HASHES["carol"])
        if accept:
            assert c.accept_block(b, check_time=False).accepted
        blocks.append(b)
        cur = c.index[b.hash()]
    return blocks


def prepared():
    c = new_chain()
    fund(c, "alice")
    extend(c, 1, txs=[pay(c, "alice", "bob", 3 * COIN)], fees=2000)
    fork = c.tip
    extend(c, 3)
    return c, fork


def test_a_branch_whose_last_block_is_invalid_in_context_is_rolled_back_exactly():
    c, fork = prepared()
    before = snapshot(c)
    n = build_branch(c, fork, 3, b"N")                                           # equal work: side blocks, not applied
    assert snapshot(c) == before
    bad = make_block(c, c.index[n[-1].hash()], extra=b"BAD", value=REGTEST.subsidy(fork.height + 4) + 1)       # passes every check but the coinbase value
    r = c.accept_block(bad, check_time=False)
    assert r.status == "invalid" and "claims more" in r.reason
    assert snapshot(c) == before                                                 # the old chain is back, coin for coin
    assert c.index[bad.hash()].invalid and c.accept_block(bad, check_time=False).reason.startswith("a block known to be invalid")
    good = make_block(c, c.index[n[-1].hash()], extra=b"GOOD", recipient=HASHES["carol"])
    assert c.accept_block(good, check_time=False).status == "connected" and c.tip.hash == good.hash()     # an honest block on the same branch wins


def test_a_branch_with_an_invalid_block_in_the_middle_poisons_everything_built_on_it():
    c, fork = prepared()
    before = snapshot(c)
    n1 = make_block(c, fork, extra=b"M1")
    assert c.accept_block(n1, check_time=False).accepted
    ghost = Transaction((TxIn(bytes([5]) * 32, 0),), (TxOut(COIN, HASHES["bob"]),)).sign(0, KEYS["alice"], TxOut(COIN, HASHES["alice"]))
    n2 = make_block(c, c.index[n1.hash()], [ghost], extra=b"M2")                  # spends a coin that does not exist: invalid only in context
    assert c.accept_block(n2, check_time=False).status == "side"                  # not known to be invalid until it is applied
    n3 = make_block(c, c.index[n2.hash()], extra=b"M3")
    assert c.accept_block(n3, check_time=False).status == "side"
    n4 = make_block(c, c.index[n3.hash()], extra=b"M4")
    r = c.accept_block(n4, check_time=False)                                      # now the branch outweighs the chain, is tried, and fails at n2
    assert r.status == "invalid" and "does not exist" in r.reason
    assert snapshot(c) == before
    assert all(c.index[b.hash()].invalid for b in (n2, n3, n4)) and not c.index[n1.hash()].invalid
    n5 = make_block(c, c.index[n4.hash()], extra=b"M5")
    assert c.accept_block(n5, check_time=False).status == "invalid"               # a block on an invalid one is refused outright


def test_the_difficulty_is_recomputed_at_each_interval_exactly_by_the_rule_and_the_old_one_is_then_refused():
    from kendi_blockchain.block import compact_to_target, next_bits
    params = REGTEST.with_(no_retarget=False, interval=4, spacing=100)
    c = new_chain(params)
    for i in range(1, 4):
        assert c.required_bits(c.tip) == params.pow_limit_bits                  # unchanged inside the interval
        extend(c, 1, time_=c.tip.time + 1)
    first, last = c.active[0], c.tip                                            # (blocks 0..3 took 3 seconds instead of 400)
    expected = next_bits(last.bits, first.time, last.time, 100, 4, params.pow_limit)
    assert expected != params.pow_limit_bits and compact_to_target(expected)[0] * 4 // 1 <= params.pow_limit * 1 + params.pow_limit           # four times harder: the limit of one step
    assert c.required_bits(c.tip) == expected
    old = make_block(c, c.tip, bits=params.pow_limit_bits, extra=b"old")
    assert c.accept_block(old, check_time=False).status == "invalid"            # the old difficulty is not allowed any more
    assert c.accept_block(make_block(c, c.tip, extra=b"new"), check_time=False).status == "connected"
    assert c.tip.bits == expected
    for _ in range(3):
        extend(c, 1, time_=c.tip.time + 1)
    assert c.height == 7 and c.tip.bits == expected                              # inside the second interval nothing changes
    assert c.required_bits(c.tip) == next_bits(c.tip.bits, c.active[4].time, c.tip.time, 100, 4, params.pow_limit)


def test_the_supply_is_always_the_sum_of_the_rewards_on_the_chain_whatever_happens():
    c = new_chain(REGTEST.with_(maturity=2))
    fund(c, "alice", 3)
    for i in range(3):
        extend(c, 1, txs=[pay(c, "alice", "bob", COIN, fee=1000 * (i + 1), coin_index=i)], fees=1000 * (i + 1), extra=b"p%d" % i)
    assert c.total_supply() == sum(c.params.subsidy(h) for h in range(1, c.height + 1))
