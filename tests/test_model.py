"""A second, deliberately naive implementation of "which chain, which coins" as the oracle for the real one.

The chain code applies and *undoes* blocks incrementally (undo data, reorganisations).  That is where subtle bugs live.  The reference below
has no undo at all: it remembers every block, picks the branch with the most work (the first seen wins a tie) and *recomputes the whole UTXO set
from the genesis block* each time it is asked.  If the two ever disagree about the tip or about one coin, one of them is wrong, and the naive one
is easy to see is right.  Random blocks, random forks, random payments, random delivery order.
"""
import random

import pytest

from chainutil import Clock, make_block
from kendi_blockchain import crypto
from kendi_blockchain.chain import Chain, Coin
from kendi_blockchain.params import REGTEST
from kendi_blockchain.transaction import OutPoint, Transaction, TxIn, TxOut

PARAMS = REGTEST.with_(maturity=2, halving_interval=7)
KEYS = [crypto.generate_private_key() for _ in range(6)]
HASHES = [crypto.pubkey_hash(crypto.public_key(k)) for k in KEYS]


class Reference:
    def __init__(self, params):
        self.params = params
        g = params.genesis_block()
        self.blocks = {g.hash(): (g, None, 0, g.header.work(), 0)}      # hash -> (block, parent, height, chainwork, order of arrival)
        self.order = 1
        self.genesis = g.hash()

    def add(self, block):
        parent = self.blocks[block.header.prev_hash]
        self.blocks[block.hash()] = (block, block.header.prev_hash, parent[2] + 1, parent[3] + block.header.work(), self.order)
        self.order += 1

    def tip(self):
        return max(self.blocks, key=lambda h: (self.blocks[h][3], -self.blocks[h][4]))

    def path(self, tip):
        out = []
        while tip is not None:
            out.append(tip)
            tip = self.blocks[tip][1]
        return out[::-1]

    def utxo(self, tip):
        coins = {}
        for h in self.path(tip):
            block, _, height, _, _ = self.blocks[h]
            if height == 0:
                continue                                                  # the genesis output is not spendable
            for pos, tx in enumerate(block.transactions):
                for i in tx.inputs:
                    if pos > 0:
                        del coins[i.outpoint]
                for n, o in enumerate(tx.outputs):
                    coins[OutPoint(tx.txid(), n)] = Coin(o.value, o.recipient, height, pos == 0)
        return coins


def commitment(coins):
    import hashlib
    h = hashlib.sha256()
    for op in sorted(coins, key=lambda o: (o.txid, o.index)):
        c = coins[op]
        h.update(op.txid + op.index.to_bytes(4, "little") + c.value.to_bytes(8, "little") + c.recipient + c.height.to_bytes(4, "little") + bytes([c.coinbase]))
    return h.digest()


def random_block(rng, ref, parent_hash, serial):
    """A valid block on ``parent_hash``: a few payments between the keys, spending mature coins of that branch."""
    coins = ref.utxo(parent_hash)
    height = ref.blocks[parent_hash][2] + 1
    spendable = [(op, c) for op, c in coins.items() if not c.coinbase or height - c.height >= PARAMS.maturity]
    rng.shuffle(spendable)
    txs, fees, used = [], 0, set()
    for op, coin in spendable[: rng.randrange(0, 4)]:
        if op in used:
            continue
        used.add(op)
        owner = HASHES.index(coin.recipient) if coin.recipient in HASHES else None
        if owner is None:
            continue
        fee = rng.randrange(0, 3000)
        if coin.value <= fee + 2:
            continue
        a = rng.randrange(1, coin.value - fee)
        outs = [TxOut(a, rng.choice(HASHES))]
        if coin.value - fee - a > 0:
            outs.append(TxOut(coin.value - fee - a, rng.choice(HASHES)))
        tx = Transaction((TxIn(op.txid, op.index),), tuple(outs)).sign(0, KEYS[owner], TxOut(coin.value, coin.recipient))
        txs.append(tx)
        fees += fee
    parent_block = ref.blocks[parent_hash][0]

    class P:                                                            # just enough of an index for make_block
        hash = parent_hash
        height = ref.blocks[parent_hash][2]
        time = parent_block.header.time
        bits = parent_block.header.bits

    class C:                                                            # and of a chain
        params = PARAMS

        @staticmethod
        def required_bits(_):
            return parent_block.header.bits

    return make_block(C, P, txs, recipient=rng.choice(HASHES), extra=b"b%d" % serial, fees=fees, time_=P.time + rng.randrange(1, 5))


# seed -> (fewest reorganisations, deepest reorganisation) that the random run makes: the structure of a run depends only on the seed
RUNS = {1: (2, 4), 2: (3, 2), 8: (2, 1), 9: (1, 3)}


@pytest.mark.parametrize("seed", sorted(RUNS))
def test_the_chain_agrees_with_the_naive_model_through_random_forks_and_reorgs(seed):
    rng = random.Random(seed)
    chain = Chain(PARAMS, clock=Clock(PARAMS.genesis_time + 10 ** 6))
    ref = Reference(PARAMS)
    created = [ref.genesis]
    reorgs = deepest = 0
    for step in range(60):
        # extend the best tip, or the tip of a side branch (so that branches grow side by side and overtake each other), or an old block
        children = {ref.blocks[h][1] for h in ref.blocks}
        leaves = [h for h in created if h not in children]
        r = rng.random()
        parent = ref.tip() if r < 0.3 else rng.choice(leaves) if r < 0.75 else rng.choice(created[-5:])
        block = random_block(rng, ref, parent, step)
        result = chain.accept_block(block, check_time=False)
        assert result.accepted, (step, result.reason)
        ref.add(block)
        created.append(block.hash())
        if result.disconnected:
            reorgs += 1
            deepest = max(deepest, len(result.disconnected))
        assert chain.tip.hash == ref.tip(), "step %d: the chain follows another branch than the model" % step
        assert chain.utxo_commitment() == commitment(ref.utxo(ref.tip())), "step %d: the coins differ" % step
        assert chain.height == ref.blocks[ref.tip()][2]
        assert chain.total_supply() == sum(PARAMS.subsidy(h) for h in range(1, chain.height + 1))        # fees only move coins; nothing is created but rewards
    assert (reorgs, deepest) >= RUNS[seed] or (reorgs >= RUNS[seed][0] and deepest >= RUNS[seed][1])      # it really did reorganise, and as deep as planned


@pytest.mark.parametrize("seed", [11, 12])
def test_blocks_delivered_in_a_shuffled_order_with_orphans_end_in_the_same_state(seed):
    rng = random.Random(seed)
    ref = Reference(PARAMS)
    created = [ref.genesis]
    blocks = []
    for step in range(30):
        parent = ref.tip() if rng.random() < 0.6 else rng.choice(created)
        b = random_block(rng, ref, parent, step)
        ref.add(b)
        created.append(b.hash())
        blocks.append(b)
    shuffled = blocks[:]
    rng.shuffle(shuffled)
    chain = Chain(PARAMS, clock=Clock(PARAMS.genesis_time + 10 ** 6))
    pending = shuffled
    progress = True
    while pending and progress:                                          # what a node does: keep orphans, retry them when something new arrives
        progress = False
        rest = []
        for b in pending:
            res = chain.accept_block(b, check_time=False)
            if res.status == "orphan":
                rest.append(b)
            else:
                assert res.accepted or res.status == "duplicate", res.reason
                progress = True
        pending = rest
    assert not pending
    # the *set* of blocks is the same, so the most-work branch is the same; a tie may be broken by arrival order, so compare work, then state
    best_work = max(v[3] for v in ref.blocks.values())
    assert chain.tip.chainwork == best_work
    tied = [h for h, v in ref.blocks.items() if v[3] == best_work]
    assert chain.tip.hash in tied
    assert chain.utxo_commitment() == commitment(ref.utxo(chain.tip.hash))      # whichever of the tied tips it holds, the coins are right for that tip
