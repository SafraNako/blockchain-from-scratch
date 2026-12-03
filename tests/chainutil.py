"""Helpers for building chains in tests: blocks on any parent, signed payments, a fake clock."""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence

from kendi_blockchain import crypto
from kendi_blockchain.block import Block, Header, merkle_root
from kendi_blockchain.chain import BlockIndex, Chain
from kendi_blockchain.miner import search_nonce
from kendi_blockchain.params import REGTEST, Params
from kendi_blockchain.transaction import Transaction, TxIn, TxOut

KEYS = {name: crypto.generate_private_key() for name in ("alice", "bob", "carol", "miner")}
PUBS = {n: crypto.public_key(d) for n, d in KEYS.items()}
HASHES = {n: crypto.pubkey_hash(p) for n, p in PUBS.items()}


class Clock:
    def __init__(self, t: float = REGTEST.genesis_time + 10_000) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def new_chain(params: Params = REGTEST, **kw) -> Chain:
    return Chain(params, clock=kw.pop("clock", Clock()), **kw)


def make_block(chain: Chain, parent: BlockIndex, txs: Sequence[Transaction] = (), *, recipient: bytes = HASHES["miner"], extra: bytes = b"", time_: Optional[int] = None,
               fees: int = 0, subsidy: Optional[int] = None, bits: Optional[int] = None, mutate_root: bool = False, value: Optional[int] = None,
               height: Optional[int] = None, solve: bool = True) -> Block:
    """A block on ``parent`` (not necessarily the tip), mined at the easy difficulty of the test chains.  Knobs make it wrong in a chosen way."""
    h = parent.height + 1 if height is None else height
    reward = chain.params.subsidy(h) + fees if subsidy is None else subsidy
    coinbase = Transaction.make_coinbase(h, reward if value is None else value, recipient, extra)
    all_txs = (coinbase, *txs)
    root, _ = merkle_root([t.txid() for t in all_txs])
    if mutate_root:
        root = bytes(32)
    t = parent.time + 1 if time_ is None else time_
    header = Header(1, parent.hash, root, t, chain.required_bits(parent) if bits is None else bits, 0)
    if solve:
        nonce = search_nonce(header, chain.params.pow_limit)
        assert nonce is not None
        header = Header(1, parent.hash, root, t, header.bits, nonce)
    return Block(header, all_txs)


def extend(chain: Chain, n: int = 1, parent: Optional[BlockIndex] = None, **kw):
    """Mine ``n`` blocks one after another on ``parent`` (the tip by default); returns the list of results."""
    results = []
    cur = parent or chain.tip
    for i in range(n):
        block = make_block(chain, cur, extra=kw.pop("extra", b"") or b"x%d" % i, **kw)
        r = chain.accept_block(block, check_time=False)
        assert r.accepted, r.reason
        cur = chain.index[block.hash()]
        results.append(r)
    return results


def pay(chain: Chain, sender: str, to: str, amount: int, *, fee: int = 2000, coin_index: int = 0, change_to: Optional[str] = None) -> Transaction:
    """A signed payment from one of ``sender``'s coins (the ``coin_index``-th in a stable order)."""
    coins = sorted(chain.coins_of(HASHES[sender]), key=lambda oc: (oc[1].height, oc[0].index, oc[0].txid))
    op, coin = coins[coin_index]
    outs = [TxOut(amount, HASHES[to])]
    change = coin.value - amount - fee
    if change > 0:
        outs.append(TxOut(change, HASHES[change_to or sender]))
    tx = Transaction((TxIn(op.txid, op.index),), tuple(outs))
    return tx.sign(0, KEYS[sender], TxOut(coin.value, coin.recipient))


def fresh_hash() -> bytes:
    return crypto.pubkey_hash(crypto.public_key(crypto.generate_private_key()))


def fund(chain: Chain, who: str, blocks: int = 1) -> None:
    """Mine blocks paying ``who`` and then enough blocks to make the rewards spendable."""
    for _ in range(blocks):
        extend(chain, 1, recipient=HASHES[who])
    extend(chain, chain.params.maturity)
