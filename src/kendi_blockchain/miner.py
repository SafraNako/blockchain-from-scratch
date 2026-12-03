"""Mining: building the next block and searching for a nonce that makes its header hash small enough.

There is no clever way to find such a nonce; one tries them all.  That is the point: the work is *provably* spent (anyone can check the hash in
one step), it cannot be faked, and it is what an attacker would have to out-spend to rewrite history.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Callable, Optional, Tuple

from .block import Block, Header, bits_to_target, merkle_root
from .chain import AcceptResult, Chain
from .mempool import Mempool
from .transaction import Transaction


def build_template(chain: Chain, mempool: Optional[Mempool], recipient: bytes, *, now: Optional[float] = None, extra: bytes = b"") -> Block:
    """The block that would come next: a coinbase that pays ``recipient`` the reward plus the fees, then the best-paying waiting transactions."""
    params = chain.params
    parent = chain.tip
    height = parent.height + 1
    txs = mempool.select(params.max_block_bytes - 2000) if mempool is not None else []
    fees = mempool.fees_of(txs) if mempool is not None else 0
    coinbase = Transaction.make_coinbase(height, params.subsidy(height) + fees, recipient, extra)
    ids = [coinbase.txid()] + [t.txid() for t in txs]
    root, _ = merkle_root(ids)
    t = max(int(now if now is not None else chain.clock()), chain.median_time_past(parent) + 1)
    return Block(Header(1, parent.hash, root, t, chain.required_bits(parent), 0), (coinbase, *txs))


def search_nonce(header: Header, pow_limit: int, start: int = 0, count: int = 1 << 32) -> Optional[int]:
    """Try nonces ``start .. start+count`` and return the first that makes the header meet its target (``None`` if none does).

    The header is 80 bytes and SHA-256 works on 64-byte blocks, so the first 64 bytes are the same for every nonce: they are hashed once and the
    state is copied for each try, which makes each try about twice as fast."""
    target = bits_to_target(header.bits, pow_limit).to_bytes(32, "big")
    raw = header.serialize()
    base = hashlib.sha256(raw[:64])
    tail = raw[64:76]
    pack = struct.Struct("<I").pack
    sha = hashlib.sha256
    end = min(start + count, 1 << 32)
    for nonce in range(start, end):
        h = base.copy()
        h.update(tail + pack(nonce))
        if sha(h.digest()).digest()[::-1] <= target:
            return nonce
    return None


def mine(chain: Chain, mempool: Optional[Mempool], recipient: bytes, *, extra: bytes = b"", now: Optional[float] = None,
         should_stop: Optional[Callable[[], bool]] = None) -> Optional[Block]:
    """Build a block and find its nonce.  If the 2**32 nonces are used up (a very hard difficulty), a counter in the coinbase changes the Merkle root
    and the search starts over: the 'extra nonce'."""
    counter = 0
    while True:
        template = build_template(chain, mempool, recipient, now=now, extra=extra + counter.to_bytes(4, "little"))
        step = 1 << 20
        for start in range(0, 1 << 32, step):
            if should_stop is not None and should_stop():
                return None
            nonce = search_nonce(template.header, chain.params.pow_limit, start, step)
            if nonce is not None:
                h = template.header
                return Block(Header(h.version, h.prev_hash, h.merkle_root, h.time, h.bits, nonce), template.transactions)
        counter += 1


def mine_and_accept(chain: Chain, mempool: Optional[Mempool], recipient: bytes, **kw) -> Tuple[Block, AcceptResult]:
    block = mine(chain, mempool, recipient, **kw)
    assert block is not None
    result = chain.accept_block(block)
    if result.status == "connected" and mempool is not None:
        for h in result.disconnected:
            mempool.block_disconnected(chain.index[h].block)
        mempool.block_connected(block)
    return block, result
