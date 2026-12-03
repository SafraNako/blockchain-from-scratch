"""The rules that make one chain this chain: the constants of consensus.

Every node must agree on every number here, or they follow different chains (this is what a "fork" of a coin is: a change of these).  Three
sets are provided: ``toy`` (a demo network that retargets every 20 blocks and takes a fraction of a second per block), ``regtest`` (the proof
of work is nearly free and the difficulty never changes: for tests) and ``bitcoin_reference`` (Bitcoin's own numbers, used only to run our
difficulty rule on real Bitcoin headers; it has no genesis block here and is not a network this software can join).
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Optional

from .block import Block, Header, compact_to_target, merkle_root
from .transaction import COIN, Transaction


@dataclass(frozen=True)
class Params:
    name: str
    magic: bytes                    # the first 4 bytes of every network message: a node on another network is recognised and dropped
    port: int
    hrp: str                        # the human-readable prefix of addresses: an address of another network cannot be paid by mistake
    pow_limit_bits: int             # the easiest difficulty allowed, and the one the genesis block has
    spacing: int                    # the aimed time between blocks, in seconds
    interval: int                   # blocks between difficulty changes
    halving_interval: int           # blocks between halvings of the reward
    initial_subsidy: int
    maturity: int                   # a mined reward cannot be spent before this many blocks have been built on it
    max_block_bytes: int
    max_future: int = 2 * 60 * 60   # a block more than two hours ahead of the clock is refused
    no_retarget: bool = False
    genesis_time: int = 1_700_000_000
    genesis_nonce: int = 0
    genesis_message: bytes = b"kendi-blockchain: an educational chain, its coins are worth nothing"
    min_fee_rate: int = 1           # smallest fee per byte a node relays
    median_span: int = 11

    @property
    def pow_limit(self) -> int:
        return compact_to_target(self.pow_limit_bits)[0]

    def subsidy(self, height: int) -> int:
        """The reward of a block: it halves every ``halving_interval`` blocks until it is nothing, which is what makes the supply finite."""
        halvings = height // self.halving_interval
        return 0 if halvings >= 64 else self.initial_subsidy >> halvings

    def genesis_block(self) -> Block:
        """The first block: it has no parent and its reward goes to an address that nobody can spend (the hash of no key)."""
        coinbase = Transaction.make_coinbase(0, self.initial_subsidy, bytes(20), self.genesis_message[:90])
        root, _ = merkle_root([coinbase.txid()])
        return Block(Header(1, bytes(32), root, self.genesis_time, self.pow_limit_bits, self.genesis_nonce), (coinbase,))

    def with_(self, **changes) -> "Params":
        return replace(self, **changes)


TOY = Params(name="toy", magic=b"KC\x54\x59", port=19333, hrp="kc", pow_limit_bits=0x1F00FFFF, spacing=10, interval=20, halving_interval=210,
             initial_subsidy=50 * COIN, maturity=10, max_block_bytes=200_000, genesis_nonce=27931)

REGTEST = Params(name="regtest", magic=b"KC\x52\x54", port=19444, hrp="kcrt", pow_limit_bits=0x207FFFFF, spacing=10, interval=10, halving_interval=150,
                 initial_subsidy=50 * COIN, maturity=5, max_block_bytes=200_000, no_retarget=True, genesis_nonce=0)

BITCOIN_REFERENCE = Params(name="bitcoin-reference", magic=b"\xf9\xbe\xb4\xd9", port=8333, hrp="bc", pow_limit_bits=0x1D00FFFF, spacing=600, interval=2016,
                           halving_interval=210_000, initial_subsidy=50 * COIN, maturity=100, max_block_bytes=1_000_000)

NETWORKS = {"toy": TOY, "regtest": REGTEST}


def find_genesis_nonce(params: Params, limit: Optional[int] = None) -> int:
    """Mine the genesis block of ``params`` (what the constant ``genesis_nonce`` was computed with)."""
    block = params.genesis_block()
    h = block.header
    nonce = 0
    while limit is None or nonce < limit:
        if Header(h.version, h.prev_hash, h.merkle_root, h.time, h.bits, nonce).meets_target(params.pow_limit):
            return nonce
        nonce += 1
    raise ValueError("no nonce below the limit")
