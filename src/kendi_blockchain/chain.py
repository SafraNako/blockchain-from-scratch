"""The chain: which blocks are valid, which chain is the real one, and who owns what.

Nodes never trust each other, so each one re-checks every block against the rules and keeps its own copy of the state: the **UTXO set**, the
set of all unspent outputs (the coins that exist).  Blocks arrive in any order, from anybody, and sometimes two valid blocks have the same
parent (a *fork*).  The rule that makes everybody agree in the end: **follow the chain with the most total proof of work** (not simply the
longest).  When a branch overtakes the current one, the node undoes the blocks of the old branch back to the fork point (using the *undo data*
saved when each was applied) and applies the new ones: a *reorganisation*.  A transaction in a block that was undone goes back to being unconfirmed.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from .block import Block, merkle_root, next_bits
from .params import Params
from .transaction import MAX_MONEY, OutPoint, Transaction, TxOut, check_transaction


class ValidationError(Exception):
    pass


@dataclass(frozen=True)
class Coin:
    """An unspent output, with what is needed to judge a spend of it."""
    value: int
    recipient: bytes
    height: int
    coinbase: bool


class BlockIndex:
    """One block in the tree of every valid-looking block we have seen, with where it sits and how much work is behind it."""

    __slots__ = ("hash", "header", "height", "chainwork", "prev", "block", "undo", "invalid")

    def __init__(self, block: Block, height: int, chainwork: int, prev: Optional["BlockIndex"]) -> None:
        self.hash = block.hash()
        self.header = block.header
        self.height = height
        self.chainwork = chainwork
        self.prev = prev
        self.block = block
        self.undo: Optional[List[Tuple[OutPoint, Coin]]] = None
        self.invalid = False

    @property
    def time(self) -> int:
        return self.header.time

    @property
    def bits(self) -> int:
        return self.header.bits


@dataclass
class AcceptResult:
    status: str                                   # connected | side | duplicate | orphan | invalid
    reason: str = ""
    disconnected: List[bytes] = field(default_factory=list)       # hashes of the blocks of the old branch that were undone
    connected: List[bytes] = field(default_factory=list)          # hashes of the blocks of the new branch that were applied

    @property
    def accepted(self) -> bool:
        return self.status in ("connected", "side")


def check_block(block: Block, params: Params) -> Optional[str]:
    """Everything that can be judged about a block without knowing the chain.  ``None`` if it passes, else the reason."""
    h = block.header
    if h.version < 1:
        return "bad version"
    if not h.meets_target(params.pow_limit):
        return "the proof of work does not meet the claimed difficulty (or the difficulty is not a legal one)"
    txs = block.transactions
    if not txs:
        return "no transactions"
    if not txs[0].is_coinbase:
        return "the first transaction is not a coinbase"
    if any(t.is_coinbase for t in txs[1:]):
        return "more than one coinbase"
    if len(block.serialize()) > params.max_block_bytes:
        return "the block is too big"
    txids = [t.txid() for t in txs]
    if len(set(txids)) != len(txids):
        return "the same transaction twice"
    root, mutated = merkle_root(txids)
    if root != h.merkle_root:
        return "the Merkle root is not that of the transactions"
    if mutated:
        return "a mutated Merkle tree (a repeated transaction at the end)"
    for t in txs:
        problem = check_transaction(t)
        if problem:
            return "a bad transaction: " + problem
    return None


class Chain:
    def __init__(self, params: Params, *, clock: Callable[[], float] = time.time, verify_signatures: bool = True) -> None:
        self.params = params
        self.clock = clock
        self.verify_signatures = verify_signatures
        genesis = params.genesis_block()
        if check_block(genesis, params) is not None:
            raise ValueError("the genesis block of %s is not valid: %s" % (params.name, check_block(genesis, params)))
        g = BlockIndex(genesis, 0, genesis.header.work(), None)
        g.undo = []
        self.index: Dict[bytes, BlockIndex] = {g.hash: g}
        self.active: List[BlockIndex] = [g]
        self.utxo: Dict[OutPoint, Coin] = {}            # (the output of the genesis block is not spendable, as in Bitcoin)
        self._sigcache: Set[bytes] = set()
        self.on_block: Optional[Callable[[Block], None]] = None     # told of every block that passes (to store it)

    # -------------------------------------------------------------------------------------------------- the view
    @property
    def tip(self) -> BlockIndex:
        return self.active[-1]

    @property
    def height(self) -> int:
        return self.tip.height

    def block_at(self, height: int) -> Optional[Block]:
        return self.active[height].block if 0 <= height < len(self.active) else None

    def in_active_chain(self, h: bytes) -> bool:
        idx = self.index.get(h)
        return idx is not None and idx.height < len(self.active) and self.active[idx.height] is idx

    def median_time_past(self, idx: BlockIndex) -> int:
        times = []
        cur: Optional[BlockIndex] = idx
        while cur is not None and len(times) < self.params.median_span:
            times.append(cur.time)
            cur = cur.prev
        times.sort()
        return times[len(times) // 2]

    def ancestor(self, idx: BlockIndex, height: int) -> BlockIndex:
        cur = idx
        while cur.height > height:
            assert cur.prev is not None
            cur = cur.prev
        return cur

    def required_bits(self, parent: BlockIndex) -> int:
        """The difficulty the block after ``parent`` must claim: the same as ``parent``'s, except at the first block of each interval, where it is
        recomputed from how long the interval took."""
        p = self.params
        if p.no_retarget or (parent.height + 1) % p.interval != 0:
            return parent.bits
        first = self.ancestor(parent, parent.height - (p.interval - 1))
        return next_bits(parent.bits, first.time, parent.time, p.spacing, p.interval, p.pow_limit)

    def locator(self) -> List[bytes]:
        """Hashes of blocks of the active chain, dense near the tip and then doubling the step: enough for a peer to find where we agree."""
        out, step, i = [], 1, self.height
        while i > 0:
            out.append(self.active[i].hash)
            if len(out) >= 10:
                step *= 2
            i -= step
        out.append(self.active[0].hash)
        return out

    def fork_point(self, locator: Iterable[bytes]) -> BlockIndex:
        for h in locator:
            if self.in_active_chain(h):
                return self.index[h]
        return self.active[0]

    def blocks_after(self, start: BlockIndex, limit: int = 500) -> List[BlockIndex]:
        return self.active[start.height + 1 : start.height + 1 + limit]

    def total_work(self) -> int:
        return self.tip.chainwork

    # -------------------------------------------------------------------------------------------------- accepting blocks
    def accept_block(self, block: Block, *, check_time: bool = True) -> AcceptResult:
        """Judge a block from the outside world.  It is stored if its parent is known and its header is right; whether it *becomes* the chain is
        decided by the work behind it."""
        h = block.hash()
        known = self.index.get(h)
        if known is not None:
            return AcceptResult("invalid", "a block known to be invalid") if known.invalid else AcceptResult("duplicate")
        problem = check_block(block, self.params)
        if problem:
            return AcceptResult("invalid", problem)
        parent = self.index.get(block.header.prev_hash)
        if parent is None:
            return AcceptResult("orphan", "the parent is not known")
        if parent.invalid:
            return AcceptResult("invalid", "built on an invalid block")
        if block.header.bits != self.required_bits(parent):
            return AcceptResult("invalid", "the difficulty is not the one the rules require here")
        if block.header.time <= self.median_time_past(parent):
            return AcceptResult("invalid", "the timestamp is not after the median of the previous 11 blocks")
        if check_time and block.header.time > self.clock() + self.params.max_future:
            return AcceptResult("invalid", "the timestamp is too far in the future")
        idx = BlockIndex(block, parent.height + 1, parent.chainwork + block.header.work(), parent)
        self.index[idx.hash] = idx
        if self.on_block is not None:
            self.on_block(block)
        if idx.chainwork > self.tip.chainwork:
            result = self._activate(idx)
            return result
        return AcceptResult("side")

    def _activate(self, target: BlockIndex) -> AcceptResult:
        old_tip = self.tip
        # the path from the fork point to the new tip
        path: List[BlockIndex] = []
        cur = target
        while not (cur.height < len(self.active) and self.active[cur.height] is cur):
            path.append(cur)
            assert cur.prev is not None
            cur = cur.prev
        fork = cur
        path.reverse()
        undone: List[BlockIndex] = []
        while self.tip is not fork:
            undone.append(self.tip)
            self._disconnect(self.tip)
        applied: List[BlockIndex] = []
        for idx in path:
            try:
                self._connect(idx)
            except ValidationError as e:
                self._mark_invalid(idx)
                for done in reversed(applied):
                    self._disconnect(done)
                for old in reversed(undone):
                    self._connect(old, verify=False)             # it was valid when we applied it before
                assert self.tip is old_tip
                return AcceptResult("invalid", str(e))
            applied.append(idx)
        return AcceptResult("connected", disconnected=[b.hash for b in undone], connected=[b.hash for b in applied])

    def _mark_invalid(self, idx: BlockIndex) -> None:
        idx.invalid = True
        for other in self.index.values():                          # and everything built on it
            cur = other.prev
            while cur is not None:
                if cur is idx:
                    other.invalid = True
                    break
                cur = cur.prev

    # -------------------------------------------------------------------------------------------------- applying and undoing
    def sig_ok(self, tx: Transaction, i: int, spent: TxOut) -> bool:
        if not self.verify_signatures:
            return True
        key = hashlib.sha256(tx.sighash(i, spent) + tx.inputs[i].pubkey + tx.inputs[i].sig).digest()
        if key in self._sigcache:
            return True
        if not tx.verify_input(i, spent):
            return False
        if len(self._sigcache) > 200_000:
            self._sigcache.clear()
        self._sigcache.add(key)
        return True

    def _connect(self, idx: BlockIndex, *, verify: bool = True) -> None:
        """Apply a block to the UTXO set: every rule that depends on the chain is checked here, and nothing is changed unless all of them pass."""
        block, height, params = idx.block, idx.height, self.params
        created: Dict[OutPoint, Coin] = {}
        spent: List[Tuple[OutPoint, Coin]] = []
        spent_set: Set[OutPoint] = set()
        fees = 0
        if block.transactions[0].coinbase_height() != height:
            raise ValidationError("the coinbase does not commit to the height of the block")
        for pos, tx in enumerate(block.transactions):
            txid = tx.txid()
            if pos > 0:
                value_in = 0
                for i, tin in enumerate(tx.inputs):
                    op = tin.outpoint
                    coin = created.pop(op, None)                    # an output of an earlier transaction of this very block may be spent (never leaves the block)
                    if coin is None:
                        coin = self.utxo.get(op)
                        if coin is None or op in spent_set:
                            raise ValidationError("spends an output that does not exist or was already spent")
                        spent.append((op, coin))
                        spent_set.add(op)
                    if coin.coinbase and height - coin.height < params.maturity:
                        raise ValidationError("spends a mined reward before it has matured")
                    if verify and not self.sig_ok(tx, i, TxOut(coin.value, coin.recipient)):
                        raise ValidationError("a signature does not verify (or the key is not the owner's)")
                    value_in += coin.value
                value_out = sum(o.value for o in tx.outputs)
                if value_in < value_out:
                    raise ValidationError("the outputs are worth more than the inputs")
                fees += value_in - value_out
                if fees > MAX_MONEY:
                    raise ValidationError("absurd fees")
            for n, out in enumerate(tx.outputs):
                created[OutPoint(txid, n)] = Coin(out.value, out.recipient, height, pos == 0)
        claimed = sum(o.value for o in block.transactions[0].outputs)
        if claimed > params.subsidy(height) + fees:
            raise ValidationError("the coinbase claims more than the reward plus the fees")
        for op, _ in spent:
            del self.utxo[op]
        self.utxo.update(created)
        idx.undo = spent
        self.active.append(idx)

    def _disconnect(self, idx: BlockIndex) -> None:
        assert self.active[-1] is idx and idx.undo is not None
        for tx in reversed(idx.block.transactions):
            txid = tx.txid()
            for n in range(len(tx.outputs)):
                self.utxo.pop(OutPoint(txid, n), None)
        for op, coin in idx.undo:
            self.utxo[op] = coin
        self.active.pop()

    # -------------------------------------------------------------------------------------------------- questions about the state
    def coins_of(self, recipient: bytes) -> List[Tuple[OutPoint, Coin]]:
        return [(op, c) for op, c in self.utxo.items() if c.recipient == recipient]

    def balance_of(self, recipient: bytes) -> int:
        return sum(c.value for c in self.utxo.values() if c.recipient == recipient)

    def total_supply(self) -> int:
        return sum(c.value for c in self.utxo.values())

    def utxo_commitment(self) -> bytes:
        """One hash that stands for the whole UTXO set: two nodes with equal state have equal commitments."""
        h = hashlib.sha256()
        for op in sorted(self.utxo, key=lambda o: (o.txid, o.index)):
            c = self.utxo[op]
            h.update(op.txid + op.index.to_bytes(4, "little") + c.value.to_bytes(8, "little") + c.recipient + c.height.to_bytes(4, "little") + bytes([c.coinbase]))
        return h.digest()

    def can_spend_at_next_height(self, coin: Coin) -> bool:
        return not coin.coinbase or (self.height + 1) - coin.height >= self.params.maturity

