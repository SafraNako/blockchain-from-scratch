"""The mempool: transactions that were heard about and are waiting for a block.

A node checks a transaction against the UTXO set *and* against the transactions already waiting (a coin may be spent once, and a waiting
transaction may spend the output of another waiting one), keeps it only if it pays a fee that is worth its size, and hands the best of them to the
miner.  When a block arrives, the transactions in it (and any that conflict with it) leave; when a reorganisation undoes blocks, their
transactions come back.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .block import Block
from .chain import AcceptResult, Chain
from .transaction import MAX_MONEY, OutPoint, Transaction, TxOut, check_transaction

DUST = 546                                   # an output worth less than this costs more to spend than it is worth


@dataclass
class Entry:
    tx: Transaction
    txid: bytes
    fee: int
    size: int
    time: float
    parents: Set[bytes]                      # waiting transactions whose outputs this one spends

    @property
    def fee_rate(self) -> float:
        return self.fee / self.size


class Mempool:
    def __init__(self, chain: Chain, max_bytes: int = 2_000_000) -> None:
        self.chain = chain
        self.max_bytes = max_bytes
        self.entries: Dict[bytes, Entry] = {}
        self.spent: Dict[OutPoint, bytes] = {}         # which waiting transaction spends each output
        self.bytes = 0

    def __len__(self) -> int:
        return len(self.entries)

    def __contains__(self, txid: bytes) -> bool:
        return txid in self.entries

    def get(self, txid: bytes) -> Optional[Transaction]:
        e = self.entries.get(txid)
        return e.tx if e else None

    # -------------------------------------------------------------------------------------------------- accepting
    def _output(self, op: OutPoint) -> Optional[Tuple[TxOut, bool, Optional[bytes]]]:
        """The output ``op`` as a transaction waiting now could spend it: ``(output, is_a_mature_chain_coin_or_waiting, waiting parent id)``."""
        coin = self.chain.utxo.get(op)
        if coin is not None:
            return (TxOut(coin.value, coin.recipient), self.chain.can_spend_at_next_height(coin), None)
        parent = self.entries.get(op.txid)
        if parent is not None and op.index < len(parent.tx.outputs):
            return (parent.tx.outputs[op.index], True, op.txid)
        return None

    def accept(self, tx: Transaction, now: Optional[float] = None) -> Tuple[bool, str]:
        txid = tx.txid()
        if txid in self.entries:
            return False, "already in the mempool"
        problem = check_transaction(tx)
        if problem:
            return False, problem
        if tx.is_coinbase:
            return False, "a coinbase cannot be sent on its own"
        for i in tx.inputs:
            if i.outpoint in self.spent:
                return False, "conflicts with a transaction that is already waiting (the same coin)"
        value_in = 0
        parents: Set[bytes] = set()
        for n, tin in enumerate(tx.inputs):
            found = self._output(tin.outpoint)
            if found is None:
                return False, "an input is missing or already spent"
            out, usable, parent = found
            if not usable:
                return False, "spends a mined reward that has not matured"
            if not self.chain.sig_ok(tx, n, out):
                return False, "a signature does not verify"
            value_in += out.value
            if parent is not None:
                parents.add(parent)
        value_out = sum(o.value for o in tx.outputs)
        if value_in < value_out or value_in > MAX_MONEY:
            return False, "the outputs are worth more than the inputs"
        if any(o.value < DUST for o in tx.outputs):
            return False, "an output below the dust limit"
        fee = value_in - value_out
        size = tx.size
        if fee < size * self.chain.params.min_fee_rate:
            return False, "the fee is too low (%d for %d bytes)" % (fee, size)
        entry = Entry(tx, txid, fee, size, now if now is not None else time.time(), parents)
        self.entries[txid] = entry
        self.bytes += size
        for tin in tx.inputs:
            self.spent[tin.outpoint] = txid
        self._trim()
        return (True, "") if txid in self.entries else (False, "evicted at once: the mempool is full of better-paying transactions")

    def _trim(self) -> None:
        while self.bytes > self.max_bytes and self.entries:
            worst = min(self.entries.values(), key=lambda e: e.fee_rate)
            self.remove(worst.txid, with_descendants=True)

    # -------------------------------------------------------------------------------------------------- leaving
    def remove(self, txid: bytes, with_descendants: bool = True) -> List[bytes]:
        gone: List[bytes] = []
        stack = [txid]
        while stack:
            cur = stack.pop()
            e = self.entries.pop(cur, None)
            if e is None:
                continue
            gone.append(cur)
            self.bytes -= e.size
            for tin in e.tx.inputs:
                if self.spent.get(tin.outpoint) == cur:
                    del self.spent[tin.outpoint]
            if with_descendants:
                for n in range(len(e.tx.outputs)):
                    child = self.spent.get(OutPoint(cur, n))
                    if child is not None:
                        stack.append(child)
        return gone

    def block_connected(self, block: Block) -> None:
        """The transactions of a new block are no longer waiting; neither is anything that conflicts with them (it can never confirm now)."""
        for tx in block.transactions:
            txid = tx.txid()
            self.remove(txid, with_descendants=False)
            for tin in tx.inputs:
                rival = self.spent.get(tin.outpoint)
                if rival is not None:
                    self.remove(rival, with_descendants=True)
        for e in self.entries.values():                           # (parents that confirmed are no longer "waiting parents")
            e.parents = {p for p in e.parents if p in self.entries}

    def block_disconnected(self, block: Block) -> None:
        """A block was undone by a reorganisation: its transactions are unconfirmed again.  Those that are still valid wait again."""
        for tx in block.transactions[1:]:
            self.accept(tx)

    # -------------------------------------------------------------------------------------------------- for the miner
    def select(self, max_bytes: int) -> List[Transaction]:
        """The best-paying transactions that fit in ``max_bytes``, each after the ones it spends from."""
        chosen: List[Transaction] = []
        included: Set[bytes] = set()
        used = 0
        remaining = sorted(self.entries.values(), key=lambda e: e.fee_rate, reverse=True)
        progress = True
        while progress and remaining:
            progress = False
            rest = []
            for e in remaining:
                if e.parents <= included and used + e.size <= max_bytes:
                    chosen.append(e.tx)
                    included.add(e.txid)
                    used += e.size
                    progress = True
                else:
                    rest.append(e)
            remaining = rest
        return chosen

    def fees_of(self, txs: Iterable[Transaction]) -> int:
        return sum(self.entries[t.txid()].fee for t in txs)


def apply_to_mempool(chain: Chain, mempool: Optional[Mempool], result: AcceptResult) -> None:
    """After a block was accepted, tell the mempool: what a reorganisation undid is waiting again, what the new chain confirmed is not."""
    if mempool is None or result.status != "connected":
        return
    for h in reversed(result.disconnected):                      # oldest first, so a transaction comes back after the ones it spends from
        mempool.block_disconnected(chain.index[h].block)
    for h in result.connected:
        mempool.block_connected(chain.index[h].block)
