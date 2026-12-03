"""A wallet: keys, and the transactions that spend what they own.

A "wallet" holds no coins; the coins are in the chain's UTXO set.  It holds the **private keys** that can unlock them, and it knows how to pick
some of its coins, name the receiver, send the change back to itself, and sign.

THIS IS A TOY.  Keys are stored in a plain JSON file (mode 0600), not encrypted; Python cannot keep a key out of a timing side channel; the
addresses (prefix ``kc``/``kcrt``) belong to this educational chain and to no real network.  Do not use it for anything with value.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import List, Optional, Tuple

from . import crypto
from .chain import Chain, Coin
from .encoding import decode_address, encode_address
from .mempool import DUST, Mempool
from .params import Params
from .transaction import OutPoint, Transaction, TxIn, TxOut

INPUT_SIZE = 32 + 4 + 1 + 64 + 1 + 33
OUTPUT_SIZE = 8 + 20


class WalletError(Exception):
    pass


@dataclass(frozen=True)
class Key:
    private: int
    public: bytes

    @property
    def hash(self) -> bytes:
        return crypto.pubkey_hash(self.public)


def address_of(params: Params, recipient: bytes) -> str:
    return encode_address(params.hrp, recipient)


def recipient_of(params: Params, address: str) -> bytes:
    """The 20-byte lock for an address, refusing an address that is for another network or is mistyped."""
    hrp, version, program = decode_address(address, hrp=params.hrp)
    if version != 0 or len(program) != 20:
        raise WalletError("not an address of this chain")
    return program


class Wallet:
    def __init__(self, params: Params, path: Optional[str] = None) -> None:
        self.params = params
        self.path = path
        self.keys: List[Key] = []
        if path and os.path.exists(path):
            self._load()

    # -------------------------------------------------------------------------------------------------- keys
    def new_key(self) -> Key:
        d = crypto.generate_private_key()
        key = Key(d, crypto.public_key(d))
        self.keys.append(key)
        self.save()
        return key

    def new_address(self) -> str:
        return address_of(self.params, self.new_key().hash)

    def addresses(self) -> List[str]:
        return [address_of(self.params, k.hash) for k in self.keys]

    def save(self) -> None:
        if not self.path:
            return
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"network": self.params.name, "keys": [{"private": "%064x" % k.private} for k in self.keys]}, fh, indent=1)
        os.replace(tmp, self.path)

    def _load(self) -> None:
        assert self.path
        with open(self.path) as fh:
            data = json.load(fh)
        if data.get("network") != self.params.name:
            raise WalletError("this wallet is for the network %r, not %r" % (data.get("network"), self.params.name))
        for k in data["keys"]:
            d = int(k["private"], 16)
            self.keys.append(Key(d, crypto.public_key(d)))

    def _by_hash(self) -> dict:
        return {k.hash: k for k in self.keys}

    # -------------------------------------------------------------------------------------------------- coins
    def coins(self, chain: Chain, mempool: Optional[Mempool] = None) -> List[Tuple[OutPoint, Coin]]:
        """The coins this wallet can spend right now: its unspent outputs, minus those already spent by a waiting transaction, minus immature rewards."""
        mine = self._by_hash()
        out = []
        for op, coin in chain.utxo.items():
            if coin.recipient in mine and chain.can_spend_at_next_height(coin) and not (mempool and op in mempool.spent):
                out.append((op, coin))
        return out

    def balance(self, chain: Chain) -> int:
        """Everything the wallet owns in the chain, mature or not."""
        mine = self._by_hash()
        return sum(c.value for c in chain.utxo.values() if c.recipient in mine)

    # -------------------------------------------------------------------------------------------------- paying
    def create_payment(self, chain: Chain, mempool: Optional[Mempool], to_address: str, amount: int, fee_rate: Optional[int] = None) -> Transaction:
        """A signed transaction paying ``amount`` to ``to_address``.  Coins are picked largest first until they cover the amount and the fee; what is
        left over goes back to a key of this wallet as change (unless it would be dust, in which case it becomes extra fee)."""
        if amount < DUST:
            raise WalletError("an amount below the dust limit")
        fee_rate = self.params.min_fee_rate if fee_rate is None else fee_rate
        target = recipient_of(self.params, to_address)
        available = sorted(self.coins(chain, mempool), key=lambda oc: oc[1].value, reverse=True)
        picked: List[Tuple[OutPoint, Coin]] = []
        total = 0
        for item in available:
            picked.append(item)
            total += item[1].value
            fee = (2 + INPUT_SIZE * len(picked) + OUTPUT_SIZE * 2) * fee_rate
            if total >= amount + fee:
                break
        else:
            raise WalletError("not enough spendable coins (have %d, need %d plus a fee)" % (total, amount))
        fee = (2 + INPUT_SIZE * len(picked) + OUTPUT_SIZE * 2) * fee_rate
        change = total - amount - fee
        outputs = [TxOut(amount, target)]
        if change >= DUST:
            outputs.append(TxOut(change, self.keys[0].hash if self.keys else self.new_key().hash))
        tx = Transaction(tuple(TxIn(op.txid, op.index) for op, _ in picked), tuple(outputs))
        by_hash = self._by_hash()
        for i, (_, coin) in enumerate(picked):
            tx = tx.sign(i, by_hash[coin.recipient].private, TxOut(coin.value, coin.recipient))
        return tx
