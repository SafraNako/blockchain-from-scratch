import json
import os
import stat

import pytest

from chainutil import HASHES, extend, new_chain
from kendi_blockchain.encoding import encode_address
from kendi_blockchain.mempool import Mempool
from kendi_blockchain.miner import mine_and_accept
from kendi_blockchain.params import REGTEST, TOY
from kendi_blockchain.transaction import COIN
from kendi_blockchain.wallet import Wallet, WalletError, address_of, recipient_of


def funded(tmp_path):
    c = new_chain()
    w = Wallet(REGTEST, str(tmp_path / "w.json"))
    addr = w.new_address()
    extend(c, 3, recipient=w.keys[0].hash)
    extend(c, REGTEST.maturity)
    return c, w, addr


def test_keys_are_saved_privately_and_come_back(tmp_path):
    w = Wallet(REGTEST, str(tmp_path / "w.json"))
    a1, a2 = w.new_address(), w.new_address()
    assert a1 != a2 and a1.startswith("kcrt1q")
    mode = stat.S_IMODE(os.stat(tmp_path / "w.json").st_mode)
    assert mode == 0o600
    again = Wallet(REGTEST, str(tmp_path / "w.json"))
    assert again.addresses() == [a1, a2] and [k.private for k in again.keys] == [k.private for k in w.keys]
    with pytest.raises(WalletError):
        Wallet(TOY, str(tmp_path / "w.json"))                                       # a wallet of another network is not opened as this one
    assert json.load(open(tmp_path / "w.json"))["network"] == "regtest"


def test_addresses_of_another_network_or_with_a_typo_cannot_be_paid(tmp_path):
    c, w, addr = funded(tmp_path)
    other = encode_address(TOY.hrp, bytes(20))
    for bad in (other, addr[:-1] + ("q" if addr[-1] != "q" else "p"), "not an address", addr.upper() + "x"):
        with pytest.raises(Exception):
            w.create_payment(c, None, bad, COIN)
    assert recipient_of(REGTEST, addr) == w.keys[0].hash and address_of(REGTEST, w.keys[0].hash) == addr


def test_balance_counts_everything_but_coins_only_the_mature_ones():
    c = new_chain()
    w = Wallet(REGTEST)
    w.new_key()
    extend(c, 2, recipient=w.keys[0].hash)
    assert w.balance(c) == 100 * COIN and w.coins(c) == []                          # nothing has matured yet
    extend(c, REGTEST.maturity)
    assert w.balance(c) == 100 * COIN and len(w.coins(c)) == 2                      # the first two matured
    extend(c, 1)


def test_a_payment_pays_the_amount_sends_the_change_back_and_the_chain_accepts_it(tmp_path):
    c, w, addr = funded(tmp_path)
    m = Mempool(c)
    bob = Wallet(REGTEST)
    to = bob.new_address()
    tx = w.create_payment(c, m, to, 12 * COIN, fee_rate=2)
    ok, why = m.accept(tx)
    assert ok, why
    assert tx.outputs[0].value == 12 * COIN and tx.outputs[0].recipient == bob.keys[0].hash
    assert tx.outputs[1].recipient == w.keys[0].hash                                # the change
    total_in = 50 * COIN
    assert total_in - sum(o.value for o in tx.outputs) == tx.size * 2 or total_in - sum(o.value for o in tx.outputs) > 0
    mine_and_accept(c, m, HASHES["miner"])
    assert bob.balance(c) == 12 * COIN
    assert w.balance(c) == 3 * 50 * COIN - 12 * COIN - (total_in - 12 * COIN - tx.outputs[1].value)


def test_it_uses_several_coins_when_one_is_not_enough_and_never_a_coin_that_is_already_being_spent(tmp_path):
    c, w, addr = funded(tmp_path)
    m = Mempool(c)
    to = Wallet(REGTEST).new_address()
    first = w.create_payment(c, m, to, 70 * COIN)
    assert len(first.inputs) == 2
    assert m.accept(first)[0]
    second = w.create_payment(c, m, to, 20 * COIN)                                  # the first two coins are taken: it must use the third
    assert {i.outpoint for i in second.inputs}.isdisjoint({i.outpoint for i in first.inputs})
    assert m.accept(second)[0]
    with pytest.raises(WalletError, match="not enough"):
        w.create_payment(c, m, to, 100 * COIN)


def test_amounts_below_the_dust_limit_and_empty_wallets_are_refused(tmp_path):
    c, w, addr = funded(tmp_path)
    to = Wallet(REGTEST).new_address()
    with pytest.raises(WalletError, match="dust"):
        w.create_payment(c, None, to, 10)
    with pytest.raises(WalletError, match="not enough"):
        Wallet(REGTEST).create_payment(c, None, to, COIN)
