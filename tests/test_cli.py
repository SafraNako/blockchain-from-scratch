import asyncio
import os
import subprocess
import sys

from bitcoin_data import GENESIS_HEADER
from chainutil import extend
from kendi_blockchain.chain import Chain
from kendi_blockchain.params import REGTEST
from kendi_blockchain.store import open_chain
from kendi_blockchain.transaction import COIN, Transaction
from netutil import make_node, run, stop_all

CLI = [sys.executable, "-m", "kendi_blockchain", "-n", "regtest"]
ENV = dict(os.environ, PYTHONPATH=os.path.join(os.path.dirname(__file__), "..", "src"))


def chain(*args, check=True, net="regtest"):
    cmd = [sys.executable, "-m", "kendi_blockchain", "-n", net] + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, env=ENV, timeout=60)
    if check:
        assert p.returncode == 0, p.stderr
    return p


def funded_datadir(tmp_path):
    """A data directory in which a wallet has mined seven blocks, the first three of them old enough to spend."""
    wallet = str(tmp_path / "w.json")
    addr = chain("wallet", "new", wallet).stdout.strip()
    d = str(tmp_path / "data")
    chain("mine", "--datadir", d, "--address", addr, "-c", "7")
    return wallet, addr, d


def test_the_whole_story_in_the_terminal(tmp_path):
    wallet, addr, d = funded_datadir(tmp_path)
    assert addr.startswith("kcrt1q") and chain("wallet", "addresses", wallet).stdout.split() == [addr]
    info = chain("info", "--datadir", d).stdout
    assert "height      : 7" in info and "supply      : 350.00000000" in info and "regtest" in info
    shown = chain("show", "--datadir", d, "3", "--txs").stdout
    assert "block 3" in shown and "coinbase" in shown and addr in shown
    tip = [l for l in info.splitlines() if l.startswith("tip ")][0].split(":")[1].strip()
    assert "block 7" in chain("show", "--datadir", d, tip).stdout
    balance = chain("wallet", "balance", wallet, "--datadir", d).stdout.split()
    assert balance[:2] == ["350.00000000", "regtest"] and balance[2:4] == ["(150.00000000", "spendable"]                   # 7 rewards; at height 8 those of blocks 1-3 are old enough
    verified = chain("verify", "--datadir", d).stdout
    assert "height 7" in verified and "supply 350.00000000" in verified


def test_a_real_bitcoin_header_can_be_checked_and_a_changed_one_is_refused():
    raw = GENESIS_HEADER.serialize().hex()
    ok = chain("header", raw, "--bitcoin")
    assert "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f" in ok.stdout and "VALID" in ok.stdout
    bad = chain("header", raw[:-2] + "7d", "--bitcoin", check=False)                     # one byte of the nonce changed
    assert bad.returncode == 2 and "NOT valid" in bad.stdout
    assert chain("header", "00" * 79, check=False).returncode == 1


def test_addresses_are_checked(tmp_path):
    wallet = str(tmp_path / "w.json")
    a = chain("wallet", "new", wallet).stdout.strip()
    assert "an address of kcrt" in chain("address", a).stdout
    assert chain("address", a, net="toy", check=False).returncode == 1                 # an address of another network
    assert chain("address", a[:-1] + ("q" if a[-1] != "q" else "p"), check=False).returncode == 1


def test_errors_are_one_line_and_exit_1(tmp_path):
    wallet, addr, d = funded_datadir(tmp_path)
    for args in (["send", "--datadir", d, "--wallet", wallet, "--to", addr, "--amount", "abc"], ["send", "--datadir", d, "--wallet", wallet, "--to", addr, "--amount", "0"],
                 ["send", "--datadir", d, "--wallet", wallet, "--to", addr, "--amount", "1.123456789"], ["send", "--datadir", d, "--wallet", wallet, "--to", addr, "--amount", "9999"],
                 ["send", "--datadir", d, "--wallet", wallet, "--to", "kcrt1qnope", "--amount", "1"], ["show", "--datadir", d, "99"], ["mine", "--datadir", d],
                 ["wallet", "balance", wallet]):
        p = chain(*args, check=False)
        assert p.returncode == 1 and p.stderr.startswith("chain: ") and p.stderr.count("\n") == 1 and "Traceback" not in p.stderr, (args, p.stderr)


def test_send_without_a_peer_prints_a_transaction_that_the_rules_accept(tmp_path):
    wallet, addr, d = funded_datadir(tmp_path)
    other = chain("wallet", "new", str(tmp_path / "o.json")).stdout.strip()
    out = chain("send", "--datadir", d, "--wallet", wallet, "--to", other, "--amount", "12.5").stdout.splitlines()
    assert "12.5 to " + other in out[0]
    tx = Transaction.parse(bytes.fromhex(out[1]))
    assert tx.outputs[0].value == 12 * COIN + COIN // 2 and len(tx.inputs) == 1
    c, store = open_chain(d, REGTEST)
    store.close()
    from kendi_blockchain.mempool import Mempool
    assert Mempool(c).accept(tx) == (True, "")


def test_send_to_a_running_node_puts_the_payment_in_its_mempool(tmp_path):
    wallet, addr, d = funded_datadir(tmp_path)
    other = chain("wallet", "new", str(tmp_path / "o.json")).stdout.strip()
    c, store = open_chain(d, REGTEST)
    store.close()

    async def go():
        node = await make_node(chain=c)
        try:
            proc = await asyncio.create_subprocess_exec(*CLI, "send", "--datadir", d, "--wallet", wallet, "--to", other, "--amount", "3", "--peer", "127.0.0.1:%d" % node.port,
                                                        env=ENV, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 30)
            assert proc.returncode == 0, err.decode()
            await node.wait_until(lambda: len(node.mempool) == 1, what="the payment to arrive")
            assert "sent to" in out.decode()
        finally:
            await stop_all(node)

    run(go(), 60)


def test_a_node_process_downloads_the_chain_from_another_node(tmp_path):
    donor_chain = Chain(REGTEST)
    extend(donor_chain, 12)
    d = str(tmp_path / "node")

    async def go():
        donor = await make_node(chain=donor_chain)
        try:
            proc = await asyncio.create_subprocess_exec(*CLI, "node", "--datadir", d, "--peer", "127.0.0.1:%d" % donor.port, "--until-height", "12", "--run-for", "40",
                                                        env=ENV, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), 60)
            assert proc.returncode == 0, err.decode()
            text = out.decode()
            assert "regtest node on 127.0.0.1:" in text and "connected to 127.0.0.1" in text and "block 12 " in text
        finally:
            await stop_all(donor)

    run(go(), 90)
    assert "height      : 12" in chain("info", "--datadir", d).stdout                      # and it saved what it downloaded
