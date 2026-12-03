"""How fast is it?  Mining (hashes per second), signatures, and validating blocks full of payments.  ``python3 benchmarks/bench.py``"""
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))

from chainutil import HASHES, Clock, fund, make_block, pay                              # noqa: E402
from kendi_blockchain import crypto                                                     # noqa: E402
from kendi_blockchain.block import Header                                               # noqa: E402
from kendi_blockchain.chain import Chain                                                # noqa: E402
from kendi_blockchain.miner import mine_and_accept, search_nonce                        # noqa: E402
from kendi_blockchain.params import REGTEST, TOY                                        # noqa: E402
from kendi_blockchain.transaction import COIN                                          # noqa: E402


def best(fn, runs=3):
    t = float("inf")
    out = None
    for _ in range(runs):
        t0 = time.perf_counter()
        out = fn()
        t = min(t, time.perf_counter() - t0)
    return t, out


def hash_rate():
    header = Header(1, bytes(32), bytes(32), 1_700_000_000, 0x03000001, 0)                # a target of 1: never found, so the whole range is tried
    n = 300_000
    t, _ = best(lambda: search_nonce(header, TOY.pow_limit, 0, n))
    sha = hashlib.sha256
    raw = header.serialize()

    def bare():
        for _ in range(n):
            sha(sha(raw).digest()).digest()

    tb, _ = best(bare)
    return "mining: %.0f hashes/s (a bare double SHA-256 loop in Python: %.0f/s: the interpreter, not SHA-256, is the cost; a graphics card does 10^9)" % (n / t, n / tb)


def signatures():
    d = crypto.generate_private_key()
    h = crypto.sha256(b"bench")
    pub = crypto.public_key(d)
    ts, sig = best(lambda: [crypto.sign(d, h) for _ in range(20)])
    sig = crypto.sign(d, h)
    tv, _ = best(lambda: [crypto.verify(pub, h, sig) for _ in range(20)])
    return "ECDSA on secp256k1: %.1f signatures/s, %.1f verifications/s" % (20 / ts, 20 / tv)


def validation():
    c = Chain(REGTEST, clock=Clock(REGTEST.genesis_time + 10 ** 6))
    fund(c, "alice", 40)
    # a block of 40 independent payments, each spending one of alice's mature coins
    txs = []
    for i in range(40):
        txs.append(pay(c, "alice", "bob", COIN, fee=2000, coin_index=i))
    block = make_block(c, c.tip, txs, fees=40 * 2000, extra=b"bench")
    c2 = Chain(REGTEST, clock=c.clock)
    for b in c.active[1:]:
        c2.accept_block(b.block, check_time=False)
    t0 = time.perf_counter()
    assert c2.accept_block(block, check_time=False).status == "connected"
    cold = time.perf_counter() - t0
    c3 = Chain(REGTEST, clock=c.clock)
    c3._sigcache = c2._sigcache                                                            # as if the transactions had been seen in the mempool first
    for b in c.active[1:]:
        c3.accept_block(b.block, check_time=False)
    t0 = time.perf_counter()
    assert c3.accept_block(block, check_time=False).status == "connected"
    warm = time.perf_counter() - t0
    return "validating a block of 40 payments: %.0f ms with every signature checked (%.0f tx/s), %.1f ms when the mempool already checked them" % (cold * 1000, 40 / cold, warm * 1000)


def toy_mining():
    c = Chain(TOY)
    t0 = time.perf_counter()
    n = 10
    for _ in range(n):
        mine_and_accept(c, None, HASHES["miner"])
    return "the toy network at its starting difficulty (about 65,000 hashes a block): %.2f s per block" % ((time.perf_counter() - t0) / n)


def main():
    print("python %s on %s" % (sys.version.split()[0], sys.platform))
    for f in (hash_rate, signatures, validation, toy_mining):
        print(f())


if __name__ == "__main__":
    main()
