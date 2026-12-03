"""An attack, in miniature: how a payment that looks final is taken back.

Alice pays Bob and the payment gets three confirmations.  Meanwhile Alice (who is also a miner) builds a different chain in secret in which
the same coin goes to herself.  When her secret chain has more work than the public one she shows it; every node, following the rule "the chain
with the most work", switches, the payment to Bob disappears, and Bob's three confirmations were worth nothing.  This is why a payment is
safe only when the work that would have to be redone to undo it costs more than the payment is worth: confirmations are *cost*, not trust.

Run:  python3 examples/double_spend.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))

from chainutil import HASHES, extend, fund, make_block, new_chain, pay        # noqa: E402
from kendi_blockchain.transaction import COIN                                  # noqa: E402


def show(c, title):
    print("%-44s height %2d   alice %7.2f   bob %7.2f   (tip %s)" % (title, c.height, c.balance_of(HASHES["alice"]) / COIN, c.balance_of(HASHES["bob"]) / COIN, c.tip.hash[::-1].hex()[:8]))


def main():
    c = new_chain()
    fund(c, "alice")
    show(c, "alice has one spendable reward")
    fork = c.tip
    to_bob = pay(c, "alice", "bob", 30 * COIN)
    to_self = pay(c, "alice", "alice", 49 * COIN, change_to="alice")                # the same coin, paid back to herself
    extend(c, 1, txs=[to_bob], fees=2000)
    extend(c, 2)
    show(c, "alice pays bob 30; 3 confirmations")
    print("   bob sees %d confirmations and hands over the goods." % (c.height - fork.height))
    # in secret, from the block before the payment, alice mines four blocks that contain the other payment
    secret = [make_block(c, fork, [to_self], fees=2000, extra=b"secret0")]
    c.accept_block(secret[0], check_time=False)
    for i in range(1, 4):
        secret.append(make_block(c, c.index[secret[-1].hash()], extra=b"secret%d" % i))
        result = c.accept_block(secret[-1], check_time=False)
        print("   alice reveals secret block %d of 4: %s%s" % (i + 1, result.status, "  <- the chain switches, %d blocks undone" % len(result.disconnected) if result.disconnected else ""))
    show(c, "after the secret chain has more work")
    print("   bob's payment is gone: his coins %d, and alice has her coin back." % (c.balance_of(HASHES["bob"]) // COIN))


if __name__ == "__main__":
    main()
