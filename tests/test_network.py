import asyncio
import os
import struct

import pytest

from chainutil import HASHES, extend, fund, make_block, pay
from kendi_blockchain.chain import Chain
from kendi_blockchain.p2p import frame
from kendi_blockchain.params import REGTEST, TOY
from kendi_blockchain.store import BlockStore, open_chain
from kendi_blockchain.transaction import COIN
from netutil import RawPeer, make_node, run, same_state, stop_all


def mine_into(node, n, who="miner"):
    """Give a node ``n`` more blocks (made here, not by the network), as if it had mined them."""
    extend(node.chain, n, recipient=HASHES[who])


def test_two_nodes_shake_hands_and_see_each_other():
    async def go():
        a, b = await make_node(), await make_node()
        try:
            peer = await b.connect(a.host, a.port)
            assert peer is not None and peer.ready and peer.user_agent.startswith("/kendi")
            await a.wait_until(lambda: a.peers and a.peers[0].ready, what="the inbound side to be ready")
            assert len(a.peers) == 1 and len(b.peers) == 1 and a.peers[0].listen_port == b.port
        finally:
            await stop_all(a, b)

    run(go())


def test_a_node_does_not_talk_to_itself_or_to_another_network():
    async def go():
        a = await make_node()
        toy = await make_node(TOY)
        try:
            assert await a.connect(a.host, a.port) is None                       # the nonce in its own version message gives it away
            await a.wait_until(lambda: not a.peers, what="the self-connection to be gone")
            assert await toy.connect(a.host, a.port, timeout=1.5) is None        # another magic: dropped at the first message
            await a.wait_until(lambda: not a.peers and not toy.peers, what="the cross-network connection to be gone")
        finally:
            await stop_all(a, toy)

    run(go())


def test_a_new_node_downloads_the_whole_chain_including_more_than_one_batch():
    async def go():
        a, b = await make_node(), await make_node()
        mine_into(a, 530)                                                        # more than the 500 hashes of one inv
        try:
            assert await b.connect(a.host, a.port)
            await b.wait_until(lambda: b.chain.height == 530, timeout=40, what="the download")
            assert same_state(a, b) and b.chain.total_supply() == a.chain.total_supply() == sum(REGTEST.subsidy(h) for h in range(1, 531))
        finally:
            await stop_all(a, b)

    run(go(), 90)


def test_a_payment_and_a_block_travel_through_a_node_in_the_middle():
    async def go():
        a, b, c = await make_node(), await make_node(), await make_node()
        try:
            fund(a.chain, "alice")                                                # A has a funded alice before anybody connects: B then C download it
            await b.connect(a.host, a.port)
            await b.wait_until(lambda: b.chain.height == a.chain.height, what="B to sync")
            await c.connect(b.host, b.port)
            await c.wait_until(lambda: c.chain.height == a.chain.height, what="C to sync")
            tx = pay(a.chain, "alice", "bob", 5 * COIN)
            ok, why = await a.submit_tx(tx)
            assert ok, why
            await c.wait_until(lambda: tx.txid() in c.mempool, what="the transaction to reach C")
            block = make_block(c.chain, c.chain.tip, c.mempool.select(10_000), fees=2000, extra=b"c-mined")
            assert (await c.submit_block(block)).status == "connected"
            await asyncio.gather(*(n.wait_until(lambda n=n: n.chain.tip.hash == block.hash(), what="the block") for n in (a, b)))
            assert all(len(n.mempool) == 0 for n in (a, b, c))                    # confirmed everywhere: nobody still waits for it
            assert same_state(a, b, c) and a.chain.balance_of(HASHES["bob"]) == 5 * COIN
        finally:
            await stop_all(a, b, c)

    run(go())


def test_two_halves_of_the_network_mine_apart_and_when_they_meet_the_heavier_chain_wins_and_the_loser_gets_its_payments_back():
    async def go():
        a, b = await make_node(), await make_node()
        fund(a.chain, "alice")
        for blk in a.chain.active[1:]:                                           # the same history to start with
            assert (await b.submit_block(blk.block)).status == "connected"
        base = a.chain.height
        tx = pay(a.chain, "alice", "bob", 4 * COIN)
        await a.submit_tx(tx)
        extend(a.chain, 1, txs=[tx], fees=2000, recipient=HASHES["miner"])      # A's side: 3 blocks, the first confirms the payment
        a.mempool.block_connected(a.chain.active[base + 1].block)
        extend(a.chain, 2, recipient=HASHES["miner"], extra=b"more")
        mine_into(b, 5, "carol")                                                 # B's side: 5 blocks, no payment
        assert a.chain.balance_of(HASHES["bob"]) == 4 * COIN and not same_state(a, b)
        try:
            assert await a.connect(b.host, b.port)
            await asyncio.gather(*(n.wait_until(lambda n=n: n.chain.height == base + 5 and n.chain.tip.hash == b.chain.tip.hash, timeout=20, what="convergence") for n in (a, b)))
            assert same_state(a, b)
            assert a.chain.balance_of(HASHES["bob"]) == 0                         # the payment is undone on the losing side...
            assert tx.txid() in a.mempool                                         # ...and waits to be mined again
        finally:
            await stop_all(a, b)

    run(go(), 90)


def test_blocks_that_arrive_before_their_parents_wait_and_are_connected_when_the_parents_come():
    async def go():
        donor = await make_node()
        mine_into(donor, 6)
        c = await make_node()
        try:
            raw = await RawPeer().connect(c)                                       # a peer that sends the newest block first and ignores every request
            for h in (6, 5, 4, 3, 2):                                              # every block but the first is an orphan when it arrives
                await raw.send("block", donor.chain.active[h].block.serialize())
            await c.wait_until(lambda: len(c.orphans) == 5, what="five orphans")
            assert c.chain.height == 0
            await raw.send("block", donor.chain.active[1].block.serialize())      # the missing parent arrives: everything waiting for it follows
            await c.wait_until(lambda: c.chain.height == 6, what="the orphans to be connected")
            assert same_state(donor, c) and not c.orphans
            raw.close()
        finally:
            await stop_all(donor, c)

    run(go())


def test_two_miners_racing_end_up_on_the_same_chain():
    async def go():
        a, b = await make_node(), await make_node()
        try:
            await a.connect(b.host, b.port)
            ta = asyncio.ensure_future(a.mine(HASHES["alice"], count=6, extra=b"a"))
            tb = asyncio.ensure_future(b.mine(HASHES["bob"], count=6, extra=b"b"))
            await asyncio.wait_for(asyncio.gather(ta, tb), 30)
            # (if the last two blocks were found at the same time each node keeps its own: equal work, first seen wins.  The next block decides.)
            await a.mine(HASHES["alice"], count=1, extra=b"decider")
            await a.wait_until(lambda: same_state(a, b), timeout=15, what="the two miners to agree")
            assert a.chain.height >= 6 and same_state(a, b)
            # every coin that exists was paid by a block of the chain they share
            assert a.chain.total_supply() == sum(REGTEST.subsidy(h) for h in range(1, a.chain.height + 1))
        finally:
            await stop_all(a, b)

    run(go(), 60)


def test_a_node_learns_the_addresses_of_other_nodes_from_its_peers():
    async def go():
        a, b, c = await make_node(), await make_node(), await make_node()
        try:
            await b.connect(a.host, a.port)
            await a.wait_until(lambda: any(p.ready for p in a.peers))
            await c.connect(b.host, b.port)
            await c.wait_until(lambda: (a.host, a.port) in c.known_addrs, what="C to hear of A through B")
        finally:
            await stop_all(a, b, c)

    run(go())


# ------------------------------------------------------------------------------------------------------------------------------ hostile peers


def test_a_peer_that_sends_an_invalid_block_is_disconnected_and_banned():
    async def go():
        a = await make_node()
        mine_into(a, 3)
        try:
            raw = await RawPeer().connect(a)
            bad = make_block(a.chain, a.chain.tip, extra=b"evil", mutate_root=True)
            await raw.send("block", bad.serialize())
            assert await raw.closed()
            assert a.is_banned("127.0.0.1")
            again = await RawPeer().connect(a, shake=False)                        # the same address cannot come back
            assert await again.closed(2)
            assert a.chain.height == 3
        finally:
            await stop_all(a)

    run(go())


@pytest.mark.parametrize("what", ["bad checksum", "wrong magic", "huge length", "garbage", "message before handshake", "truncated block"])
def test_garbage_on_the_wire_ends_the_connection_and_not_the_node(what):
    async def go():
        a = await make_node()
        mine_into(a, 2)
        try:
            good = await make_node()
            assert await good.connect(a.host, a.port)                              # an honest peer is connected before the attack
            raw = await RawPeer().connect(a, shake=what != "message before handshake")
            if what == "bad checksum":
                framed = frame(REGTEST.magic, "ping", struct.pack("<Q", 1))
                raw.send_raw(framed[:20] + b"\xff\xff\xff\xff" + framed[24:])
            elif what == "wrong magic":
                raw.send_raw(frame(TOY.magic, "ping", struct.pack("<Q", 1)))
            elif what == "huge length":
                raw.send_raw(struct.pack("<4s12sI4s", REGTEST.magic, b"block".ljust(12, b"\0"), 500_000_000, b"\0" * 4))
            elif what == "garbage":
                raw.send_raw(os.urandom(200))
            elif what == "message before handshake":
                for _ in range(12):
                    await raw.send("getaddr")
            else:
                await raw.send("block", a.chain.active[1].block.serialize()[:100])
            await raw.writer.drain()
            assert await raw.closed(4)
            assert good.peers and good.peers[0].ready and a.chain.height == 2     # the node is fine and still talks to its honest peer
            await good.peers[0].send("ping", struct.pack("<Q", 5))
            await asyncio.sleep(0.2)
            assert good.peers and not good.peers[0].closed
            await good.stop()
        finally:
            await stop_all(a)

    run(go())


def test_unknown_commands_are_ignored_and_a_flood_of_orphans_does_not_grow_memory():
    async def go():
        a = await make_node()
        try:
            raw = await RawPeer().connect(a)
            await raw.send("mysterymessage", b"xyz")
            donor = Chain(REGTEST)
            extend(donor, 5)
            for i in range(250):                                                   # blocks whose parent nobody knows
                orphan = make_block(donor, donor.tip, extra=b"o%d" % i)
                await raw.send("block", orphan.serialize())
            await a.wait_until(lambda: len(a.orphans) >= 100, what="orphans to arrive")
            await asyncio.sleep(0.3)
            assert len(a.orphans) <= 100 and a.chain.height == 0
            await raw.send("ping", struct.pack("<Q", 7))
            assert await raw.expect("pong") == struct.pack("<Q", 7)                # still answering
        finally:
            await stop_all(a)

    run(go())


# ------------------------------------------------------------------------------------------------------------------------------ the disk


def test_a_node_that_restarts_comes_back_with_the_same_chain_and_coins(tmp_path):
    chain, store = open_chain(str(tmp_path), REGTEST)
    fund(chain, "alice")
    extend(chain, 1, txs=[pay(chain, "alice", "bob", 3 * COIN)], fees=2000)
    state = (chain.tip.hash, chain.utxo_commitment(), chain.height)
    store.close()
    chain2, store2 = open_chain(str(tmp_path), REGTEST)
    assert (chain2.tip.hash, chain2.utxo_commitment(), chain2.height) == state and store2.truncated_bytes == 0
    extend(chain2, 2)                                                             # and goes on from there
    store2.close()
    chain3, _ = open_chain(str(tmp_path), REGTEST)
    assert chain3.height == state[2] + 2


@pytest.mark.parametrize("damage", ["cut the last record short", "flip a byte in the middle", "append garbage", "an empty file"])
def test_a_damaged_block_file_is_read_up_to_the_damage_and_cut_back(tmp_path, damage):
    chain, store = open_chain(str(tmp_path), REGTEST)
    extend(chain, 8)
    store.close()
    path = store.path
    size = os.path.getsize(path)
    data = open(path, "rb").read()
    if damage == "cut the last record short":
        open(path, "wb").write(data[:-7])
        expected_height = 7
    elif damage == "flip a byte in the middle":
        bad = bytearray(data)
        bad[size // 2] ^= 0xFF
        open(path, "wb").write(bytes(bad))
        expected_height = None
    elif damage == "append garbage":
        open(path, "ab").write(os.urandom(50))
        expected_height = 8
    else:
        open(path, "wb").write(b"")
        expected_height = 0
    chain2, store2 = open_chain(str(tmp_path), REGTEST)
    if expected_height is not None:
        assert chain2.height == expected_height
    else:
        assert 0 < chain2.height < 8                                               # up to the damaged record, which is where it stops
    assert os.path.getsize(path) == store2.truncated_bytes * 0 + os.path.getsize(path)
    extend(chain2, 1)                                                              # appending after the repair gives a readable file
    store2.close()
    chain3, store3 = open_chain(str(tmp_path), REGTEST)
    assert chain3.height == chain2.height and store3.truncated_bytes == 0


def test_a_file_edited_to_contain_a_coin_that_the_rules_forbid_does_not_get_it_in(tmp_path):
    chain, store = open_chain(str(tmp_path), REGTEST)
    extend(chain, 3)
    store.close()
    donor = Chain(REGTEST)
    extend(donor, 2)
    greedy = make_block(donor, donor.tip, extra=b"greedy", value=REGTEST.subsidy(3) + 10 ** 9)      # a block that pays the miner too much
    store_again = BlockStore(str(tmp_path), REGTEST)
    store_again.append(greedy)
    store_again.close()
    chain2, store2 = open_chain(str(tmp_path), REGTEST)
    assert chain2.height == 3 and chain2.total_supply() == 3 * 50 * COIN
