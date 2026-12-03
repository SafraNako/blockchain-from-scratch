"""The peer-to-peer network: nodes that gossip transactions and blocks, with nobody in charge.

The wire protocol is in the spirit of Bitcoin's.  Every message is ``magic | command | length | checksum | payload``; a node of another network
(different magic) or a message with a bad checksum is dropped.  Two nodes introduce themselves with ``version``/``verack``.  Then:

* ``inv`` announces *that* a block or transaction exists (just its hash); the receiver asks for what it does not have with ``getdata`` and gets
  ``block`` or ``tx``.  This keeps a block from being sent to a node that already has it, ten times over.
* A node that is behind sends ``getblocks`` with a **locator** (a few of its own block hashes, dense at the tip and sparse further back); the peer finds
  the newest one it shares, and answers with ``inv`` for the blocks after it.  That is how a new node downloads the chain.
* A block whose parent is unknown (an **orphan**) is kept aside while the missing ones are fetched.
* A peer that sends an invalid block, or garbage, earns *misbehaviour points*; at 100 it is disconnected and its address is banned for a while.

Mining here is cooperative: the nonce search runs in small slices between which the node handles the network, and a block that arrives from
someone else makes the miner start again on the new tip.
"""
from __future__ import annotations

import asyncio
import logging
import os
import struct
import time
from collections import OrderedDict
from typing import Callable, Dict, List, Optional, Set, Tuple

from .block import Block, Header
from .chain import AcceptResult, Chain
from .crypto import sha256d
from .encoding import DecodeError, Reader, varbytes, varint
from .mempool import Mempool, apply_to_mempool
from .miner import build_template, search_nonce
from .params import Params
from .transaction import Transaction

log = logging.getLogger("kendi_blockchain")

PROTOCOL_VERSION = 1
MAX_PAYLOAD = 4_000_000
INV_TX, INV_BLOCK = 1, 2
MAX_INV = 500
MAX_ORPHANS = 100
BAN_SECONDS = 600
FRAME = struct.Struct("<4s12sI4s")


def frame(magic: bytes, command: str, payload: bytes = b"") -> bytes:
    return FRAME.pack(magic, command.encode().ljust(12, b"\0"), len(payload), sha256d(payload)[:4]) + payload


def encode_inv(items: List[Tuple[int, bytes]]) -> bytes:
    return varint(len(items)) + b"".join(bytes([t]) + h for t, h in items)


def decode_inv(payload: bytes) -> List[Tuple[int, bytes]]:
    r = Reader(payload)
    n = r.varint(limit=MAX_INV)
    items = [(r.u8(), r.read(32)) for _ in range(n)]
    r.end()
    return items


class Peer:
    def __init__(self, node: "Node", reader: asyncio.StreamReader, writer: asyncio.StreamWriter, address: Tuple[str, int], incoming: bool) -> None:
        self.node = node
        self.reader = reader
        self.writer = writer
        self.address = address
        self.incoming = incoming
        self.got_version = False
        self.got_verack = False
        self.height = 0
        self.listen_port: Optional[int] = None
        self.user_agent = ""
        self.known: Set[bytes] = set()             # hashes this peer has told us about or been told about: not to be announced to it again
        self.requested: Set[bytes] = set()         # blocks we asked this peer for and are waiting for
        self.ban_score = 0
        self.last_seen = time.monotonic()
        self.handshake = asyncio.Event()
        self.closed = False

    @property
    def ready(self) -> bool:
        return self.got_version and self.got_verack

    def __repr__(self) -> str:
        return "<Peer %s:%d%s>" % (self.address[0], self.address[1], " in" if self.incoming else "")

    async def send(self, command: str, payload: bytes = b"") -> None:
        if self.closed:
            return
        try:
            self.writer.write(frame(self.node.params.magic, command, payload))
            await self.writer.drain()
        except (ConnectionError, OSError):
            await self.close()

    async def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.writer.close()
        except Exception:
            pass
        self.node._peer_gone(self)


class Node:
    def __init__(self, chain: Chain, mempool: Mempool, *, host: str = "127.0.0.1", port: int = 0, max_peers: int = 16,
                 user_agent: str = "/kendi-blockchain:0.1/", handshake_timeout: float = 5.0, idle_timeout: float = 120.0) -> None:
        self.chain = chain
        self.mempool = mempool
        self.params: Params = chain.params
        self.host = host
        self.port = port
        self.max_peers = max_peers
        self.user_agent = user_agent
        self.handshake_timeout = handshake_timeout
        self.idle_timeout = idle_timeout
        self.nonce = int.from_bytes(os.urandom(8), "little")
        self.peers: List[Peer] = []
        self.banned: Dict[str, float] = {}
        self.known_addrs: "OrderedDict[Tuple[str, int], None]" = OrderedDict()
        self.orphans: "OrderedDict[bytes, Tuple[Block, Peer]]" = OrderedDict()
        self.on_new_block: Optional[Callable[[Block], None]] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._tasks: Set["asyncio.Task[None]"] = set()
        self._miner: Optional["asyncio.Task[None]"] = None
        self.running = False

    # -------------------------------------------------------------------------------------------------- lifecycle
    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_connect, self.host, self.port, reuse_address=True)
        self.port = self._server.sockets[0].getsockname()[1]
        self.running = True

    async def stop(self) -> None:
        self.running = False
        if self._miner is not None:
            self._miner.cancel()
        for p in list(self.peers):                                    # (the connections first: on Python 3.12+ closing a server waits for them)
            await p.close()
        for t in list(self._tasks):
            t.cancel()
        await asyncio.gather(*self._tasks, *([self._miner] if self._miner else []), return_exceptions=True)
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), 2)
            except asyncio.TimeoutError:
                pass

    async def __aenter__(self) -> "Node":
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.stop()

    def _spawn(self, coro) -> None:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    # -------------------------------------------------------------------------------------------------- connections
    def is_banned(self, ip: str) -> bool:
        until = self.banned.get(ip)
        if until is None:
            return False
        if until < time.monotonic():
            del self.banned[ip]
            return False
        return True

    async def connect(self, host: str, port: int, timeout: float = 5.0) -> Optional[Peer]:
        """Open a connection to another node and shake hands; ``None`` if it cannot be done."""
        if self.is_banned(host):
            return None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        except (OSError, asyncio.TimeoutError):
            return None
        peer = Peer(self, reader, writer, (host, port), incoming=False)
        peer.listen_port = port
        self.peers.append(peer)
        self._spawn(self._run(peer))
        try:
            await asyncio.wait_for(peer.handshake.wait(), timeout)
        except asyncio.TimeoutError:
            await peer.close()
            return None
        return peer if not peer.closed else None

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        addr = writer.get_extra_info("peername") or ("?", 0)
        if len(self.peers) >= self.max_peers or self.is_banned(addr[0]):
            writer.close()
            return
        peer = Peer(self, reader, writer, (addr[0], addr[1]), incoming=True)
        self.peers.append(peer)
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            await self._run(peer)
        finally:
            if task is not None:
                self._tasks.discard(task)

    def _peer_gone(self, peer: Peer) -> None:
        if peer in self.peers:
            self.peers.remove(peer)

    async def _run(self, peer: Peer) -> None:
        try:
            await peer.send("version", struct.pack("<IQIH", PROTOCOL_VERSION, self.nonce, self.chain.height, self.port) + varbytes(self.user_agent.encode()))
            while not peer.closed:
                try:
                    header = await asyncio.wait_for(peer.reader.readexactly(FRAME.size), self.idle_timeout if peer.ready else self.handshake_timeout)
                except asyncio.TimeoutError:
                    if peer.ready:
                        await peer.send("ping", struct.pack("<Q", int.from_bytes(os.urandom(8), "little")))
                        try:
                            header = await asyncio.wait_for(peer.reader.readexactly(FRAME.size), 20)
                        except asyncio.TimeoutError:
                            break
                    else:
                        break
                magic, command, length, checksum = FRAME.unpack(header)
                if magic != self.params.magic:
                    break                                                           # another network, or not this protocol at all
                if length > MAX_PAYLOAD:
                    await self.misbehaving(peer, 100, "a payload of %d bytes" % length)
                    break
                payload = await asyncio.wait_for(peer.reader.readexactly(length), 30) if length else b""
                if sha256d(payload)[:4] != checksum:
                    await self.misbehaving(peer, 100, "a bad checksum")
                    break
                peer.last_seen = time.monotonic()
                await self._handle(peer, command.rstrip(b"\0").decode("ascii", "replace"), payload)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError):
            pass
        except DecodeError as e:
            await self.misbehaving(peer, 20, "a message that does not parse: %s" % e)
        finally:
            await peer.close()

    async def misbehaving(self, peer: Peer, score: int, why: str) -> None:
        peer.ban_score += score
        log.debug("%r misbehaved (+%d): %s", peer, score, why)
        if peer.ban_score >= 100:
            self.banned[peer.address[0]] = time.monotonic() + BAN_SECONDS
            await peer.close()

    # -------------------------------------------------------------------------------------------------- messages
    async def _handle(self, peer: Peer, command: str, payload: bytes) -> None:
        if not peer.ready and command not in ("version", "verack"):
            await self.misbehaving(peer, 10, "%s before the handshake" % command)
            return
        handler = getattr(self, "_on_" + command, None)
        if handler is None:
            return                                                                  # an unknown command: ignored (it may be from a newer version)
        await handler(peer, payload)

    async def _on_version(self, peer: Peer, payload: bytes) -> None:
        if peer.got_version:
            await self.misbehaving(peer, 10, "a second version")
            return
        r = Reader(payload)
        version, nonce, height, port = struct.unpack("<IQIH", r.read(18))
        agent = r.varbytes(limit=256)
        if nonce == self.nonce:
            await peer.close()                                                      # we connected to ourselves
            return
        if version < PROTOCOL_VERSION:
            await peer.close()
            return
        peer.got_version = True
        peer.height = height
        peer.user_agent = agent.decode("utf-8", "replace")
        if peer.incoming and port:
            peer.listen_port = port
        await peer.send("verack")
        self._maybe_ready(peer)

    async def _on_verack(self, peer: Peer, payload: bytes) -> None:
        peer.got_verack = True
        self._maybe_ready(peer)

    def _maybe_ready(self, peer: Peer) -> None:
        if peer.ready and not peer.handshake.is_set():
            peer.handshake.set()
            if peer.listen_port:
                self.known_addrs[(peer.address[0], peer.listen_port)] = None
            self._spawn(self._after_handshake(peer))

    async def _after_handshake(self, peer: Peer) -> None:
        await peer.send("getaddr")
        if peer.height > self.chain.height:
            await self._ask_for_blocks(peer)

    async def _on_ping(self, peer: Peer, payload: bytes) -> None:
        await peer.send("pong", payload)

    async def _on_pong(self, peer: Peer, payload: bytes) -> None:
        return

    async def _on_getaddr(self, peer: Peer, payload: bytes) -> None:
        addrs = [a for a in list(self.known_addrs)[-50:] if a != (peer.address[0], peer.listen_port)]
        await peer.send("addr", varint(len(addrs)) + b"".join(varbytes(h.encode()) + struct.pack("<H", p) for h, p in addrs))

    async def _on_addr(self, peer: Peer, payload: bytes) -> None:
        r = Reader(payload)
        for _ in range(r.varint(limit=100)):
            host = r.varbytes(limit=64).decode("ascii", "replace")
            (port,) = struct.unpack("<H", r.read(2))
            if port and (host, port) != (self.host, self.port):
                self.known_addrs[(host, port)] = None
        while len(self.known_addrs) > 1000:
            self.known_addrs.popitem(last=False)

    async def _on_inv(self, peer: Peer, payload: bytes) -> None:
        want: List[Tuple[int, bytes]] = []
        for kind, h in decode_inv(payload):
            peer.known.add(h)
            if kind == INV_BLOCK:
                if h not in self.chain.index and h not in self.orphans:
                    want.append((kind, h))
                    peer.requested.add(h)
            elif kind == INV_TX and h not in self.mempool:
                want.append((kind, h))
        if want:
            await peer.send("getdata", encode_inv(want))

    async def _on_getdata(self, peer: Peer, payload: bytes) -> None:
        missing: List[Tuple[int, bytes]] = []
        for kind, h in decode_inv(payload):
            if kind == INV_BLOCK:
                idx = self.chain.index.get(h)
                if idx is not None and not idx.invalid:
                    await peer.send("block", idx.block.serialize())
                    peer.known.add(h)
                else:
                    missing.append((kind, h))
            elif kind == INV_TX:
                tx = self.mempool.get(h)
                if tx is not None:
                    await peer.send("tx", tx.serialize())
                    peer.known.add(h)
                else:
                    missing.append((kind, h))
        if missing:
            await peer.send("notfound", encode_inv(missing))

    async def _on_notfound(self, peer: Peer, payload: bytes) -> None:
        for kind, h in decode_inv(payload):
            peer.requested.discard(h)

    async def _on_getblocks(self, peer: Peer, payload: bytes) -> None:
        r = Reader(payload)
        locator = [r.read(32) for _ in range(r.varint(limit=64))]
        r.read(32)                                                                  # (a stop hash: not used)
        fork = self.chain.fork_point(locator)
        hashes = [b.hash for b in self.chain.blocks_after(fork, MAX_INV)]
        if hashes:
            await peer.send("inv", encode_inv([(INV_BLOCK, h) for h in hashes]))

    async def _ask_for_blocks(self, peer: Peer) -> None:
        loc = self.chain.locator()
        await peer.send("getblocks", varint(len(loc)) + b"".join(loc) + bytes(32))

    async def _on_tx(self, peer: Peer, payload: bytes) -> None:
        tx = Transaction.parse(payload)
        peer.known.add(tx.txid())
        ok, why = await self.submit_tx(tx, source=peer)
        if not ok and "signature" in why:
            await self.misbehaving(peer, 20, "a transaction with a bad signature")

    async def _on_block(self, peer: Peer, payload: bytes) -> None:
        block = Block.parse(payload)
        h = block.hash()
        peer.known.add(h)
        peer.requested.discard(h)
        result = await self.submit_block(block, source=peer)
        if result.status == "invalid":
            await self.misbehaving(peer, 100, "an invalid block: %s" % result.reason)
            return
        if not peer.requested and peer.height > self.chain.height:                  # a batch is finished and the peer has more: ask for the next
            await self._ask_for_blocks(peer)

    # -------------------------------------------------------------------------------------------------- doing things with blocks and transactions
    async def submit_block(self, block: Block, source: Optional[Peer] = None) -> AcceptResult:
        """Hand a block to the chain (from a peer, a miner or the command line) and do what follows from the answer."""
        result = self.chain.accept_block(block)
        if result.status == "orphan":
            if source is not None:
                self.orphans[block.hash()] = (block, source)
                while len(self.orphans) > MAX_ORPHANS:
                    self.orphans.popitem(last=False)
                await self._ask_for_blocks(source)
            return result
        if result.status == "connected":
            apply_to_mempool(self.chain, self.mempool, result)
            if self.on_new_block is not None:
                self.on_new_block(block)
            await self._announce([(INV_BLOCK, h) for h in result.connected], except_peer=source)
            await self._retry_orphans(block.hash())
        return result

    async def _retry_orphans(self, parent: bytes) -> None:
        ready = [h for h, (b, _) in self.orphans.items() if b.header.prev_hash == parent]
        for h in ready:
            block, source = self.orphans.pop(h)
            await self.submit_block(block, source=source)

    async def submit_tx(self, tx: Transaction, source: Optional[Peer] = None) -> Tuple[bool, str]:
        ok, why = self.mempool.accept(tx)
        if ok:
            await self._announce([(INV_TX, tx.txid())], except_peer=source)
        return ok, why

    async def _announce(self, items: List[Tuple[int, bytes]], except_peer: Optional[Peer] = None) -> None:
        for p in list(self.peers):
            if p is except_peer or not p.ready:
                continue
            fresh = [(k, h) for k, h in items if h not in p.known]
            if fresh:
                p.known.update(h for _, h in fresh)
                await p.send("inv", encode_inv(fresh))

    # -------------------------------------------------------------------------------------------------- mining
    async def mine(self, recipient: bytes, *, count: Optional[int] = None, extra: bytes = b"", slice_size: int = 20_000) -> List[Block]:
        """Mine ``count`` blocks (or until cancelled, if ``count`` is None), handling the network between short slices of the nonce search.  A block
        that arrives from a peer makes the miner give up its template and start on the new tip."""
        found: List[Block] = []
        counter = 0
        while count is None or len(found) < count:
            parent = self.chain.tip.hash
            template = build_template(self.chain, self.mempool, recipient, extra=extra + counter.to_bytes(4, "little"))
            start = 0
            solved = None
            while self.chain.tip.hash == parent and start < (1 << 32):
                nonce = search_nonce(template.header, self.params.pow_limit, start, slice_size)
                if nonce is not None:
                    h = template.header
                    solved = Block(Header(h.version, h.prev_hash, h.merkle_root, h.time, h.bits, nonce), template.transactions)
                    break
                start += slice_size
                await asyncio.sleep(0)
            if solved is not None:
                result = await self.submit_block(solved)
                if result.status == "connected":
                    found.append(solved)
                    counter = 0
                continue
            if self.chain.tip.hash == parent:
                counter += 1                                                         # the whole nonce space tried: change the coinbase
        return found

    def start_mining(self, recipient: bytes, **kw) -> None:
        self._miner = asyncio.ensure_future(self.mine(recipient, **kw))

    # -------------------------------------------------------------------------------------------------- waiting (for tests and the CLI)
    async def wait_until(self, predicate: Callable[[], bool], timeout: float = 10.0, what: str = "a condition") -> None:
        end = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < end:
            if predicate():
                return
            await asyncio.sleep(0.02)
        raise asyncio.TimeoutError("timed out waiting for %s" % what)
