"""Helpers for tests with several nodes in one process, talking over real loopback sockets."""
from __future__ import annotations

import asyncio
import struct
from typing import List, Optional

from chainutil import Clock, HASHES
from kendi_blockchain.chain import Chain
from kendi_blockchain.crypto import sha256d
from kendi_blockchain.mempool import Mempool
from kendi_blockchain.p2p import FRAME, Node, frame
from kendi_blockchain.params import REGTEST, Params


async def make_node(params: Params = REGTEST, chain: Optional[Chain] = None, **kw) -> Node:
    chain = chain or Chain(params, clock=Clock(params.genesis_time + 10 ** 6))
    node = Node(chain, Mempool(chain), **kw)
    await node.start()
    return node


async def stop_all(*nodes: Node) -> None:
    for n in nodes:
        await n.stop()


def same_state(*nodes: Node) -> bool:
    return len({(n.chain.tip.hash, n.chain.utxo_commitment()) for n in nodes}) == 1


def run(coro, timeout: float = 60.0):
    async def guarded():
        return await asyncio.wait_for(coro, timeout)

    return asyncio.run(guarded())


class RawPeer:
    """A hand-driven peer on a plain socket: it shakes hands, then sends exactly the bytes a test wants (which an honest node never would)."""

    def __init__(self, params: Params = REGTEST) -> None:
        self.params = params
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None
        self.received: List[tuple] = []

    async def connect(self, node: Node, shake: bool = True) -> "RawPeer":
        self.reader, self.writer = await asyncio.open_connection(node.host, node.port)
        if shake:
            await self.send("version", struct.pack("<IQIH", 1, 12345, 0, 1) + b"\x04test")
            await self.expect("version")
            await self.send("verack")
            await self.expect("verack")
        return self

    async def send(self, command: str, payload: bytes = b"") -> None:
        self.writer.write(frame(self.params.magic, command, payload))
        await self.writer.drain()

    def send_raw(self, data: bytes) -> None:
        self.writer.write(data)

    async def read_message(self, timeout: float = 3.0):
        header = await asyncio.wait_for(self.reader.readexactly(FRAME.size), timeout)
        magic, command, length, checksum = FRAME.unpack(header)
        payload = await asyncio.wait_for(self.reader.readexactly(length), timeout) if length else b""
        assert sha256d(payload)[:4] == checksum
        return command.rstrip(b"\0").decode(), payload

    async def expect(self, command: str, timeout: float = 3.0) -> bytes:
        while True:
            cmd, payload = await self.read_message(timeout)
            self.received.append((cmd, payload))
            if cmd == command:
                return payload

    async def closed(self, timeout: float = 3.0) -> bool:
        try:
            while True:
                data = await asyncio.wait_for(self.reader.read(65536), timeout)
                if not data:
                    return True
        except asyncio.TimeoutError:
            return False
        except (ConnectionError, OSError):
            return True

    def close(self) -> None:
        if self.writer:
            self.writer.close()


__all__ = ["make_node", "stop_all", "same_state", "run", "RawPeer", "HASHES"]
