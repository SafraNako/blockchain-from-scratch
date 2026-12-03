"""Keeping the chain on disk: an append-only file of blocks, replayed through the full validation at start-up.

Nothing is trusted just because it is in a file we wrote: on start every block goes through :meth:`Chain.accept_block` again, so the UTXO set is
rebuilt from the blocks and a damaged or edited file cannot put a coin in that the rules would not allow.  A record is ``magic | length |
block | checksum``; a record cut short by a crash (a *torn write*) or damaged is where the load stops, and the file is cut back to the last good
record, so the next append starts clean.
"""
from __future__ import annotations

import os
import struct
from typing import Tuple

from .block import Block
from .chain import Chain
from .crypto import sha256d
from .encoding import DecodeError
from .params import Params

HEADER = struct.Struct("<4sI")


class BlockStore:
    def __init__(self, directory: str, params: Params) -> None:
        self.dir = directory
        self.params = params
        os.makedirs(directory, exist_ok=True)
        self.path = os.path.join(directory, "blocks-%s.dat" % params.name)
        self._fh = None
        self.truncated_bytes = 0

    def load_into(self, chain: Chain) -> int:
        """Replay the file into ``chain``; returns the number of blocks read.  Stops at the first record that is cut short or fails its checksum
        or does not parse, and truncates the file there."""
        count = 0
        good = 0
        if os.path.exists(self.path):
            with open(self.path, "rb") as fh:
                data = fh.read()
            pos = 0
            while pos + HEADER.size <= len(data):
                magic, length = HEADER.unpack_from(data, pos)
                end = pos + HEADER.size + length + 4
                if magic != self.params.magic or length > self.params.max_block_bytes + 100 or end > len(data):
                    break
                raw = data[pos + HEADER.size : pos + HEADER.size + length]
                if sha256d(raw)[:4] != data[end - 4 : end]:
                    break
                try:
                    block = Block.parse(raw)
                except DecodeError:
                    break
                result = chain.accept_block(block, check_time=False)
                if result.status == "orphan":
                    break                                              # (an out-of-order record: should not happen in a file we wrote)
                pos = end
                good = end
                count += 1
            self.truncated_bytes = len(data) - good
            if good < len(data):
                with open(self.path, "r+b") as fh:
                    fh.truncate(good)
        return count

    def append(self, block: Block) -> None:
        raw = block.serialize()
        if self._fh is None:
            self._fh = open(self.path, "ab")
        self._fh.write(HEADER.pack(self.params.magic, len(raw)) + raw + sha256d(raw)[:4])
        self._fh.flush()

    def close(self) -> None:
        if self._fh is not None:
            try:
                os.fsync(self._fh.fileno())
            except OSError:
                pass
            self._fh.close()
            self._fh = None


def open_chain(directory: str, params: Params, *, verify_signatures: bool = True, clock=None) -> Tuple[Chain, BlockStore]:
    """A chain that lives in ``directory``: loaded from what is there, and saving every block it accepts from now on."""
    kw = {} if clock is None else {"clock": clock}
    chain = Chain(params, verify_signatures=verify_signatures, **kw)
    store = BlockStore(directory, params)
    store.load_into(chain)
    chain.on_block = store.append
    return chain, store



