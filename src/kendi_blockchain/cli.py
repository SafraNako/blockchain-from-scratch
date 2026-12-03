"""The ``chain`` command: wallets, mining, a node, payments, and ways of looking at a chain (or at a real Bitcoin block header).

THIS IS A TOY CHAIN.  Its coins have no value and cannot be exchanged for any; its addresses start with ``kc`` and are valid on no other network.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from decimal import Decimal, InvalidOperation
from typing import Optional, Sequence, Tuple

from . import __version__
from .block import Block, Header, compact_to_target, difficulty
from .encoding import DecodeError, decode_address, hash_hex, hex_hash
from .mempool import Mempool
from .miner import mine_and_accept
from .p2p import Node
from .params import BITCOIN_REFERENCE, NETWORKS, Params
from .store import open_chain
from .transaction import COIN
from .wallet import Wallet, WalletError, address_of, recipient_of

NOTICE = "(a toy chain: its coins are worth nothing)"


class CliError(Exception):
    pass


def coins(value: int) -> str:
    return "%d.%08d" % (value // COIN, value % COIN)


def parse_amount(text: str) -> int:
    try:
        d = Decimal(text)
    except InvalidOperation:
        raise CliError("%r is not an amount" % text) from None
    units = d * COIN
    if d <= 0 or units != units.to_integral_value():
        raise CliError("an amount is a positive number with at most 8 decimals")
    return int(units)


def parse_peer(text: str) -> Tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError("a peer is HOST:PORT, not %r" % text)
    return host.strip("[]"), int(port)


def params_of(args) -> Params:
    return NETWORKS[args.network]


def stamp(t: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t))


# ------------------------------------------------------------------------------------------------------------------------------ wallet


def cmd_wallet(args) -> int:
    params = params_of(args)
    w = Wallet(params, args.file)
    if args.action == "new":
        print(w.new_address())
        print("keys are saved in %s, unencrypted: %s" % (args.file, NOTICE), file=sys.stderr)
    elif args.action == "addresses":
        for a in w.addresses():
            print(a)
    else:
        if not args.datadir:
            raise CliError("--datadir is needed to look at balances")
        chain, store = open_chain(args.datadir, params)
        store.close()
        print("%s %s   (%s spendable now)" % (coins(w.balance(chain)), params.name, coins(sum(c.value for _, c in w.coins(chain)))))
    return 0


# ------------------------------------------------------------------------------------------------------------------------------ mining and the node


def _recipient(params: Params, args) -> bytes:
    if args.address:
        return recipient_of(params, args.address)
    if args.wallet:
        w = Wallet(params, args.wallet)
        if not w.keys:
            w.new_key()
        return w.keys[0].hash
    raise CliError("say where the rewards go: --address ADDRESS or --wallet FILE")


def cmd_mine(args) -> int:
    params = params_of(args)
    chain, store = open_chain(args.datadir, params)
    recipient = _recipient(params, args)
    try:
        for _ in range(args.count):
            t0 = time.time()
            block, result = mine_and_accept(chain, None, recipient)
            if result.status != "connected":
                raise CliError("the mined block was not accepted: %s" % result.reason)
            print("%d  %s  nonce %d  %.2fs  difficulty %.4g" % (chain.height, hash_hex(block.hash()), block.header.nonce, time.time() - t0, difficulty(block.header.bits, params.pow_limit_bits)))
    finally:
        store.close()
    return 0


async def run_node(args) -> int:
    params = params_of(args)
    chain, store = open_chain(args.datadir, params)
    mempool = Mempool(chain)
    node = Node(chain, mempool, host=args.host, port=args.port)
    node.on_new_block = lambda b: print("block %d  %s  %d transaction%s" % (chain.height, hash_hex(b.hash()), len(b.transactions), "" if len(b.transactions) == 1 else "s"), flush=True)
    await node.start()
    print("%s node on %s:%d, height %d, tip %s %s" % (params.name, node.host, node.port, chain.height, hash_hex(chain.tip.hash)[:16], NOTICE), flush=True)
    try:
        for host, port in args.peer:
            peer = await node.connect(host, port)
            print("%s %s:%d" % ("connected to" if peer else "could not connect to", host, port), flush=True)
        if args.mine or args.wallet:
            node.start_mining(_recipient(params, argparse.Namespace(address=args.mine, wallet=args.wallet)))
        end = time.monotonic() + args.run_for if args.run_for else None
        while True:
            await asyncio.sleep(0.2)
            if end is not None and time.monotonic() > end:
                break
            if args.until_height and chain.height >= args.until_height:
                break
    finally:
        await node.stop()
        store.close()
    return 0


def cmd_node(args) -> int:
    try:
        return asyncio.run(run_node(args))
    except KeyboardInterrupt:
        return 130


def cmd_send(args) -> int:
    params = params_of(args)
    chain, store = open_chain(args.datadir, params)
    store.close()
    wallet = Wallet(params, args.wallet)
    tx = wallet.create_payment(chain, None, args.to, parse_amount(args.amount), args.fee_rate)
    ok, why = Mempool(chain).accept(tx)                                       # a dry run: would a node take it?
    if not ok:
        raise CliError("the payment would not be accepted: %s" % why)
    fee = sum(chain.utxo[i.outpoint].value for i in tx.inputs) - sum(o.value for o in tx.outputs)
    print("transaction %s: %s to %s, fee %s" % (hash_hex(tx.txid()), args.amount, args.to, coins(fee)))
    if not args.peer:
        print(tx.serialize().hex())
        return 0

    async def push() -> None:
        node = Node(chain, Mempool(chain))
        await node.start()
        try:
            host, port = args.peer
            peer = await node.connect(host, port)
            if peer is None:
                raise CliError("could not connect to %s:%d" % (host, port))
            await node.submit_tx(tx)
            await asyncio.sleep(0.5)                                          # time for the announcement to go out and be asked for
            print("sent to %s:%d" % (host, port))
        finally:
            await node.stop()

    asyncio.run(push())
    return 0


# ------------------------------------------------------------------------------------------------------------------------------ looking


def cmd_info(args) -> int:
    params = params_of(args)
    chain, store = open_chain(args.datadir, params)
    store.close()
    tip = chain.tip
    print("network     : %s %s" % (params.name, NOTICE))
    print("height      : %d" % chain.height)
    print("tip         : %s" % hash_hex(tip.hash))
    print("tip time    : %s" % stamp(tip.time))
    print("difficulty  : %.6g  (bits %08x)" % (difficulty(tip.bits, params.pow_limit_bits), tip.bits))
    print("total work  : %d hashes (expected)" % chain.total_work())
    print("supply      : %s (%d unspent outputs)" % (coins(chain.total_supply()), len(chain.utxo)))
    print("blocks known: %d (%d not on the main chain)" % (len(chain.index), len(chain.index) - len(chain.active)))
    return 0


def cmd_show(args) -> int:
    params = params_of(args)
    chain, store = open_chain(args.datadir, params)
    store.close()
    ref = args.ref
    if ref.isdigit():
        block: Optional[Block] = chain.block_at(int(ref))
    else:
        idx = chain.index.get(hex_hash(ref)) if len(ref) == 64 else None
        block = idx.block if idx else None
    if block is None:
        raise CliError("no such block")
    idx = chain.index[block.hash()]
    h = block.header
    print("block %d  %s%s" % (idx.height, hash_hex(block.hash()), "" if chain.in_active_chain(block.hash()) else "   (not on the main chain)"))
    print("  previous  : %s" % hash_hex(h.prev_hash))
    print("  merkle    : %s" % hash_hex(h.merkle_root))
    print("  time      : %s   bits %08x   nonce %d" % (stamp(h.time), h.bits, h.nonce))
    print("  size      : %d bytes, %d transaction%s" % (block.size, len(block.transactions), "" if len(block.transactions) == 1 else "s"))
    for t in block.transactions:
        kind = "coinbase" if t.is_coinbase else "%d in" % len(t.inputs)
        print("  tx %s  %s, %d out, %s" % (hash_hex(t.txid())[:16], kind, len(t.outputs), coins(sum(o.value for o in t.outputs))))
        if args.txs:
            for n, o in enumerate(t.outputs):
                print("      [%d] %s -> %s" % (n, coins(o.value), address_of(params, o.recipient)))
    return 0


def cmd_verify(args) -> int:
    params = params_of(args)
    t0 = time.time()
    chain, store = open_chain(args.datadir, params)
    store.close()
    print("every block of %s was checked again against the rules: height %d, %d blocks known, %d unspent outputs, %.1fs" % (
        os.path.join(args.datadir, os.path.basename(store.path)), chain.height, len(chain.index), len(chain.utxo), time.time() - t0))
    if store.truncated_bytes:
        print("the file ended in %d damaged bytes (a crash while writing?); they were cut off" % store.truncated_bytes)
    print("supply %s, tip %s" % (coins(chain.total_supply()), hash_hex(chain.tip.hash)))
    return 0


def cmd_header(args) -> int:
    """Check a block header: the 80 bytes in hex.  ``--bitcoin`` uses Bitcoin's limit, so a real Bitcoin header can be checked."""
    try:
        header = Header.parse(bytes.fromhex(args.hex))
    except (ValueError, DecodeError) as e:
        raise CliError("not an 80-byte header in hex: %s" % e) from None
    limit = BITCOIN_REFERENCE.pow_limit if args.bitcoin else params_of(args).pow_limit
    limit_bits = BITCOIN_REFERENCE.pow_limit_bits if args.bitcoin else params_of(args).pow_limit_bits
    print("hash        : %s" % header.hash_hex)
    print("previous    : %s" % hash_hex(header.prev_hash))
    print("merkle root : %s" % hash_hex(header.merkle_root))
    print("time        : %s" % stamp(header.time))
    print("bits        : %08x  (target %064x)" % (header.bits, compact_to_target(header.bits)[0]))
    print("difficulty  : %.6g" % difficulty(header.bits, limit_bits))
    ok = header.meets_target(limit)
    print("proof of work: %s" % ("VALID: the hash is not above the target" if ok else "NOT valid"))
    return 0 if ok else 2


def cmd_address(args) -> int:
    params = params_of(args)
    try:
        hrp, version, program = decode_address(args.address, hrp=params.hrp)
    except DecodeError as e:
        raise CliError("not an address of %s: %s" % (params.name, e)) from None
    print("an address of %s: version %d, key hash %s" % (hrp, version, program.hex()))
    return 0


# ------------------------------------------------------------------------------------------------------------------------------ parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="chain", description="An educational blockchain written from scratch. " + NOTICE)
    p.add_argument("--version", action="version", version="chain " + __version__)
    p.add_argument("-n", "--network", choices=sorted(NETWORKS), default="toy", help="toy (default; a block takes a fraction of a second) or regtest (instant)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("wallet", help="keys and balances")
    s.add_argument("action", choices=["new", "addresses", "balance"])
    s.add_argument("file", help="the wallet file (JSON, unencrypted)")
    s.add_argument("--datadir")
    s.set_defaults(func=cmd_wallet)

    s = sub.add_parser("mine", help="mine blocks into a data directory (no network)")
    s.add_argument("--datadir", required=True)
    s.add_argument("--address")
    s.add_argument("--wallet")
    s.add_argument("-c", "--count", type=int, default=1, help="how many blocks")
    s.set_defaults(func=cmd_mine)

    s = sub.add_parser("node", help="run a node: relays blocks and transactions, optionally mines")
    s.add_argument("--datadir", required=True)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=0)
    s.add_argument("--peer", action="append", default=[], type=parse_peer, metavar="HOST:PORT")
    s.add_argument("--mine", metavar="ADDRESS", help="mine, paying rewards to this address")
    s.add_argument("--wallet", help="mine, paying rewards to the first key of this wallet")
    s.add_argument("--run-for", type=float, metavar="SECONDS")
    s.add_argument("--until-height", type=int, metavar="N", help="stop when the chain reaches this height")
    s.set_defaults(func=cmd_node)

    s = sub.add_parser("send", help="pay from a wallet")
    s.add_argument("--datadir", required=True)
    s.add_argument("--wallet", required=True)
    s.add_argument("--to", required=True, metavar="ADDRESS")
    s.add_argument("--amount", required=True, help="in coins, e.g. 1.5")
    s.add_argument("--fee-rate", type=int, help="units per byte (default: the network minimum)")
    s.add_argument("--peer", type=parse_peer, metavar="HOST:PORT", help="a node to give the transaction to (without it the transaction is printed as hex)")
    s.set_defaults(func=cmd_send)

    s = sub.add_parser("info", help="the state of a data directory")
    s.add_argument("--datadir", required=True)
    s.set_defaults(func=cmd_info)

    s = sub.add_parser("show", help="one block")
    s.add_argument("--datadir", required=True)
    s.add_argument("ref", help="a height or a block hash")
    s.add_argument("--txs", action="store_true", help="list the outputs of each transaction")
    s.set_defaults(func=cmd_show)

    s = sub.add_parser("verify", help="check the whole chain in a data directory again, from the genesis block")
    s.add_argument("--datadir", required=True)
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("header", help="check a block header (80 bytes in hex)")
    s.add_argument("hex")
    s.add_argument("--bitcoin", action="store_true", help="a header of the real Bitcoin chain")
    s.set_defaults(func=cmd_header)

    s = sub.add_parser("address", help="check an address")
    s.add_argument("address")
    s.set_defaults(func=cmd_address)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (CliError, WalletError, DecodeError, ValueError, OSError) as e:
        print("chain: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
