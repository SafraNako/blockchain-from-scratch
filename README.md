# blockchain-from-scratch

An **educational blockchain** written from scratch in pure Python (3.9+, standard library only): proof of work, blocks and Merkle trees, an
unspent-output (UTXO) ledger, ECDSA signatures on secp256k1, difficulty retargeting, a mempool, forks and reorganisations by "most work wins",
a wallet, a disk store, and a peer-to-peer network of nodes that gossip blocks and transactions.

> **A toy.**  Its coins are worth nothing, by design.  It has no connection to any real currency, wallet, exchange or network; its addresses
> start with `kc` and are valid nowhere else; the wallet keeps keys in a plain file; Python cannot keep a key out of a timing side channel.
> The point is to *understand* how such a system works, and to have each part checked against something that is not the author's opinion.

The block header, the double SHA-256, the compact difficulty, the Merkle tree and the retargeting rule are **Bitcoin's**, byte for byte, so
they could be checked against Bitcoin's real history: the genesis block, blocks with 2 and 4 transactions, and the first difficulty change
ever made (block 32256) are reproduced exactly.  ECDSA is checked against OpenSSL.

```
$ chain wallet new alice.json
kc1q8h8t3h23zzsrpd6vsp7tsxgn2yu7wlmuajntnh
$ chain mine --datadir demo --wallet alice.json -c 3
1  0000d774199713130c55f57d5973fa1414feaacb6a250db238b2e6fd2e289faa  nonce 41379  0.10s  difficulty 1
2  00004ba8c57491f774989dcfda027bae970b68cdd2a7ec064dba8ea4cf27b191  nonce 35271  0.08s  difficulty 1
3  000043b8d8b350a80eefa90f5eb66bd11bb2e8e124b0c13a1215fc0a90775da2  nonce 118153  0.28s  difficulty 1
$ chain info --datadir demo
network     : toy (a toy chain: its coins are worth nothing)
height      : 3
supply      : 150.00000000 (3 unspent outputs)
$ chain header 0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c --bitcoin
hash        : 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f       # the real Bitcoin genesis block, checked by this code
proof of work: VALID: the hash is not above the target
```

## What a blockchain is

A **block** is a list of transactions plus a small *header* that commits to them (through the root of a Merkle tree of their ids) and to the
previous block (its hash).  So a block fixes everything before it: change one old transaction and every later hash changes.  To add a block you must
find a number (the *nonce*) that makes the header's hash smaller than a *target*; there is no way to do this but to try, so a valid block is proof that
about `2**256 / target` hashes were computed.  That cost is what stops anyone from rewriting history for free.

Money is kept as **unspent outputs**: a transaction destroys some outputs and creates others, and an output can only be spent by showing the public key that
its address stands for and a signature made with the private key.  Every node checks every rule itself and keeps its own copy of the set of unspent outputs.
When two blocks claim the same parent (a *fork*), nodes follow the branch with the **most total work**; when a branch overtakes the other, the node undoes the
old blocks and applies the new ones (a *reorganisation*), and the transactions of the undone blocks wait to be mined again.

## What is in it

| | |
|---|---|
| `encoding.py` | CompactSize integers (only the shortest encoding is accepted), a reader that cannot run past the end, hash display, **Bech32 addresses** (BIP 173) |
| `crypto.py` | **ECDSA on secp256k1 from scratch**: Jacobian point arithmetic, RFC 6979 deterministic nonces, low-S only, compressed keys only |
| `block.py` | the 80-byte Bitcoin header, compact targets, work, the **retargeting rule**, the Merkle tree (with its famous CVE-2012-2459 flaw refused) and Merkle proofs |
| `transaction.py` | inputs and outputs, coinbase, what a signature commits to (the whole transaction, the input, *and the value and lock of the coin spent*) |
| `chain.py` | validation, the UTXO set, undo data, median-time-past, forks, "most work wins", reorganisations that roll back exactly when a branch turns out invalid |
| `mempool.py`, `miner.py` | waiting transactions (conflicts, fee rate, chains of unconfirmed payments, eviction), block templates, the nonce search |
| `wallet.py` | keys, coin selection, change, signing; refuses an address of another network or with a typo |
| `store.py` | an append-only block file, **replayed through full validation at every start**, cut back at a torn write |
| `p2p.py` | Bitcoin-style framing and handshake, `inv`/`getdata`, `getblocks` with locators, orphan blocks, address gossip, misbehaviour scores and bans, cooperative mining |
| `cli.py` | `chain wallet`, `mine`, `node`, `send`, `info`, `show`, `verify`, `header`, `address` |

### The consensus rules, as implemented

A block is accepted if: its hash meets the target that its `bits` claim, and `bits` is a legal difficulty; `bits` is exactly what the retarget rule requires at that
height; its timestamp is after the median of the last 11 blocks and not more than 2 hours ahead of the clock; it is not too big; the first transaction (and only the first)
is a coinbase that commits to the height; the Merkle root is right and not mutated; no transaction repeats; every transaction is well formed (values in `1..MAX_MONEY`, no sum
above `MAX_MONEY`, no input spent twice); every input spends an existing unspent output, which if it was a mined reward is at least `maturity` blocks old; the signature
of every input verifies for the key whose hash the output is locked to; the inputs are worth at least the outputs; and the coinbase claims no more than the reward (which halves
every `halving_interval` blocks) plus the fees.

## How it is checked

`pytest`: **209 tests**.  From the strongest kind of evidence to the weakest:

| layer | against | what it settles |
|---|---|---|
| **1. Bitcoin's real history** | the genesis block; the example block 125552 of the Bitcoin wiki; real blocks **170** (the first payment between people, 2 transactions) and **100000** (4 transactions), saved from a public block explorer and checked against their well-known hashes; blocks **30240, 32255 and 32256**: the first difficulty change Bitcoin ever made, from `1d00ffff` to `1d00d86a`, **reproduced exactly** from two timestamps; the compact-difficulty test vectors of Bitcoin Core | the header layout, double SHA-256, compact targets, the Merkle tree with 1, 2 and 4 leaves and a proof for each transaction, the chain-work formula (the genesis block's 4295032833), and the retargeting rule including its off-by-one, are *Bitcoin's*, not just self-consistent |
| **2. OpenSSL** (through the `cryptography` package) | public keys of random private keys; our signatures verified by OpenSSL and OpenSSL's by ours; our RFC 6979 nonces equal to the ones OpenSSL derives; the published vector for private key 1 and "Satoshi Nakamoto" | the ECDSA written here is the ECDSA everyone else uses (and a high-S signature is refused even though it is mathematically valid) |
| **3. BIP 173** | the specification's valid and invalid Bech32 strings and addresses; every single-character typo of an address | addresses |
| **4. A naive reference model** | an independent implementation that has no undo at all: it remembers every block, picks the most-work branch and recomputes the whole UTXO set *from the genesis block* every time; compared with the real chain at every step of random forks (reorganisations up to 4 blocks deep), random payments and shuffled delivery with orphans | the incremental apply/undo logic, where the subtle bugs of a ledger live |
| **5. Hostile input** | 30 kinds of bad block (each with its reason checked, and the chain checked to be unchanged), a branch with an invalid block at its end or in its middle (rolled back exactly), truncated and bit-flipped blocks, garbage on the wire, bad checksums, wrong magic, oversized messages, floods of orphans, a damaged block file | nothing a stranger sends can change the chain or crash the node |
| **6. Real sockets** | nodes that handshake, download 530 blocks in several batches, relay payments and blocks through a node in the middle, mine side by side, reorganise when two halves of a network meet (the loser's payments go back to waiting), and ban a peer that lies | the network layer |

There is no outside swarm to test the toy chain against (it is its own network), so the outside evidence is for the pieces that are shared with the real world: layers 1 to 3.

### What the checks found

* A test that *claimed* a speed-up the code did not have: the "midstate trick" of real miners (reuse the SHA-256 state after the first 64 bytes) was measured and
  gains nothing in Python, where the interpreter's call overhead is the cost (about 2.5 µs per try either way); the claim and the code were simplified.
* `Node.stop()` hung on Python 3.12+: closing a server waits for its open connections, so the peers must be closed first.
* A random reorg test that never reorganised: choosing parents uniformly made side branches too deep ever to overtake the main chain; the generator now grows side branches side by side
  and the test asserts the reorganisations it was designed to produce.
* A `:` inside an unquoted step name that made the workflow file invalid YAML (caught by parsing it with PyYAML before pushing, a mistake made once before in another project).

## Not done, and limits

* **No scripts.**  An output is locked to a key hash and nothing else: no multi-signature, no time locks, no smart contracts, no SegWit.
* The **time-warp attack** on retargeting (which Bitcoin also has) is not mitigated, and difficulty never falls below the starting one.
* The mempool has no replace-by-fee, no orphan-transaction pool and no package relay; the network has no encryption, no peer scoring beyond a ban counter, and discovers peers only through
  `addr` gossip and what you pass with `--peer`.
* Whole blocks are kept in memory and the UTXO set is rebuilt from the block file at start-up: fine for a demonstration, not for a long chain.
* ECDSA here is **not constant-time** and the wallet file is **not encrypted**.
* Mining is Python: about 400,000 hashes a second, against 10^9 or more for a graphics card.

## Speed

`python3 benchmarks/bench.py` (Python 3.13, an Intel Core i5-7360U laptop from 2017 doing other work at the same time):

```
mining: 393100 hashes/s (a bare double SHA-256 loop in Python: 442099/s: the interpreter, not SHA-256, is the cost; a graphics card does 10^9)
ECDSA on secp256k1: 397.7 signatures/s, 369.1 verifications/s
validating a block of 40 payments: 115 ms with every signature checked (348 tx/s), 1.4 ms when the mempool already checked them
the toy network at its starting difficulty (about 65,000 hashes a block): 0.11 s per block
```

## Using it

```
chain [-n toy|regtest] wallet new|addresses|balance FILE [--datadir D]
chain mine --datadir D (--address A | --wallet FILE) [-c COUNT]
chain node --datadir D [--port P] [--peer HOST:PORT]... [--mine ADDRESS | --wallet FILE]
chain send --datadir D --wallet FILE --to ADDRESS --amount 1.5 [--peer HOST:PORT]
chain info|verify --datadir D          chain show --datadir D HEIGHT|HASH [--txs]
chain header HEX [--bitcoin]           chain address ADDRESS
```

`toy` retargets every 20 blocks and needs about 65,000 hashes a block; `regtest` has an almost free proof of work and never retargets (for tests).  Two nodes on one machine:

```
chain node --datadir a --port 19333 --mine $(chain wallet addresses alice.json | head -1)
chain node --datadir b --port 19334 --peer 127.0.0.1:19333      # downloads a's chain and follows it
```

As a library:

```python
from kendi_blockchain.params import TOY
from kendi_blockchain.store import open_chain
from kendi_blockchain.miner import mine_and_accept
from kendi_blockchain.wallet import Wallet

chain, store = open_chain("demo", TOY)
wallet = Wallet(TOY, "alice.json"); wallet.new_key()
mine_and_accept(chain, None, wallet.keys[0].hash)
print(chain.height, wallet.balance(chain))
```

`examples/double_spend.py` shows the attack that proof of work exists to make expensive: a payment with three confirmations taken back by a secret chain with more work.

## Running the tests

```
python3 -m pip install pytest cryptography
python3 -m pytest                           # 209 tests, about 25 s
BC_REQUIRE_ORACLE=1 python3 -m pytest       # (as in CI) a missing `cryptography` is a failure instead of a skip
```

`tests/data/` holds five real Bitcoin blocks (216, 490, 957, 216 and 215 bytes of history, from a public block explorer); everything else in the tests is generated.

## License

MIT.
