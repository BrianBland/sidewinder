# ETHEREUM

Machine-oriented. Executing blocks of Ethereum itself: crates `ethereum` (block rules, both executors) and `bal` (block access lists). Prague and later; earlier blocks are refused as `UnsupportedFork`.

## A block, step by step
1. `EthBlock::decode` borrows the block's bytes. `check_header` checks everything that follows from the parent and the time: number, gas limit, base fee, excess blob gas (with the reserve price from Osaka), which fields a fork has. `check_body` checks both roots and the size.
2. From Amsterdam `read_list` compares the hash of the access list with the header, then `Bal::parse` checks order, ranges and size.
3. `execute_block` runs the block and compares gas used, blob gas, receipts root, bloom, requests hash and the hash of the list with the header.
4. The state root is not looked at here. Whoever calls feeds the changes to `rootd`: from the list as soon as it is parsed (`Bal::changes`), without a list from `EthOutput.state`.

## Three ways to run a block
- **Listed** (`listed.rt`), when the caller has the access list. A block of n transactions is n + 2 units: the calls before the transactions, every transaction, and withdrawals with the calls after them. Unit i runs over `Bal::at(i, base)`: the state before the block with every change of the list before i. No unit waits for another; the longest gas limit goes first.
  `execute_block_served` is the same over a store whose reads take time: the caller serves the reads (`sched::Parked`), the workers run units. `foretell` asks for every account and slot the list names before the first unit starts.
- **Scheduled** (`scheduled.rt`), for blocks before Amsterdam: `sched` with the frame of an Ethereum block around it.
- **Serial** (`serial.rt`): one unit after the other over an overlay. It also builds the list. It is the reference for the other two, and what runs an Amsterdam block whose list is missing.

## Why a list cannot lie
- Unit i is compared with the list exactly: every write of the unit is in the list at index i with that value, and the list has no other change at index i (`Audit::writes` counts them).
- Suppose the list is wrong and i is the first index where it is. All units before i were compared and equal the serial run, so unit i saw the right state, so it wrote what the serial run writes, so the comparison at i fails.
- Accounts and slots that are only read are marked as units touch them. One that a unit touches and the list lacks fails at once; one that nobody touched fails at the end (`Audit::complete`).
- This argument is a theorem over a serial definition of a block (`crates/ethereum/specs/Listed.antt`, `lemmas/Truth.antt`, `lemmas/Fields.antt`). Assumed, not proved: a unit's result depends only on the state it reads, and every unit is run and compared.
- A state that only a lying list can produce (a balance beyond 2^256, for example) is an error of the unit, never a panic.
- Gas: a running sum of both dimensions stops the block as soon as it passes the header's gas used. Inclusion rules (gas left in the block, blobs) are checked afterwards over prefix sums, in order.
- `BlockError::is_verdict` separates "the block is invalid" from "the state could not be read". When one unit reports each, the verdict wins.

## The runner
```
python3 -I tools/ethblocks/run.py --fixtures DIR            every blockchain test from the last Prague block on
python3 -I tools/ethblocks/run.py --fixtures DIR --lies 1   and every valid list changed in 24 ways, plus the list of another block
python3 -I tools/ethblocks/run.py --every 8 --from 3        one eighth of the files, for running parts side by side
python3 -I tools/ethblocks/run.py --networks DIR            the built-in networks against their genesis files
```
Every block runs all three ways that apply; each must give the fixture's verdict and, when valid, its state root. The counts are by network, kind of block and way.

## Running a node
Experimental and unaudited. Run it beside a client you trust, not instead of it.

```
./sidewinder state ethereum FILE
./sidewinder run --network ethereum --datadir D --checkpoint ROOT --checkpoint-state FILE      also sepolia, hoodi
./sidewinder check --network ethereum --datadir D                      look at the machine first
```

Nothing else has to be installed: no consensus client, no other execution client. `ROOT` is the root of a finalized beacon block, at most four days old ([BEACON.md](BEACON.md)). The first start needs it. Later ones go on from the last final block the node has followed (`D/checkpoint`), unless you give another `ROOT` or the node was off for more than four days. Take it from a source that you trust, better from two and compare them; several roots, separated by commas, must agree with each other.

**What is trusted.** `ROOT`, and nothing else. A light client starts there and follows the sync committee: 512 validators, changed every 27 hours; what two thirds of them have signed for is confirmed. It vouches for the final block at which the full consensus client begins. From there on the node checks the whole beacon chain and chooses the head itself, by the votes of all validators ([CONSENSUS_CLIENT.md](CONSENSUS_CLIENT.md)). A wrong `ROOT` puts the node on another chain. If the sources of the light client contradict each other it vouches for nothing more and says so.

**The first start: snap sync** (`tools/node/snap_sync.rs`). The node has no state yet and asks peers for it. It takes the head that the consensus client has chosen, two blocks back, fetches every account, slot and code of that state with proofs, then the access lists of the blocks that came meanwhile, and compares the resulting root with the header. A peer that sends anything a header does not vouch for is dropped. With it come the last 8,192 blocks with their receipts, which RPC and a Base node need. A stopped or killed sync goes on from what is on the disk. It needs access lists, so it works from Amsterdam on: on `ethereum` from 2027-01-26.

Run twice on Hoodi, on 25 December 2026, from public peers: 57.9 million accounts, 283 million slots and 5.1 million codes, 34 GB on the disk. The first time it took about 20 minutes; the node was killed while it built the state root, went on by itself and had its first head 159 seconds later. The second time it was killed after 7 minutes with 70% of the state fetched, and had its first head 6 minutes after the restart. Every block compared with a public node was the same.

Sepolia the same day: 160.9 million accounts, 1.05 billion slots and 21 million codes in 51 minutes from the start of the process to the proved root, 144 GB on the disk, while other jobs kept the machine busy. `ethereum` has not been fetched yet.

| network | memory at least | plan for | disk for the state | plan for |
|---|---|---|---|---|
| `hoodi` | 8 GB | 16 GB | 34 GB | 100 GB |
| `sepolia` | 10 GB | 16 GB | 144 GB | 300 GB |
| `ethereum` | 14 GB (estimated) | 32 GB | 350 GB (estimated) | 600 GB |

The least memory is computed from the sizes of all parts. Tried so far: Sepolia with 12.5 GB, Hoodi with 14 GB. The tops of the state trie have to fit in memory ([STORE.md](STORE.md)). How big they will be is known only after the sync, so the node sizes the caches for what it expects (`tops_after_the_first_sync` in `tools/node/network.rs`); a machine that is too small is refused before anything is fetched.

**A block, from the wire to the disk** (`tools/node/ethereum.rs`, `tools/node/chain.rs`). It is executed as soon as it arrives, before anything confirms it. With an access list (Amsterdam) three things run side by side: the store reads what the list names, the state root is computed from the list, and all processors execute transactions. It is valid when execution agrees with the header and the root is the header's. Then it goes to the store, log first. Head, safe and finalized move only when the consensus client of the node or `engine_forkchoiceUpdated` says so, and RPC shows no block before that.

**Reorgs** undo blocks, 1,024 at most. A deeper one is refused with -38006, and so is one to a branch of more blocks than that which were never named as head on the way. Changes of the last 96 blocks are kept, and up to 1,024 within 128 MB, so a block that was executed on a branch we left is not executed again when the head returns to it.

**Safe and finalized** must lie on the chain of the head, or the call is refused with -38002. One case is let through: after a first sync the node does not know the blocks below the ones it fetched, so an unknown hash may simply be older. Until a mark has been set, such a hash counts as not named: the head moves and RPC knows no `finalized` block yet.

**A verdict and a fault are two things.** A block that breaks a rule gets `INVALID` and the node goes on. A store that cannot be read stops the node: it says nothing about the block.

**A consensus client of yours instead:** pass `--engine-listen 8551`, and after the first sync, which needs it, leave `--checkpoint` out. The secret is written to `D/jwt.hex`, or name one with `--engine-jwt`. `engine_newPayloadV4/V5`, `forkchoiceUpdatedV3/V4`, `getPayloadBodiesByHash/Range`, `exchangeCapabilities` and `getClientVersionV1` are answered. `engine_getBlobsV1` to `V4` finds the blobs of the pool.

**The node builds no Ethereum blocks**, so a validator needs another execution client to propose one. `forkchoiceUpdated` with attributes moves the head, and then answers error -38003, "this node does not build Ethereum blocks"; `engine_getPayload` answers -38001, unknown payload.

**Base without an Ethereum node.** A Base node needs of L1 only its heads, blocks, receipts and the blobs of its inbox. `./sidewinder run --checkpoint ROOT` on a Base network takes those straight from Ethereum's peers, with the same light client ([NODE.md](NODE.md)). Run both nodes when you want Ethereum itself: its state, its RPC, its blocks.

**Answering peers** (`tools/node/serve.rs`, `crates/elnet/src/serve.rt`). The node answers what other nodes ask of it. Blocks: `GetBlockHeaders`, `GetBlockBodies`, `GetReceipts` (eth/69, and the partial answers of eth/70) and `GetBlockAccessLists` (eth/71), for the blocks the RPC history keeps (`--rpc-history-gb`); `Status` and `BlockRangeUpdate` name that range and no more. State, so that others can snap sync from this node: `GetAccountRange`, `GetStorageRanges`, `GetByteCodes` and the access lists of snap/2, for the state of the head and of the 192 blocks before it, as far as the window in memory holds them (256 MB at most, empty when the node starts; [RPC.md](RPC.md#proofs-at-older-blocks)). For any other root the answer is empty, never a guess. `GetTrieNodes` gets an empty answer. An answer is read from the node's files when it is asked for; no second copy of blocks or state is kept in memory. A reader does not hold back a commit: if the head moves while an answer is built, the answer is checked as the peer will check it before it is sent, and one that mixes two states does not leave the node. The block files and the reader are those of JSON-RPC, so `./sidewinder run` opens JSON-RPC on a port of this machine only (from 18545 on) when `--rpc-listen` names none. The driver started by hand without `--rpc-listen` answers every request empty.

All peers together get 100 megabits per second, one peer a quarter of it, and beside bytes there is a budget of disk reads and of processor time. The answers are built by a thread at low priority, which stops between two reads while a block is executed. A request over the budget waits, up to 16 a peer; one peer alone may use the whole budget. Beyond that a request gets an empty answer of a few bytes, and a peer with more than 512 of those in ten seconds is dropped and kept away for an hour. A peer that asks and does not read is not read from after two seconds and is dropped after thirty. More in [NET.md](NET.md).

**Beside a Base node.** Two commands, each with its own directory and, on one machine, its own share of the memory:
```
./sidewinder run --network sepolia --datadir D/l1 --memory-gb 16 --checkpoint ROOT --checkpoint-state FILE
./sidewinder run --network base-sepolia --datadir D/base --memory-gb 16 --checkpoint ROOT --l1-peer "$(./sidewinder enode D/l1 127.0.0.1:30303)" --l1-peer 127.0.0.1:9010
```
Base keeps the Ethereum node as a peer on both of L1's networks; the rest of the blobs and what the light client follows come from public beacon peers. A unit file for systemd is in [NODE.md](NODE.md#as-a-service).

### Transactions
The pool serves others: what comes over `eth_sendRawTransaction` or from a peer is checked, kept and told to the other peers, `txpool_*` and the pending nonce are read from it, and a consensus client gets blobs from it that it would otherwise wait for (`engine_getBlobs`). Until the first `VALID` answer to a `forkchoiceUpdated` it takes transactions over RPC only, and none from peers. It is held in memory only and lost at a restart.

**The pool** (`crates/txpool`) takes every type: legacy, 2930, 1559, blobs and 7702.
- Checked at the door: signature, chain, nonce, gas limits, fees, balance, code of the sender. Blobs are proved against their commitments, many at a time. They come with cell proofs; the form with one proof for a whole blob is refused.
- A sender's transactions have nonces less than 64 above the account's. Those with blobs may leave no gap in the nonces. It may have one if it has delegated its code (EIP-7702) or somebody holds a delegation signed by it. A sender uses either blob transactions or others at one time.
- A replacement must pay 10% more in every fee, one with blobs twice as much.
- It holds at most 65,536 transactions and 256 MB, and beside them 4,096 with blobs and 1 GB. When it is full, the one that pays least goes, always the last one of its sender, and those behind a gap in the nonces go first. A transaction that could not run for three hours, behind a gap or beyond what the balance pays, leaves.
- A block takes out what it included, and what its senders can no longer pay for. A reorg brings the transactions of the blocks it undid back, with their blobs, which are kept until the block that included them is final.

| option | default | meaning |
|---|---|---|
| `--checkpoint ROOT[,ROOT]` | none | roots of finalized beacon blocks: turns the consensus client of the node on |
| `--checkpoint-state FILE` | none | the finalized beacon state (SSZ) to start from when none younger than a day is kept; `./sidewinder state NETWORK FILE` fetches one. It must hash to the state root of a block that the checkpoint vouches for |
| `--p2p-port N` | 30303 | TCP and UDP of the execution network |
| `--beacon-port N` | 9000 | the light client; the consensus client uses the port 10 above it |

The options for both kinds of node are in [NODE.md](NODE.md).

**Missing:** a first sync of Ethereum mainnet before Amsterdam, blocks before Prague, `eth_simulateV1`.

### Tests
```
python3 tools/node/ethereum_test.py                                     forks, forkchoice, restarts and kills over the real sockets
SW_ETHEREUM_FORKS=DIR python3 tools/node/ethereum_test.py               every reorg test of execution-spec-tests
python3 -I tools/node/engine_fixtures.py --fixtures DIR                every engine test, each with a store of its own
python3 -I tools/node/peers_test.py                                     what peers are answered, proved twice; transactions between four nodes; a second node that snap syncs from the first
SW_FIXTURES_BIN=FILE python3 tools/node/l1_follow_test.py               a Base follower that reads batches, blobs, deposits and a reorg from this node as a peer
```
