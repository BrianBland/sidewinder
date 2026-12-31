# Status

What works, what does not and what is next, on 25 December 2026. Change a line here when it stops being true. Measurements are not kept here: [MEASURED.md](MEASURED.md) has the older ones and each design document has its own.

## Works

### Following the chain
- The node follows Base mainnet at the tip (`--follow`). Blocks come from consensus-layer gossip and gaps are filled from execution-layer peers.
- Every block is executed and its state root, receipts root, logs bloom, gas used and blob gas used are compared with the header. A difference stops the node.
- It has done this since 19 December 2026, for more than 2.4 million blocks.
- State is persisted as the node runs and a restart resumes from it, also after a kill.
- With `--checkpoint` or `--l1` it reads L1 blocks and blobs, from Ethereum's own network or from a node of yours, derives the chain from the batches, and tracks the safe and finalized heads. It follows sequencer and L1 reorgs and builds from L1 when gossip stops. The heads agreed with a reference node at the tip. Blocks unwound and rebuilt from L1 came out with the same hashes. Six kills during rewinds and rebuilds each resumed on the right chain.
- A wrong block is refused, its sender banned, and the node goes on. An invented chain is left again when a signed block, L1 or a vote of peers contradicts it. Kills, power cuts, failed writes and full disks cost at most the blocks since the last save ([FAULTS.md](FAULTS.md)).
- With `--metrics` it serves its numbers to Prometheus ([METRICS.md](METRICS.md)).

Details: [NODE.md](NODE.md).

### Ethereum
- `--network sepolia` and `--network hoodi` run an Ethereum node: snap sync from public peers, then every block executed and compared with its header, with its own light client or a consensus client over the Engine API. Both networks were synced and followed, and every block and receipt compared with a public node was the same.
- `--network ethereum` works from the Amsterdam fork on (2027-01-26): snap sync needs the access lists it brings.
- It keeps a transaction pool, blobs included, exchanges transactions with its peers and builds blocks for a validator over the Engine API.
- It answers its peers: blocks, receipts, access lists, transactions, and the state another node needs for a snap sync, within limits on bytes, disk reads, processor time and memory ([NET.md](NET.md#answering-peers-ethereum)). A second node synced from it in 7 of 7 tries in which the first was killed on the way.
- `--with-l1` starts Base and the Ethereum node it reads L1 from. Tested end to end with a chain of our own, not yet on the public networks.
- All 61,621 engine tests of the release v21.0.3 for Prague, Osaka and Amsterdam pass, each with a store of its own.

Details: [ETHEREUM.md](ETHEREUM.md), [SNAPSYNC.md](SNAPSYNC.md).

### Syncing
- From a snapshot: Base mainnet state at block 72,131,931 (733,423,175 accounts, 8,658,146,539 slots, 77,765,375 storage tries), imported in one pass from another node's database. The root of the imported state equals the header's.
- From genesis (`--genesis`): blocks fetched from public peers and executed from the genesis allocation, with every receipts root checked. Distant trusted backfill groups blocks in strides, checking the final state root of each group before one commit. Near the tip or with `--stride 1`, every state root is checked. Checked so far: 24.2 million blocks of Base mainnet, through the Canyon, Ecotone, Fjord and Granite transitions, and 26.4 million of Base Sepolia, through Canyon, Ecotone, Fjord, Granite, Holocene and Isthmus.

### Execution
- The Ethereum state tests pass, 58,542 of 58,542: Paris 1,564, Shanghai 1,745, Cancun 16,847, Prague 18,869, Osaka 19,517. So do those of the Amsterdam test release v21.0.3, 16,907 of 16,907. They pass four ways: interpreted and with every block of code compiled at its first visit, each on a portable build, which has the plain loop, and on a native one, which has the threaded loop.
- Speculative parallel execution (`--parallel N`) gives the same result as serial execution on 1,887 captured mainnet blocks (61,477 transactions) with 1 to 31 workers.
- There are two interpreter loops over the raw bytecode: a portable one, which is proved, and a threaded one for processors with AVX-512. They share the bodies of 93 opcodes, which are proved against the Yellow Paper's machine; the threaded loop's way from one opcode to the next is not proved ([PROOFS.md](PROOFS.md)). The threaded one shares its context with compiled code.
- Serial execution with prewarm is the flag default (`--parallel 0`).
- Runahead (`--runahead 1`, off by default): a copy of the machine runs on past a cold read and posts the reads it reaches.
- The JIT (`--jit N`) compiles hot contract code to x86-64. `./sidewinder run` turns it on at 16 visits; `tools/node/run.py` leaves it off unless asked. Loops without memory or host operations keep their values in registers.
- Base's built-in contracts (`native`) and the precompiles are our own code.

Details: [EVM.md](EVM.md), [SCHED.md](SCHED.md), [JIT.md](JIT.md).

### Building blocks
- The Engine API works as a sequencer (`forkchoiceUpdated` with attributes, `getPayload`) and as a validator (`newPayload`).
- In Engine API mode a restart goes on where the node stopped, with its history and older state. After a kill the node stands at its last save (one every `--persist-every` blocks, 512 unless given) and the consensus client sends the later blocks again.
- 887 mainnet blocks rebuild to the exact hash.
- In a simulated mainnet workload a base-reth-node validator accepted every block the sidewinder sequencer built, and so did a sidewinder validator. The harness adapter for that run is not in this repository.

Details: [BUILDER.md](BUILDER.md).

### Store and state root
- `coil` holds the state: one disk read for a cold lookup, an overlay over a read-only snapshot, a write-ahead log, and checkpoints that run in the background while commits continue.
- Filters answer reads of absent slots and absent accounts without touching the disk (`--sieve-mb`).
- A scrub thread re-reads stored pages and checks them against the trie.
- `rootd` keeps the state root incrementally, on several lanes. It matches a full recompute in randomized tests and the header's root at every block followed.
- The tops of the large tries are held in memory, down to cells of 1 to 16 accounts and 8 to 128 storage slots, also in a store synced from genesis. Where memory is short the largest tries keep coarser tops instead of stopping the node. A trie that grows gets its deeper top beside the old one, in steps of 2 ms per block at the tip, so the node no longer stops while a large trie is read from end to end. By the sizes of today's tops a machine with 32 GB has room for a sync of Base mainnet; no sync has reached the tip yet, on any machine. The tops are saved while blocks go on, about once a minute in a sync. Between whole saves, a journal records only changed parts of pages. At most 64 MiB of pages wait in memory to be written.
- Filter bodies are saved while the node runs. A clean shutdown saves their index and the information the next start uses to warm hot pages.

Details: [STORE.md](STORE.md).

### Networking
- Consensus layer (`clnet`): discv5, noise, yamux, gossipsub. Execution layer (`elnet`): discv4, RLPx, eth/68 and 69.
- Both run against Base mainnet and Base Sepolia.
- A light client of Ethereum's beacon chain (`beacon`, `lightclient`) follows Ethereum mainnet, Sepolia and Hoodi from a checkpoint and fetches blobs from the data columns of its peers, without a beacon node ([BEACON.md](BEACON.md)). The Ethereum node uses it to know which chain to follow.
- The network side of a full beacon node (`beaconnet`, `beaconwire`): gossip on every topic with size limits and held verdicts, all requests asked and answered within their limits, range sync from several peers.
- With `--consensus full` the Ethereum node is its own consensus client: it keeps the beacon state, imports every beacon block and chooses the head itself ([CONSENSUS_CLIENT.md](CONSENSUS_CLIENT.md)). New: it has synced Sepolia from nothing and followed it for hours, mainnet and Hoodi for two hours at a time. No validator duties.

Details: [NET.md](NET.md).

### Cryptography and codecs
- All of it is in this repository: keccak, sha256, ripemd160, blake2f, secp256k1, P-256, BN254, BLS12-381, KZG, modexp, x25519, AES-GCM, ChaCha20-Poly1305, RLP, SSZ, JSON, snappy, brotli, zstd, inflate, FastLZ.
- `secp256k1`, `sha256`, `keccak`, `modexp`, `u256`, `bn254` and `bls12_381` each have a portable version, which is the proved one, and a faster one for processors with ADX, SHA-NI or AVX-512. The two are tested against each other.
- `tools/pairings/generate.py` generates the native pairing arithmetic. [PROOFS.md](PROOFS.md) gives its bounds.
- The native BN254 code keeps bounded per-thread tables for bases and G2 points that repeat. Long runs of BLS G2 doublings pack one point across the eight lanes.

### Checks
- `tools/gate.sh [crates...]` runs the hygiene checks, the Rattle proofs and tests over `tools/rattle_green.txt`, the rustc build and tests of every crate (`tools/rustc_check.py`, which also type-checks every `tools/*/driver.rs`; `SW_TARGET_CPU` sets the processor of its release pass, `SW_RUSTC_PASSES=release` leaves the debug pass out), and `tools/fixtures/*.sh`.
- 112 of 120 crates are proved memory-safe, and 91 of them never to panic ([PROOFS.md](PROOFS.md), [UNPROVED.md](UNPROVED.md)).
- `tools/siege` runs a whole node against hostile peers, kills, failing system calls and full disks. The stride cases include a wrong deposit credit and restarts after kills and torn writes.
- 58 fuzz targets with no open findings. Twenty-five bugs planted on purpose are all found; six were missed until the inputs were improved ([FUZZING.md](FUZZING.md)).

## Does not work yet

### The node
- JSON-RPC answers state for a window of older blocks up to a budget (`--state-history-gb`), and `eth_getProof` for the head block, or with `--proof-history-gb` (off by default) for a window as well. Blocks, logs and receipts are kept on disk from the block the node was first started at with RPC on, up to a budget (`--rpc-history-gb`), after which the oldest go.
- Without `--checkpoint` or `--l1`, the node trusts the sequencer's signature and notices no reorg of L1. It goes back only if a signed block contradicts one of its own.
- A sync from genesis trusts a table of block hashes in this repository, one every 131,072 blocks, for which chain it is on. Every block is executed. An incorrect intermediate state root can go undetected in a stride if the final state and per-block receipt, gas and bloom checks agree.
- L1 derivation covers Holocene and later rules. With `--l1 URL` it needs an L1 execution node, which is trusted about which chain is canonical, and a beacon node that still has the blobs. With `--checkpoint` or `--with-l1` it needs neither.
- A workflow packs binaries when a version tag is pushed ([NODE.md](NODE.md), "Releases"); it has passed a dry run on GitHub and has not packed a release yet. The hosted CI job runs the rustc build and the unit tests only: no proofs, no state tests, no fuzzing.
- Linux on x86-64 only, developed on one machine with AVX-512 and NVMe. The portable paths are tested but not tuned.

### Ethereum
- No blocks before Prague. Peers that ask for them get an empty answer, and so do requests for single trie nodes.
- No validator has proposed a block of a public network with it yet.
- It has followed public networks for hours, not for weeks.

### Execution and building
- A whole block built from a full pool in one go is only 1.5 times faster with four workers than without. More workers do not help.
- The JIT keeps nothing between runs. Loops through memory operations still pass their values through the stack.
- The streaming state root is not wired into the executor's commit of each transaction.

### Store
- There is one writer.
- A checkpoint writes each changed page once, copy-on-write. Pages do not leave the pool before their checkpoint, so all pages changed between two checkpoints must fit it.

### Proofs and toolchain
- The node that runs is built by rustc. Rattle builds it as well (`bazel build //tools/node:node_driver`), unproved as a whole program and with portable code only, and the gate replays 200 mainnet blocks through a Rattle build of the same engine. Nobody has run the Rattle-built node for longer than its tests take.
- Eight crates are not proved. Of the functions, about one in seven has a contract that says what it returns; the others are proved safe only. [PROOFS.md](PROOFS.md) lists what the contracts cover and what is left.
- `toolchain/rattle-isa.patch` adds 19 AVX-512 instructions to Rattle's assembly model. Their agreement with the processor rests on differential tests: the refinement proof was not extended to them.
- No proved assembly kernel is in the tree. The fast paths are rustc-only.
- zstd decompression is not tuned.

## Next
1. Reads that depend on each other inside one transaction: wake waiters per key, warm during the state-root window, feed predicted values into speculation, prewarm at transaction intake for the builder.
2. Runahead: keep running after the awaited read lands, and predict an account's code hash so the copy can enter the call.
3. State root: feed each transaction's changes to `rootd` as it commits, and fold on a lane while execution continues.
4. Store: pages that leave the pool before their checkpoint.
5. JIT: loops through memory, counters kept between runs, compiling ahead of need.
6. Proofs: the exit plans in [UNPROVED.md](UNPROVED.md).
