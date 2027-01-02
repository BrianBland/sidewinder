# Measured

Measurements of our own code, with their method, moved out of the status page on 22 December 2026. They were taken between 18 and 22 December 2026, most of them under load from other work. Later changes have moved many of them: where a design document gives a newer figure, that one counts. Nothing here compares with another project.

## Reads during execution (2000 cold mainnet blocks, 4 GB pool)

- Execution took 41 s: main thread blocked on synchronous page reads 27.8 s (EVM 21.9, rootd 5.8), ~110 us/read at QD1; user CPU ~15 s.
- Execution misses: slots 85% (35% of all are absent-slot reads), accounts 15%, code 0.
- Warm tip (16 GB pool): ~47 misses/block.
- Probe-then-execute with zero guesses: break-even (diverges).

## Parallel execution (docs/SCHED.md)

- Speculative parallel execution equals serial on 1887/1887 blocks, 61477/61477 txs at 1..31 workers; about 1.95x at 8 workers.
- Conflicts 99.9% contract state.
- Parallel (`--parallel N`, sched::Parked + follow::CoilSource, 1000 cold blocks): exec phase 9.1 ms/block vs 13.6 sequential; 0 fallbacks, roots match.
- Mean reads in flight 1.93.
- Cross-tx parallelism is near its IO ceiling; remaining stall is intra-tx dependent read chains.
- Worker CPU: per-execution bytecode analysis ~38% (no shared analyzed-code cache yet).
- Handoff cost (replay 1887 blocks, 8 workers, in-memory always-ready source via `SW_REPLAY_SERVED=1`): direct execute_block 5.66 s; served through Parked 8.49 s with condvar handoff, 7.27 s with spin-then-park (workers spin on a per-shard fill generation, fills notify only counted sleepers, server spins on a post counter before sleeping).
- Remaining ~0.85 ms/block is the single serving thread; next step is a Sync resident-page read path in coil so workers read hits directly and only misses queue.
- Builder: a whole block from a full pool in one go takes 7.5 ms with four workers, 10.5 ms without (docs/SCHED.md).

## State root (`rootd`)

- rootd matches a full recompute in randomized tests; synthetic 4M accounts 10-25 ms/block, keccak-bound.
- Not mainnet-benchmarked.
- `apply` prefetches every dirty storage/account prefix range. Ranges whose leaves are in memory are skipped.
- A prefix range read from the store is hashed in a strip (`rootd::strip`): the leaves of all ranges of a lane lie in flat arrays, every leaf node is written with its path and value ending and starting at a fixed column of its row, padded in place, and all leaves, then all branches of each depth, are hashed in batches of eight. 131 -> 73 ns per leaf on one core (`rootd` against the per-leaf cells, 89 leaves per range). Reading a storage leaf out of a resident page: 31 -> 17 ns.
- The lowest level of the trie held in memory has cells of 16 to 256 leaves. For a cell that a block changed, `rootd::fans` keeps the nodes of its sixteen children and their leaf counts, 592 bytes. The next change in that cell reads and hashes only the sixteenth it falls into, one to four leaves, and then the cell's own node. Until January 2027 the cell's leaves themselves were kept, 3 to 9 KB a cell, and laid out again for every change. On 3,000 mainnet blocks the state root takes 0.36 ms instead of 0.55 (median), and its threads work 37 % less.
- Lanes on a persistent pool (rootdN threads): storage tries and first-nibble account subtrees fold and propagate in parallel. The owner only groups the changed keys by cell. A lane looks its cells up itself: the children's nodes in `rootd::fans` (4,096 shelves, each behind a lock, shared by all lanes), the leaves through a borrowed store view (`StoreRead`). If a page is not in memory the lane gives the task back; the owner starts the reads for every missing page together, waits, and runs those tasks again. Each lane writes the levels of its own subtree into the arena; the owner joins them at the top.
- Reading ahead of the lanes asks for all pages of a range (`StoreRead::range_gaps`), at most 512 cells at a time, and a task whose pages still are not all there is run again up to three times. Until December 2026 only the first page was asked for. A stride touches more than 100,000 cells, so nearly every large contract met one such page and fell back to one thread that read and hashed alone: nine cells in ten of a sync from genesis, two thirds of its time. A lane hashes 16,384 leaves at a time.
- An account whose storage did not change does not wait for a storage root. Such cells are hashed beside the storage tries (`lanes::run_early`); a top-nibble subtree with none but such cells is finished there. The rest follows in a second, small run.
- 500 accounts and 1,100 slots in memory, caches emptied before each block, 8 lanes: 0.62 ms when the owner looked cells up and accounts came after storage, 0.42 to 0.46 ms now; with warm caches 0.28 and 0.23 ms. More than 8 lanes bring nothing.
- Live tip: root p50 0.90 / p99 5.5 ms.
- Skewed-trie splitting done: a hot storage trie is cut at top-nibble group boundaries across lanes and joined.
- Leaves, branches and the way up to the root are hashed level by level across all tries of a pack, up to 64 nodes at a time. Before a lane reads a pack it asks the processor for the memory of all its cells and of the nodes above them.
- 8-way AVX-512 keccak is in (rustc build). Its rounds are generated (`tools/keccak/wide.py`): all 25 lanes stay in registers, 115 instructions per round for eight states, 21 ns per state. The gate checks the file against the generator; bucket refresh rehashes ~5k storage leaves/block (storage_leaves=32).

## Store (`coil`, docs/STORE.md)

- No-steal checkpoints bounded by pool; single writer.
- The checkpoint start fsyncs (log, code) run on the writer thread before the page writes; the writes are spread over the time to the next checkpoint (STORE.md).
- Checkpoints are copy-on-write: each changed page is written once, to a free slot, and the last two checkpoints stay on disk (STORE.md, Checkpoints).
- Checkpoints run in the background: the main thread freezes the dirty frames and snapshots meta (free list + pending at snapshot); a thread copies and seals each page and writes it once, then the record, over its own io_uring while commits continue. A commit that changes a frozen page before its write copies that frame aside.
- Frames re-dirtied in the window stay dirty (per-frame epoch); only pending frees older than the snapshot are released.
- Backpressure joins at min(2x dirty threshold, pool/2).
- A 65K-page checkpoint went from 1.75 s of commit stall to ~0 (2000 cold blocks: wall 22.6 -> 20.5 s).
- Cold miss mix (2000 blocks): zero slots 36% of keys needing IO.
- Base mainnet at block 78.35 million (January 2027): 738 million accounts and 8.78 billion slots take 415 GB of pages, 43.6 bytes an entry with everything around it, 10 GB of filters and 14 GB of code. The layout before, in which the place of a page followed from arithmetic, took 621 GB of pages.
- The two layouts on equal stores with empty value caches, 5,500 blocks of mainnet in both orders, one block at a time, the first 1,000 left out: execution takes as long (2.24 against 2.11 ms and 2.07 against 2.30 ms in the mean, by hundreds of blocks 0.98 and 1.00), so does the state root, and a block reads 5 % fewer pages.
- Filters, the same way, with a pool of 1.8 GB for 104 million pages: execution takes 4 to 9 % less in the median of hundreds of blocks (1.76 to 1.59 ms and 1.61 to 1.51 ms in the median block), but not in the mean (2.61 to 2.45 and 2.32 to 2.41 ms), and the state root 5 to 7 % more. Of 15 cold reads of absent slots in a block 9 stay, because the filter itself is seldom in memory with so small a pool and is then read beside the page. Filters are worth their place when they stay in memory: 10 GB for this state.
- Filters that stay in memory, all loaded at the start, against the same program without them, both with 36 GB for all caches, three pairs of 2,600 blocks in both orders: whole blocks (execution and state root) 1.30, 1.12 and 1.14 times faster by hundreds of blocks, execution 1.60 to 1.19, 1.28 to 1.09 and 1.23 to 1.03 ms in the median block. Reads that have to be waited for fall from 16 to 19 a block to 8 to 10, all pages read from 71 to 93 to 45 to 56.
- State root of the same blocks: 0.55 to 0.36 ms in the median block (mean 0.76 to 0.49) since a cell of the lowest trie level keeps the nodes of its sixteen children instead of its leaves; 1.5 times faster by hundreds of blocks.

## Sync from genesis

- 24 December 2026: 20,480 blocks of Base mainnet of April 2024 (from 12,965,106), fetched from public peers, 1.3 million transactions, 210 Ggas, every receipts root checked and a state root every 512 blocks or so: 8 to 10 Ggas/s with the waits for peers, 46,000 to 57,000 transactions per second. Execution alone runs at 13 to 15 Ggas/s. State on one NVMe drive, 7 workers, 15 GB of memory.
- The same blocks with the code of 23 December, noon: 2.4 Ggas/s. What changed is in SCHED.md and NODE.md (strides): the blocks of a stride share one commit and one state root, and transactions of several blocks run side by side.


## Following the tip

- 24 December 2026, an hour live, builds and a sync from genesis beside it: 18,013 blocks, from received to committed p50 4 ms, p90 14 ms, p99 52 ms. On 20 December it had been p50 16 ms, p90 61 ms.
- 25 December 2026, fifteen minutes live with the machine to itself: 4,400 blocks, from received to committed p50 3 ms, p90 5 ms, p99 11 ms, max 51 ms. Execution p50 1.5 ms and p99 8.3 ms, state root 0.45 and 1.9, commit 0.15 and 0.9. The slowest blocks hold one transaction that makes ten swaps in a row and waits for the disk about 225 times.
- Correction, 2 January 2027: the received-to-committed times of 24 and 25 December start when the node reads the message, not when it arrives. The main loop slept for up to 5 ms at a time on the sockets of the block network alone, so a new block lay unread for another 2.5 ms on average. No figure of ours showed it, because the clock started too late. Now one wait covers every socket.
- 1 January 2027, the same 10,000 blocks of Base mainnet on two equal stores, one block at a time, each version once first and once second: reading the page of slot k + 1 along with the page of a cold slot k takes the waits for cold slots from 24.3 to 20.8 a block and execution from 2.42 to 2.11 ms. 73 % of the cold slots hold nothing.
- The same day, again two equal stores and both orders, 8,000 blocks each, the first 2,000 left out: workers that have nothing left to run go ahead of the transactions that still wait for the drive (SCHED.md). Running ahead first, which is the harder place because the second version finds the drive warmer: execution in the mean 1.98 against 2.67 ms, p50 1.55 against 1.65, p99 8.1 against 17.5, p99.9 22.5 against 59.5. Running ahead second: mean 2.18 against 5.17, p99 9.9 against 38.4. It costs 1.2 to 1.8 ms of otherwise idle worker time a block.
- The same day, 60,000 blocks with a count of how long each page stays unused: a block uses 163 pages that are not in the value cache, and reads 46 of them from the drive with a pool of 1.6 GB, 37 with 3.5 GB and 33 with 4.8 GB. Every doubling saves about a fifth.
- Blocks without a pause between them, 290 to 315 a second (real time is 5), a checkpoint of 57,000 pages every 1,024 blocks: from the end of one execution to the start of the next p50 0.8 ms, p99 4.0, longest 16.
- Start of a node with a page pool of 1 GB on a machine that has been up for days and has no free block of 2 MiB left, eight starts each in turn: 1.7 to 5.7 s when the arenas ask for large pages in any case, 0.4 to 1.3 s when they ask only where the kernel can make them (NODE.md). The blocks after it take the same time.
- 2 January 2027, 1,286 blocks at the tip of Base mainnet, from the first byte of the gossip message, on a machine that runs a second node and other programs: execution starts after 184 µs in the median (about 400 before the gossip network had its own thread). The block is stored, its state root checked, after 2.0 ms in the median, 3.8 at p90 and 7.7 at p99.
- 2 January 2027, 2,941 blocks at the tip, the threads of a block alternately on one cache and anywhere, in turns of 32 blocks: on one cache execution takes 12.6 % less (± 1.2) and the time from the first byte to the stored block 8.5 % less (± 1.0). AMD Ryzen AI MAX+ 395, 16 cores, two caches of 32 MB.
- 2 January 2027, 3,000 blocks of Base mainnet on two equal stores, each version once first and once second, as factors of whole blocks: pages of the state root asked for at the first write of a slot, 1.16 and 1.17; looked up once a block through a ring that the kernel polls, 1.05 and 1.13; a pass ahead from the first wait for the store instead of the sixth, 1.14 and 1.11.

## EVM

- Block-analysed interpreter: instr/gas 8.26 -> 5.55 (Rattle O3).
- KECCAK256 cache (evm kcache): global seqlocked table (64K entries, two places per key, atomics) for 32- and 64-byte inputs (mapping and array slot keys); window bench +10% single-thread with one rep.
- Dynamic op mix of the window (docs/JIT.md): 130.7M ops for 2.34 Ggas (~4 ns/op); top pairs PUSH2 JUMPI 4.9%, PUSH1 PUSH1 2.9%, PUSH2 JUMP 2.4%, POP POP 2.1%, ISZERO PUSH2 1.8%, PUSH1 SHL 1.7%; top triples ISZERO PUSH2 JUMPI 1.8%, PUSH1 PUSH1 SHL 1.3%, EQ PUSH2 JUMPI 1.1%, PUSH1 SHL SUB 1.0%.

## Against base-reth-node

The README has the table and its conditions. In detail, medians of the runs' medians in ms, 23 December 2026, each run's first two blocks left out, runs by turns with nothing else of ours running but a live node:

| Load | Call | sidewinder | base-reth-node |
|---|---|---:|---:|
| 10 blocks of 100 contract calls, 51 million gas | `engine_newPayload` | 4.03 (3.87-4.36) | 17.61 (15.63-18.98) |
| | `engine_getPayload` | 1.18 (0.98-1.32) | 1.70 (1.56-1.80) |
| | sending the transactions | 1.21 (1.06-1.36) | 6.67 (6.38-7.86) |
| 20 blocks of 19,043 plain transfers, 400 million gas | `engine_newPayload` | 20.92 (20.12-22.29) | 97.71 (93.25-101.94) |
| | `engine_getPayload` | 18.58 (17.72-18.71) | 26.72 (26.09-29.93) |
| | sending the transactions | 45.2 (45.0-46.5) | 279.4 (276.8-287.6) |

- sidewinder: `9f9df28`, built by rustc for the processor at hand, `--pool-gb 1 --arena-gb 8 --parallel 8 --jit 16 --jit-mb 512`. Five and three runs.
- base-reth-node: `9b2ddd64`, eleven and nine runs over four setups: the image that Base's Dockerfile makes and a `maxperf` build, each with the benchmark's settings and without `--engine.state-provider-metrics`, a flag of the benchmark that costs reth a little. No setup stood out: 16.3-19.0 and 97.2-100.0 ms with the flag, 15.6-17.9 and 93.3-101.9 ms without it.
- All runs were in the kernel's idle scheduling class, so that they could not disturb the live node, with 16 GB of memory at most.

## Toolchain

- The toolchain is Rattle at 3237c149 with toolchain/rattle-isa.patch: 19 zmm mnemonics in the asm model (vprol*/vpror*, vpshld*/vpshrd*, vpmadd52l/huq, vpmultishiftqb), validated byte-exact vs GNU as and 11,400 differential cases vs the CPU. Gaps: refinement proof not extended for them (agreement rests on differential tests); processor string has no IFMA feature, so IFMA kernels would need a check at run time; still missing ADX/SHA-NI/VAES/CLMUL/GFNI/masked forms; backend emits no zmm for Simd.
