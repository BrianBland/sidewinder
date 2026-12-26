# Measured

Measurements of our own code, with their method, moved out of the status page on 22 December 2026. They were taken between 18 and 22 December 2026, most of them under load from other work. Later changes have moved many of them: where a design document gives a newer figure, that one counts. Nothing here compares with another project.

## Reads during execution (2000 cold mainnet blocks, 4 GB pool)

- Execution took 41 s: main thread blocked on synchronous page reads 27.8 s (EVM 21.9, rootd 5.8), ~110 us/read at QD1; user CPU ~15 s.
- Execution misses: slots 85% (35% of all are absent-slot reads), accounts 15%, code 0.
- Warm tip (16 GB pool): ~47 misses/block.
- Probe-then-execute with zero guesses: break-even (diverges).

## Parallel execution and lookahead (docs/SCHED.md)

- Speculative parallel execution equals serial on 1887/1887 blocks, 61477/61477 txs at 1..31 workers; about 1.95x at 8 workers.
- Conflicts 99.9% contract state.
- Parallel (`--parallel N`, sched::Parked + follow::CoilSource, 1000 cold blocks): exec phase 9.1 ms/block vs 13.6 sequential; 0 fallbacks, roots match.
- Mean reads in flight 1.93.
- Oracle (`--miss-profile`, per-tx misses on the sequential path): ideal cross-tx QD = sum(misses)/sum(worst tx) = 2.38; worst tx holds 37% of a block's misses.
- Cross-tx parallelism is near its IO ceiling; remaining stall is intra-tx dependent read chains.
- Probe rounds (zero-guess pre-execution) diverge and lose.
- Catch-up lookahead (`--lookahead K`: K persistent warm threads run sched::execute_block over sched::Warm for blocks head+1..head+K, sharing Parked cells; waiting cells survive clear(); a warmer goes inert once head reaches its block): parallel phase 9.1 -> 7.3 (K=4) -> 6.3 (K=8) -> 6.0 ms/block (K=16), mean in flight ~3; exec total 12.4 ms/block vs ~20 sequential; rootd+commit now equal to exec (6.4 ms/block, 3.8 of it read stalls).
- Worker CPU: per-execution bytecode analysis ~38% (no shared analyzed-code cache yet).
- Handoff cost (replay 1887 blocks, 8 workers, in-memory always-ready source via `SW_REPLAY_SERVED=1`): direct execute_block 5.66 s; served through Parked 8.49 s with condvar handoff, 7.27 s with spin-then-park (workers spin on a per-shard fill generation, fills notify only counted sleepers, server spins on a post counter before sleeping).
- Remaining ~0.85 ms/block is the single serving thread; next step is a Sync resident-page read path in coil so workers read hits directly and only misses queue.
- Miss rounds (sched, `--patience N` < u32::MAX; `--patience-alternate 1` = even blocks on, odd off): main marks a cell deferred when the source returns Pending; a running worker that hits a deferred cell reads a placeholder instead of parking.
- At the end of such a run its writes are published as ESTIMATE entries under a unique speculative round, it waits for every key it wanted at once (Parked fills them in one IO burst), and reruns; after MISS_ROUNDS=4 the next run blocks.
- Converts intra-tx dependent misses into rounds of parallel IO. 700 mainnet blocks: exec 7.6-8.0 s -> 6.1-6.4 s, aborts -30%, fallbacks 0.
- H lines: rounds, io_max (slowest page read), rq_main/rq_all (run-queue delay, from schedstat).
- Builder: a whole block from a full pool in one go takes 7.5 ms with four workers, 10.5 ms without (docs/SCHED.md).

## Runahead (docs/EVM.md, docs/SCHED.md)

- Runahead (sched + evm, `--runahead 1`; `--runahead-alternate 1` = even blocks; off by default): a copy of the machine runs on past a cold read and posts the reads it reaches (EVM.md, SCHED.md).
- Replaces miss rounds while on. 300 mainnet blocks, per-block medians of 6 interleaved runs, blocks with 100+ misses: exec p50 8.0 -> 5.0 ms, p90 23.5 -> 15.9, p99 76 -> 32 (miss rounds: 6.3 / 24.0 / 45); longest tx run 1.8x shorter in total.
- About 88% of posted reads are used.
- What is left in the longest txs: a third of their time is not read stalls; of the stalled time, about a third waits on reads already posted, a third follows a skipped call (account or code not loaded, or unknown address), 15% is reads the copy did not reach before the blocked read landed.
- With contract code read asynchronously too (STORE.md, `poke_code`), 300 cold blocks, medians of 4 runs: exec p50 7.7 -> 3.6 ms, p90 23.7 -> 9.5, p99 82 -> 22.5 against neither; 2.6x in total, longest tx 3.0x (runahead alone 1.7x, async code alone 1.15x).
- Next: keep running after the read lands; predict an account's code hash so the copy can enter the call.
- H lines: ra, ra_runs, ra_posted, ra_used, ra_cold, ra_cold_used, ra_work, pt, lwait and lstops = how long and how often that longest attempt waited for a read; pre, spec, keep, seal = the parallel path's phases (serial prefix, speculation, committing speculations, block end) (`--block-lines 1` prints them in replay).
- Replay check: `SW_REPLAY_AHEAD=1` (random read delays).
- EEST check: `tools/eest/run.py --haze N` starts a copy at every cold read and hides the awaited value and a seeded quarter of the others.

## State root (`rootd`)

- rootd matches a full recompute in randomized tests; synthetic 4M accounts 10-25 ms/block, keccak-bound.
- Not mainnet-benchmarked.
- `apply` prefetches every dirty storage/account prefix range, plus exec-read hints (coil Store::record_touches -> RootState::hint prefetches the frontier slots exec touched, during exec). `record_touches` knows only reads that reached the store. What a transaction writes is announced separately as soon as a worker or the main thread has executed it, and so is what the block writes before its first transaction, because the old value may have come from the value cache while the pages around it are not in memory. Ranges whose leaves are in memory are skipped, by the hints as well.
- A prefix range read from the store is hashed in a strip (`rootd::strip`): the leaves of all ranges of a lane lie in flat arrays, every leaf node is written with its path and value ending and starting at a fixed column of its row, padded in place, and all leaves, then all branches of each depth, are hashed in batches of eight. 131 -> 73 ns per leaf on one core (`rootd` against the per-leaf cells, 89 leaves per range). Reading a storage leaf out of a resident page: 31 -> 17 ns.
- A range is kept in memory from the second time it is read (`Seen`, a table of 65,536 marks). In a sync from genesis most ranges are read once.
- Lanes on a persistent pool (rootdN threads): storage tries and first-nibble account subtrees fold and propagate in parallel. The owner only groups the changed keys by cell. A lane looks its cells up itself, first in the memo of leaves (`memo::Shelf`, shards behind locks, shared by all lanes), then through a borrowed store view (`StoreRead`), and puts the new leaves back. If a page is not in memory the lane gives the task back; the owner starts the reads for every missing page together, waits, and runs those tasks again. The owner joins the tops and applies the writes.
- Reading ahead of the lanes follows a bucket into the pages behind it when it is full (`StoreRead::range_gaps`), at most 512 cells at a time, and a task whose pages still are not all there is run again up to three times. Until December 2026 only the first page was asked for. A stride touches more than 100,000 cells, so nearly every large contract met one such page and fell back to one thread that read and hashed alone: nine cells in ten of a sync from genesis, two thirds of its time. A lane hashes 16,384 leaves at a time, and the memo keeps its budget inside a stride too, not only after the root.
- An account whose storage did not change does not wait for a storage root. Such cells are hashed beside the storage tries (`lanes::run_early`); a top-nibble subtree with none but such cells is finished there. The rest follows in a second, small run.
- 500 accounts and 1,100 slots in memory, caches emptied before each block, 8 lanes: 0.62 ms when the owner looked cells up and accounts came after storage, 0.42 to 0.46 ms now; with warm caches 0.28 and 0.23 ms. More than 8 lanes bring nothing.
- Root-only replay bench (rootd_driver replay over captured changesets): apply p50 2.05 ms serial -> 0.68 ms (8 lanes + hints + account lanes), p99 ~2.8 ms.
- Live tip: root p50 0.90 / p99 5.5 ms.
- Skewed-trie splitting done: a hot storage trie is cut at top-nibble group boundaries across lanes and joined.
- Streaming root (rootd::stream): `RootState::feed` takes each committed tx's changes during exec, hints their paths and (with `Config::stream_fold`) folds only cells holding dirty keys; `apply` on an open stream finishes with a digest check against the block changeset (reconcile on mismatch), `abandon` returns to the prior root; trie counts stay exact across folds.
- Bottom cells hash incrementally (per-leaf cached leaf node and owned subtree, keyed by hang depth), with leaf/branch jobs and the frontier climb batched by level across all tries of a pack.
- Bench (16 blocks per shape, rootd_driver bench, keccak counted in the timed window): spread apply cold 20.9 -> 11.6 ms p50, resident 14.6 -> 6.2 ms, keccak per changed slot 42 -> 26 cold, 31 -> 9.4 resident; deep resident 12.7 -> 7.2 ms.
- Split into 64 feeds, last feed -> root: spread resident p50 0.34-0.40 ms (p99 0.42-2.2 ms across runs), deep resident p99 0.29-0.60 ms, accounts resident p99 0.15 ms; cold 0.6-1.3 ms p99 with 15-62 page reads, except a deep run with 4-5 ms p90/p99 blocks.
- Replay (700 blocks, 8 lanes + hints): apply p50 0.73 -> 0.50 ms, p99 2.29 -> 1.75 ms; with 8 feeds per block the residual is p50 0.18 ms, p99 0.66 ms.
- Next: wire feed into the executor's per-tx commit path (no hook today); fold on a lane concurrently with exec (needs a store view usable during exec); per-fold fixed cost (about 0.25 ms resident, half of it the account trie) bounds how fine feeds can be.
- 8-way AVX-512 keccak is in (rustc build). Its rounds are generated (`tools/keccak/wide.py`): all 25 lanes stay in registers, 115 instructions per round for eight states, 21 ns per state. The gate checks the file against the generator; bucket refresh rehashes ~5k storage leaves/block (storage_leaves=32).

## Store (`coil`, docs/STORE.md)

- Density is 2-3x over the design target; synchronous segment doubling; no-steal checkpoints bounded by pool; single writer.
- The checkpoint start fsyncs (log, code) run on the writer thread before the page writes; the writes are spread over the time to the next checkpoint (STORE.md).
- Checkpoints are copy-on-write: each changed page is written once, to a free slot, and the last two checkpoints stay on disk (STORE.md, Checkpoints).
- Checkpoints run in the background by default (`Config.checkpoint_background`; driver `--sync-checkpoints` restores the old path): the main thread freezes the dirty frames and snapshots meta (free list + pending at snapshot); a thread seals each page and writes it once from its frame, then the record, over its own io_uring while commits continue. A commit that changes a frozen page before its write copies that frame aside.
- Frames re-dirtied in the window stay dirty (per-frame epoch); only pending frees older than the snapshot are released.
- Backpressure joins at min(2x dirty threshold, pool/2).
- A 65K-page checkpoint went from 1.75 s of commit stall to ~0 (2000 cold blocks: wall 22.6 -> 20.5 s).
- Sieve (crates/coil/src/sieve.rs): split-block Bloom filters (12 bits/key, 8 salted lanes in a 256-bit block, indexed straight from the keccak key bytes), one per contract with slots in an extent and one over all accounts (`sieve::ACCOUNTS`), answer reads of absent slots and accounts with no IO. Candidates = contracts with the most slot reads needing IO; every insert feeds live and in-progress filters; any locator leaving EXTENT drops the filter.
- A filter is made in one of two ways. When an extent (or the account segment) is laid out again because it grew, the walk over its entries fills the filter too (`Store::relay`, `maintain`), at no extra IO: this is what carries a sync from genesis. Otherwise `Store::sieve_step` scans it between blocks, `--sieve-step` pages a block or four pages per recent miss, whichever is more, 256 at most; `Pool::read_run` reads unbroken runs, lays resident frames over them and inserts nothing into the pool. An extent that moves restarts the scan.
- During backfill a background job scans many contracts at once instead (`Store::sieve_backfill`, STORE.md). Building one filter at a time could not keep up with a sync from genesis: on Base Sepolia at block 28 million, most reads that waited for the disk were for slots that do not exist. With whole scans they fell from 11.4 to 1.6 million over 122,000 blocks, and the sync went from 1.96 to 2.87 Ggas/s.
- Outgrown filters: of each 4,096 slots new to a contract, those the filter already claims to hold are counted. At one in sixteen the filter is built again beside the old one. Works without counting deletions, and after a restart.
- Cold miss mix (2000 blocks): zero slots 36% of keys needing IO; top contracts' extents are multi-GB, so filters complete at the tip, not in catch-up benches.
- Driver: --sieve-mb, --sieve-step, --sieve-toggle-s (A/B of answering, G-line tag sv).
- Live A/B: once filters are built, misses 48 -> 15 per block, zero-slot misses 18 -> 3, exec 7-8.5 -> 5.3-5.5 ms; always on now.
- Restart state (done): clean shutdown runs a final checkpoint, then writes `<overlay>.sieve` (all sieve filters, 8 lanes, per-filter wide_sum, header last).
- Both are consumed on load; the sieve image is restored only when the post-replay store lsn and head hash equal the saved ones, so a crash or rewind can never reuse filters that miss later inserts.
- Warm manifest `<persist>.warm` (<= 256K resident pages) prefetches the hot set while rootd loads.

## Sync from genesis

- 24 December 2026: 20,480 blocks of Base mainnet of April 2024 (from 12,965,106), fetched from public peers, 1.3 million transactions, 210 Ggas, every receipts root checked and a state root every 512 blocks or so: 8 to 10 Ggas/s with the waits for peers, 46,000 to 57,000 transactions per second. Execution alone runs at 13 to 15 Ggas/s. State on one NVMe drive, 7 workers, 15 GB of memory.
- The same blocks with the code of 23 December, noon: 2.4 Ggas/s. What changed is in SCHED.md and NODE.md (strides): blocks of a window share one commit and one state root, transactions of several blocks run side by side, and the root of one window is hashed beside the next.

- 24 December 2026, blocks 18.34 to 18.69 million (August 2024, more state than memory), nothing else of ours running, runs of 25,000 blocks: 10.0 Ggas/s of execution without outriders (four runs, 9.6 to 10.2), 10.7 with four or eight of them (five runs, 10.1 to 11.2). 92% of the transactions wait for no read; calls of two ERC-4337 entry points make up almost half of the reads that are waited for.

## Following the tip

- 24 December 2026, an hour live, builds and a sync from genesis beside it: 18,013 blocks, from received to committed p50 4 ms, p90 14 ms, p99 52 ms. On 20 December it had been p50 16 ms, p90 61 ms.
- 25 December 2026, fifteen minutes live with the machine to itself: 4,400 blocks, from received to committed p50 3 ms, p90 5 ms, p99 11 ms, max 51 ms. Execution p50 1.5 ms and p99 8.3 ms, state root 0.45 and 1.9, commit 0.15 and 0.9. The slowest blocks hold one transaction that makes ten swaps in a row and waits for the disk about 225 times.
- Tip A/B harness: `--parallel-toggle-s` (G tag pw) alternates parallel and sequential execution; H tag ck marks blocks overlapping a background checkpoint.
- Start of a node with a page pool of 1 GB on a machine that has been up for days and has no free block of 2 MiB left, eight starts each in turn: 1.7 to 5.7 s when the arenas ask for large pages in any case, 0.4 to 1.3 s when they ask only where the kernel can make them (NODE.md). The blocks after it take the same time.

## Transaction pool (docs/BUILDER.md, `tools/poolbench`)

- 26 December 2026, the pool alone, no execution. 200,000 transactions wait from 50,000 senders: the plan and the picks of a first block of 300 take 48 us, the picks for 10 new arrivals at a reseal 0.5 us, the pool's part of importing a block of 310 with 900 changed accounts 27 us. Admission takes 0.35 us for a new sender and 0.28 us for a known one; when the pool is full and one must leave first it takes 1.6 us, most of it the cache misses on the sender that leaves. Memory: 691 bytes a transaction beside its own bytes.
- What waits does not set the cost. 5,000 picks from senders with eight transactions each: 76 ns a pick with 10,000 waiting, 123 with 50,000, 93 with 100,000, 73 with 200,000. With one transaction a sender every pick meets another sender: 450 to 790 ns. A pool in which nothing can pay the base fee answers in 0.1 us at every size.
- A block that is nearly full: 99 in 100 heads need more gas than is left, and the 302 that fit are found in 17 us with 200,000 waiting (100 in 5 us with 10,000). The same when the large ones need only a little more than is left. When nothing fits the answer takes 0.1 us.
- What still grows with what waits: a head that the builder picks and then sets aside for this block costs 0.8 us, so a pool in which every head turns out that way costs 164 ms for 200,000 heads. The pool keeps out what it can foresee (nonce, balance, fee, room); this is the rest.
- 26 December 2026, a sequencer on a mainnet store (`tools/engine/deadline.py`): 100 slots of 200 ms, the transactions of the mainnet blocks arriving through each slot, other work running beside it, four runs in turn without and with 200,000 more transactions waiting under the base fee. getPayload p50 0.72 and 0.79 ms without them, 0.68 and 0.72 ms with them (p99 3.1 and 3.9, 2.3 and 2.5). forkchoiceUpdated p50 0.87 and 1.07 ms without, 0.81 and 0.73 ms with. newPayload of the block just built p50 0.68 and 0.80 ms without, 0.49 and 0.53 ms with. The same 120 blocks imported again from a file: newPayload p50 20.5 ms without, 19.9 ms with. The differences between runs of one kind are larger than those between the kinds.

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
