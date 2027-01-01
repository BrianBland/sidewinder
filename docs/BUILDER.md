# BUILDER

Machine-oriented spec. Target: payload attributes -> sealed block (all roots) in the smallest wall time, at maximal fee revenue per slot.

## Slot model (Denim)
- 200 ms native blocks; header timestamp = whole second; tx[0] L1 info deposit, tx[1] BaseTime deposit (millis), then user deposits, then pool txs.
- Sequencer requests the payload ~150 ms into the slot (seal offset). Lateness is not compensated: the build window is what remains. One-shot build: finalize once, no fee-improvement rebuilds.
- Mandatory txs (deposits, attributes txs) are not throttled. Pool txs stop at gas limit, DA-footprint limit (Jovian scalar), uncompressed size cap, or finalize signal.
- Reference pipeline (base/base `crates/builder`): state over execution cache -> pre-exec system calls (4788, 2935) -> sequencer txs -> best-tx loop (rejection cache, validity predicates, coinbase-tip affordability, metering, limits, execute+commit) -> state root (streamed per-tx state updates into a sparse-trie task) -> seal -> payload-ready hint.

## Sidewinder pipeline
```
attrs ──► [pre]  system calls + deposits (serial, deterministic)
pool  ──► [plan] candidate order: tip/gas desc, nonce chains, conflict classes (to, selector) -> lanes
          [warm] prefetch every candidate's sender, to, access list, predicted slots (io_uring batch) into hot cache
          [exec] speculative lanes on N cores over MV memory; commit in plan order; value-based validation (Journal read set)
          [root] per-commit dirty keys streamed to hash thread: coil frontier arena + sparse trie, level batches through keccak x8
          [seal] header, transactions and receipts roots (leaves hashed since inclusion), bloom, block hash
```
- Invariants: commit order == plan order; a lane result is valid iff every (key, value) in its read set equals committed state at its commit point; an invalid one waits and is speculated again.
- Candidate scan must be O(candidates) with no allocation per rejected candidate; what can never run leaves the pool.
- Nonce chains: a sender's txs form a chain; only the head is schedulable; on head failure drop the chain tail.
- Conflict prediction: per (to, selector) histogram of written keys from recent blocks; candidates sharing a hot key go to the same lane in plan order.
- Root work overlaps exec: hash thread consumes dirty keys from committed txs; at seal only the last tx's paths remain.


## Speculation (implemented)
`builder::Cursor` carries one block. `derive` runs the transactions that must go in and seals: this is a payload without the pool, and a block derived from L1. `build` runs them too and then picks from the `txpool::Pool`; `extend` goes on picking from there on an earlier `Block`. Picking first makes the plan, hands it as a `Proposal` to the caller's closure (`follow::Staff::guess` runs it on the crew) and gets a speculation or nothing back for each transaction. Only a speculation whose reads still hold goes into the block. Everything else waits for the next `extend`; the builder itself never runs a pool transaction. Details and numbers: docs/SCHED.md.

## Engine API mode (`--engine-listen [ADDR:]PORT`)
The driver serves the OP engine API with JWT auth, over coil + rootd, instead of following peers. The options are in [NODE.md](NODE.md). The first start begins at genesis, or at the block of the snapshot, whose header `./sidewinder import` has left beside it; the node checks its hash, height and state root. Later starts go on from the persisted head. Its header is kept in `PREFIX.head`, written beside each save, and a start unwinds the store's log to that block, so after a kill the consensus client sends only the blocks since the last save. A clean stop saves the head itself.
- `engine_forkchoiceUpdatedV3` with attributes builds at once (sequencer txs from attributes, `noTxPool`, gas limit, EIP-1559 params, min base fee), seals with rootd and stores the payload under the spec payload id. The sealed rootd state stays applied; a later build, a foreign payload or shutdown reverts it first. Head mismatch: SYNCING.
- `engine_getPayloadV4` returns the stored envelope (block value = priority fees).
- `engine_newPayloadV4` is read once: the front writes each transaction's hex straight into the SSZ payload, and `executor::Roll` holds that payload with the place of every transaction. Helper threads work through the roll in slices while the engine is already busy with the block: first the leaf hashes of the transactions trie, then sender, hash and FastLZ size of each transaction. Plain transfers at the end of the block are parsed there too, and because each of them uses exactly 21,000 gas, their receipts are known from the header's `gasUsed` before they run: a helper hashes the leaf of the receipts trie as well, and the engine takes it only if the transfer succeeded with that cumulative gas. The engine takes each result when it needs it, does an unclaimed slice itself and waits only for a slice in the making; the import line's `recover` is that waiting time. Execution, storage and history all read the one copy of the transactions that arrived (`types::Bundle`).
- `engine_newPayloadV4` checks the block hash and moves the head to the child. If the hash is that of the newest seal this engine published, rootd already stands on its root: the engine moves the head and answers, then commits the state (the build's cumulative diff plus the storage roots kept from each seal, `follow::adopt_storage_roots`) and does its bookkeeping before it takes the next call. If that commit fails the node exits. Any other payload executes through the follower path (`coil_check`: execution, state root, withdrawals root) and is answered as soon as its roots match; it goes into the store afterwards (`coil_store`). The next call finds the block stored. A payload whose parent is a known block other than the head is kept as a side block (ACCEPTED); unknown parent: SYNCING. Failure: INVALID with the parent as latest valid hash.
- Threads: a front thread owns the listening socket, HTTP and JSON (`crates/front`, polled by the server in `crates/http`); the engine thread keeps the store, rootd, the crew and all block state. They exchange jobs and answers over two wait-free single-producer queues with eventfd wakeups. `eth_sendRawTransaction` is read by the front: decoded, deduplicated by hash, sender-recovered and checked against every rule that needs no state there (batches of more than 4 on helper threads), then queued to the engine in arrival order. A transaction that fails there is answered at once; the others are answered when the pool has decided (see "The pool"). Everything forwarded is one FIFO behind those transactions, so a forkchoiceUpdated sent after a batch sees all of it, across clients too. If the engine stops or fails, forwarded calls get an error reply and getPayload gets the last good seal or an error; nothing waits forever.
- Reorgs: the engine keeps the canonical blocks above the finalized block, at most 64. forkchoiceUpdated to a canonical ancestor or to a side block walks back to the fork point, unwinds each block (`coil::Store::unwind_changes` returns the restored values of every key the block touched; rootd applies them and must land on the parent's state root), gives the unwound user txs back to the pool and moves the blocks to the side set, then executes the side chain forward. Unwound blocks can be re-adopted the same way. A finalized hash in the window drops every block up to it and the side blocks at or below its height; a safe or finalized hash that names a side block is rejected with -38002 (Invalid forkchoice state).
- `eth_sendRawTransaction` (also on the engine port) offers a transaction to the pool, which is the one `txpool::Pool` the Ethereum node uses too (see "The pool" below). What the pool has to know about it (`txpool::Vetted`: hash, sender, nonce, fees, limits, FastLZ size, the parsed call if it is a plain transfer, and its leaf hash for the transactions trie) and the hashed keys of its two accounts are worked out by the front's helpers and kept with it. A build therefore neither parses nor hashes a pool transaction again: a plain transfer goes straight to the short path of the executor, and the transactions root starts from ready leaves.
- Speculations carry a context stamp (`executor::ContextStamp`): fork, spec, L1 fee parameters, base fee, coinbase and gas limit always; number, timestamp, prevrandao and blob base fee only if the transaction read them (the journal marks BLOCKHASH/NUMBER, TIMESTAMP including native token deadlines, PREVRANDAO, BLOBBASEFEE). `BlockExecutor::commit` refuses a speculation whose stamp does not admit the block's context, so a speculation made for another context costs a re-execution, never a wrong block. The build line reports `planned`, `committed` and `stale`.
- Open payload: forkchoiceUpdated with attributes builds once and keeps the payload open; every arrival until the next import adds to it (`E reseal` in the log), and getPayload hands out the latest seal.
- Speculation is bounded: 3 ms from the crew's start, after which no new execution starts (`sched` deadline) and parked reads give up (`Parked::limit`); the abandoned reads stay posted and keep warming the page pool, and the next pass picks the transaction up again. A call queued for the engine (`front::Asked`) stops the pass at its next storage wait and skips the prefetch drain; what was speculated so far is kept.

### The pool

One structure, `txpool::Pool`, holds the waiting transactions of a Base sequencer, on the engine thread. It knows the rules, the limits and the order, and the builder picks from it directly (`builder::Source`); there is no second copy to fill before a build. The Ethereum node uses the same structure behind `poolservice::Door`.

- Order without a scan. Each sender offers one head: the first transaction of its run of consecutive nonces that its balance covers. A head lies in one of two heaps, by priority fee if its fee cap leaves room for all of it above the base fee, else by fee cap. The best head is the better of the two tops; a top that lies in the wrong heap for today's base fee is moved when it is seen. A new base fee is therefore one number, and a pick, an arrival, a replacement or a removal costs the logarithm of the number of senders. Ties go to the earlier arrival.
- A build is a session on that pool: `best`, then `take` (included), `pass` (not in this block: no room, over a data limit, cannot run now) or `defer` (covered mode: not executed yet). `rewind` ends the session and puts every head back. A plan for speculation is the same picks made and undone (`mark`, `rewind_to`).
- Room. The builder asks for the best head that still fits (`best_within`). Heads are kept in bins by the room they need: one bin for each power of two of the gas limit and of the compressed size, each bin a heap in the pool's order, and a short list of the bins by their best head. A bin whose every head fits answers with its best head; a bin of which nothing can fit is not looked at; only in a bin that the limit cuts through are heads looked at one by one, best first and at most 16 (`REACH`), and a bin that had none among them is not asked again in the same block until it changes. So a block that is nearly full costs a few bins, not a pass over everything that waits, and a change to the pool costs what it did without the bins. What this gives up: a head that fits but lies behind 16 better-paying heads of its own bin that do not fit waits for the next block. The data limits of the batcher and the DA footprint use the same search from the first transaction that is too large for them. Two cases are still a pass over the heads: the limit on uncompressed bytes, and insertion order when heads lie under the base fee.
- Admission. The helpers check what needs no state: type (0, 1, 2 and 4; deposits and blob transactions are refused), chain id, size, intrinsic and floor gas, the gas limit against the block's and the transaction cap, fee cap against tip. The engine thread then asks the pool, which needs the sender's nonce, balance and whether it has code. A sender that already has transactions in the pool is known. Any other is looked up in the store without waiting: if the account is in memory the answer is immediate, if not, the read is started and the transaction waits beside the pool (at most 16,384 of them, at most 2 s; then it is refused with "state is not available yet"). **The reply to `eth_sendRawTransaction` is the pool's verdict**, so a client sees `nonce too low`, `insufficient funds for gas * price + value`, `replacement transaction underpriced`, `already known`, `txpool is full` and the like, with geth's texts and code -32000; it is sent when the pool has decided, which for a sender on disk is one read later.
- The balance has to cover the value, the gas at the fee cap, the L1 data fee and the operator fee at the head block's parameters, for all waiting transactions of the sender together. Consecutive nonces that are covered can run; the rest wait (`queued` in `txpool_status`) and nothing is dropped only because it waits. A higher nonce than the next one waits for the gap to close, up to 64 nonces ahead of the account.
- An account with code is taken for a delegated one (EIP-7702), because telling a delegation from a contract needs the code and a contract cannot have signed: it may have one transaction in flight. If execution then says the sender is a contract, the transaction is removed.
- Replacement: same sender and nonce, fee cap and tip both at least 10% higher.
- What is proved and what is tested: the rules that compare prices (replacement, what a transaction pays, the balance sum, which head goes first, which tail leaves) are pure functions with contracts that hold for every input (`crates/txpool/src/order.rt`, [PROOFS.md](PROOFS.md)). The heaps and lists around them are compared, step by step, with a pool that sorts everything: a model test and the `pool-model` fuzz target, both against `tools/fuzz/poolmodel.rs` ([FUZZING.md](FUZZING.md)).
- Limits: 262,144 transactions, 512 MB, 3 hours by the clock, and 64 nonces a sender. When the pool is over a limit the transaction that earns the builder least at the current base fee leaves, last nonce of its sender first; if that is the newcomer, it is refused with `txpool is full`. A flood of cheap transactions therefore cannot push out better-paying ones, and each one costs the pool one insertion and one removal.
- Import takes out the included transactions by hash and refreshes the pool's senders among the accounts the block changed (from the built diff, or from the change set of an executed block). An unwound block gives its transactions back and re-reads their senders and recipients. Both cost in proportion to the block, not to the pool. A sender whose transaction was turned down for its nonce or its funds is read again at the next import.
- `miner_setMaxDASize(maxTxSize, maxBlockSize)` (engine and RPC port; answers `true`) sets the batcher's limits for the estimated compressed size (the Fjord estimate of the L1 fee, in bytes): a transaction above the first is left out of every block while the limit stands, and a block stops taking transactions that would lift its sum above the second. 0 means no limit.
- `txpool_status`, `txpool_content`, `txpool_contentFrom`, `txpool_inspect`, `eth_getTransactionByHash` and `eth_getTransactionCount(…, "pending")` read the same pool.
- The pool lives in memory. After a restart it is empty; clients send again.

`tools/node/base_pool_test.py` checks this from the outside on a small invented chain: answers and their texts, the lists, a gap, a full pool, a reorg, the data limits, a transaction that cannot run in both inclusion modes, arrivals while a payload is open, a restart.

`tools/node/engine_test.py` runs a builder and validators on a small invented chain: every kind of call right after an answer, the same block twice, a reorg right after an answer, and a kill or a stop after every block. Signed transactions of twenty accounts go through it in each mode as well: every one lands in exactly one block, best tip first, also when blocks are replaced or the builder is killed.

Harness `tools/engine/drive.py` plays op-node over real mainnet blocks: per block N, forkchoiceUpdated with all of N's txs as attributes and `noTxPool`, getPayload, require the built hash to equal mainnet N, newPayload (VALID), forkchoiceUpdated to N. Blocks and raw txs come from a public RPC (batched `eth_getRawTransactionByHash`) before the node starts.

Run: `tools/engine/drive.py --anchor A --count N --work <dir> --log <file> -- <node> run --coil <snapshot> --overlay <scratch> --roots <rootd>`, with a node built with `--cfg engine_fixtures`.

First run (20 blocks after 72131931, serial, cold): 20/20 exact block hashes. Build 8-133 ms (cold storage misses; the build is the first touch), newPayload 1.1-5.1 ms (warm, re-executes), getPayload 0.2-0.4 ms, head update 0.1-0.2 ms, all including HTTP and JWT.

300 blocks, 8 speculation workers, built-state import: 300/300 exact hashes, every import committed the built diff. After the first 50 blocks: build p50 19.7 / p90 72 / p99 196 ms, newPayload p50 0.90 / p99 4.2 ms. The build is the first touch of each block's state (the harness hands all txs over at forkchoiceUpdated), so its latency is cold storage reads.

Sequencer mode (`drive.py --pool --gap-ms G [--trickle K] [--reorg-every R] [--open-slot]`): deposits in the attributes, user txs through `eth_sendRawTransaction`, sent right after the previous block becomes head (in K chunks spread over the gap with `--trickle`), forkchoiceUpdated G ms later; insertion order keeps the oracle exact. Safe and finalized trail the head by `--finalized-lag` blocks (default 8; zero hash before that). `--reorg-every R` exercises reorgs after every R-th block N: rewind to N's parent and build a deposits-only sibling, import it, reorg back to N, reorg to the sibling and back again, rewind and rebuild N (same hash), rewind three blocks and roll forward, and check that a side block named as finalized is rejected. 60 blocks with R = 5: 60/60 exact, 96 unwinds, each landing on the parent's state root. 200 blocks, G = 100, 8 workers, after the first 50 blocks:

| idle passes | exact | build p50 / p90 / p99 (ms) | newPayload p50 / p99 (ms) |
|---|---|---|---|
| off | 200/200 | 10.8 / 40.3 / 156 | 0.89 / 5.8 |
| on | 200/200 | 3.4 / 6.2 / 12.9 | 0.98 / 3.2 |
| on, reuse | 200/200 | 2.6 / 3.8 / 9.1 | 0.96 / 3.2 |
| on, reuse, sealed import | 200/200 | 2.1 / 4.6 / 68 | 0.47 / 3.4 |

The node that gave these numbers also ran idle passes between blocks, on guessed attributes; the node of today has none. They took 20-50 ms for 90-190 pending txs (off the critical path). With reuse, every kept speculation committed (timestamp readers included, once the guess followed the Denim schedule rather than head + 2 s) and the build's execution stage fell from 1.67 to 0.81 ms p50 (8.3 to 3.9 ms p99). An idle pass that runs past the gap (cold reads, up to ~200 ms while the disk is busy) delays the forkchoiceUpdated behind it; the p99 of the last row is those passes.


### Delta reseal, covered inclusion

A reseal now costs the delta, not the block so far:
- Pool: the build picks straight from the engine's pool and the picks of an open payload stay marked in it (a session: `take`, `pass`, `defer`). A reseal goes on where the last one stopped: it puts back what was deferred (`Pool::resume`) and asks for the best head again, so it sees the arrivals since and nothing it has already decided. What it costs does not depend on what waits.
- Execution: `builder::extend` goes on from the previous `Block` and speculates only the newly planned transactions. The crew's version-0 overlay is the engine's cumulative state of the earlier seals, kept per account and updated with each delta. A speculation therefore reads through every earlier seal, and commit validation re-reads against the executor.
- Roots: the transactions and receipts tries (`types::OrderedRoot`) of a seal carry over to the next one, so only new items are encoded and hashed as leaves; branch levels are hashed again at every seal. rootd gets a change set built from the cumulative state, restricted to the account-trie buckets (prefix at the account trie's current depth) that the delta touches, with every cumulative slot of each included account. rootd rescans a bucket or a storage trie from coil on a memo miss, and coil still holds the parent. Applying only the delta on top of an earlier seal would drop the earlier seal's writes in that bucket; on mainnet replay that gave a wrong state root once a hot contract's storage trie was rescanned. With the bucket rule, every range rootd may scan has all its deviations from coil in the change set. If the account trie's depth changes during the apply, the reseal falls back to revert plus whole apply (`reseal_whole` in the log).
- Rendering: a seal is published with the JSON text of the transactions it added. Import merges the per-seal change sets, the later entry winning.

What a seal includes:
- getPayload never executes and never waits for the engine thread. The front thread answers it from the newest published seal (only a getPayload that beats the first seal waits, at most 4 s, and gets that seal).
- Publishing (`front::Publisher`, `front::Track`): one atomic word per payload id holds the number of published seals and a closed flag. The engine appends the seal to a wait-free list, then moves the count by compare-and-swap; the front claims by setting closed in the same word. The count it reads back is exactly the seal handed out, and a publish that loses to a claim fails. A seal carries its header and the JSON text of the transactions it added, so publishing costs the delta and getPayload splices ready text, whatever the block size.
- Closing: a reseal checks closed before it starts, at every storage read it waits for and before it touches rootd, then drops its delta; the transactions stay pending for the next block. If the claim lands during the root step, the engine takes the delta back out of the cumulative state (`builder::Cumulative::undo_recent`, which knows what the last delta replaced), applies the difference to rootd (`follow::retreat_changes`) and requires the claimed seal's state root; another root stops the node. The import of the claimed seal therefore executes nothing. Only a build that has to start over (an account destroyed in an earlier seal) goes back to the parent when it loses to a claim of that earlier seal, and its import executes the block like any other.
- A cold read holds back its own transaction, not the seal. The sender and target accounts are prefetched on arrival; a transaction whose sender account is not in memory enters the pool only when that read has landed. A finished speculation is committed only if every trie range rootd will read for it is in memory; `follow::Warmth` finds out through the store's non-blocking read view, posts the page that is missing, and the chain is deferred. Both are retried as soon as a read lands (`builder::Retry`), for at most 64 attempts in a row without progress. The first seal, built inside forkchoiceUpdated, follows the same rules.
- A reseal commits only speculations. A transaction without a speculation, or whose speculation fails validation, defers its chain to the next reseal; it is never executed on the critical path. A chain that was executed and found invalid is not helped by a read, so it is retried with exponential backoff (1 ms × 2^min(fruitless, 4)) while nothing new arrives. A refusal whose reads still hold is a verdict: a transaction that can never run (wrong chain, gas below the intrinsic cost, a sender with contract code) leaves the pool, one that cannot run now (nonce, funds) steps aside for this block and its sender's account is read again at the next import, where the pool drops or parks it.
- Each reseal's crew run is bounded to 3 ms. A new arrival makes the open payload eligible for another seal.
- Mandatory (sequencer) transactions are always in the first seal.

Measured, 300 slots of 200 ms, deadline 150 ms, transactions of one mainnet block per slot spread over 200 ms, 8 workers, first 20 slots dropped. "Early" means sent ≥ 10 ms before the deadline; "early in block" is the fraction of those included in their own slot. In this table the engine thread still answered getPayload.

| arrivals | build | getPayload p50 / p99 / p99.9 (ms) | overruns > 1 / 5 / 20 ms | early in block |
|---|---|---|---|---|
| uniform | before | 0.82 / 142 / 174 | 131 / 40 / 17 | 99.0% |
| uniform | after | 0.34 / 14.7 / 32.7 | 53 / 9 / 2 | 95.3% |
| bursty | before | 0.55 / 74 / 316 | 76 / 55 / 19 | 99.2% |
| bursty | after | 0.49 / 11.4 / 17.7 | 48 / 9 / 1 | 98.7% |
| last 5 ms | before | 23.7 / 411 / 1155 | 280 / 274 / 163 | - |
| last 5 ms | after | 2.39 / 27.1 / 89 | 232 / 49 / 5 | - |

In the last-5-ms case "before" executes every arrival inside getPayload (one reseal of the whole burst); after includes 60% of the burst in its own block and rolls the rest to the next one. Replaying 300 payloads on a fresh engine: all VALID (independent re-execution and roots).

With the engine thread answering getPayload (before) and with the front thread (after). Same slots and arrivals as above, three interleaved runs each, 840 slots per row; p50 / p99 in ms:

| arrivals | build | getPayload (max) | newPayload | forkchoiceUpdated with attributes | without | early in block |
|---|---|---|---|---|---|---|
| uniform | before | 0.41 / 10.3 (40.2) | 2.11 / 25.4 | 0.32 / 33.4 | 0.11 / 44.2 | 99.3% |
| uniform | after | 0.40 / 0.70 (0.89) | 0.80 / 3.7 | 0.35 / 2.5 | 0.13 / 0.3 | 99.9% |
| bursty | before | 0.46 / 8.3 (23.4) | 2.14 / 16.8 | 0.40 / 22.9 | 0.12 / 19.1 | 99.3% |
| bursty | after | 0.45 / 0.78 (0.99) | 0.85 / 8.5 | 0.38 / 3.2 | 0.15 / 0.3 | 99.3% |
| last 5 ms | before | 1.65 / 13.4 (41.3) | 3.55 / 17.6 | 0.45 / 9.3 | 0.16 / 18.6 | - |
| last 5 ms | after | 0.30 / 0.63 (1.79) | 0.84 / 7.6 | 0.51 / 1.9 | 0.09 / 0.4 | - |

Claiming the seal and rendering the reply take at most 0.08 ms of that; the rest is HTTP, the connection and the client's own parsing. In the last-5-ms case 95% of the calls land on a reseal in progress and 8% after its root step; undoing that step took 0.12 ms at the median and 0.41 ms at most. After a claim that interrupts a reseal the engine is free again within 0.3 ms at the median and 5 ms at p99; the longest took 12.6 ms, and the next newPayload waits for that. The medians of forkchoiceUpdated move by -0.07 to +0.06 ms, its p99 falls at least fourfold.

At 400M gas (about 2900 transactions per block) getPayload on the wire went from 4.7 ms (max 64) to 1.05 ms (max 1.7), and newPayload of the node's own block from 220 to 47 ms at the median.

Reseal cost against block size (transactions arriving in chunks of 100, 2 s slots so every chunk gets its own reseal; median of reseals that appended 80-130 transactions; total / root ms):

| gas limit | included before the reseal | before | after |
|---|---|---|---|
| 1G | ~100 | 45.7 / 2.8 | 25.5 / 2.7 |
| 1G | ~2500+ | 51.6 / 17.6 | 25.0 / 6.3 |
| 400M | ~100 | - | 30.5 / 3.0 |
| 400M | ~2500+ | - | 24.8 / 5.9 |

Before, the 400M slots resealed in merged steps of up to 700 transactions (each reseal slower than a chunk interval), so there is no +100 sample. At 40M the block fills at about 400 transactions. Execution of the 100 new transactions (cold reads) dominates both columns. The part that grows with the block is the root: about 2.3× from 100 to 2500 included after, against 6× before. It grows with the cumulative storage of hot contracts the delta touches again. Replaying the eight 400M payloads (370M gas mean) on a fresh engine: 8/8 VALID.

Warm state, isolating the reseal overhead: a captured devnet workload, about 2850 transactions per block in batches of 100, with a second engine validating every payload (all VALID). Median reseal of +100 transactions (ms):

| included before the reseal | before | after |
|---|---|---|
| 0-500 | 0.89 | 1.40 |
| 1000-1500 | 1.38 | 1.70 |
| 2500+ | 1.58 | 1.80 |

Before grows 1.8× with the block, after 1.3×. On warm, small state the crew costs more than it saves for small blocks; on mainnet state with cold reads it halves the reseal (table above).

Attribute timestamps: once Denim sub-second blocks are active, consecutive blocks can share a second. forkchoiceUpdated therefore accepts attributes whose timestamp equals the head's, as long as it is the Denim schedule's timestamp for the next block; before Denim it must be greater than the head's.
