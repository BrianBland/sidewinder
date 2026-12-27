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
- Invariants: commit order == plan order; a lane result is valid iff every (key, value) in its read set equals committed state at its commit point; invalid -> re-execute on committed state (serial fallback always correct).
- Candidate scan must be O(candidates) with no allocation per rejected candidate; rejection cache keyed by tx hash.
- Nonce chains: a sender's txs form a chain; only the head is schedulable; on head failure drop the chain tail.
- Conflict prediction: per (to, selector) histogram of written keys from recent blocks; candidates sharing a hot key go to the same lane in plan order.
- Root work overlaps exec: hash thread consumes dirty keys from committed txs; at seal only the last tx's paths remain.

## Pool simulator (`tools/poolsim`)
Base has no public mempool. Simulated pool for block N:
- State: post-state of N-1 (coil snapshot or replay prestate fixtures).
- Candidates: user txs of blocks N..N+k (k configurable, default 10 = 2 s of Denim blocks), arriving at their inclusion block's slot start minus jitter; deposits of N only.
- Validity: txs from later blocks may be invalid on N-1 state (nonce gaps, balances); the builder must reject them cheaply. That is realistic pool pressure.
- Outputs per built block: gas used, fees (priority + L1 data fee to vaults), included count, rejected count by reason, wall time per stage, and a re-execution check (built block replayed by the follower path must give identical roots).
- Baseline comparison: actual mainnet block N (gas, fees) and base/base replays of the same windows.
- Determinism: fixed seed for arrival jitter; same inputs -> same block.

## Metrics
- latency: attrs -> sealed (p50/p99), split pre/plan/warm/exec/root/seal.
- throughput: Mgas/s inside exec, candidates/s in scan.
- quality: fees per block vs mainnet actual, gas fill ratio.
- correctness: 0 mismatches between built and re-executed blocks.

## Order of work
1. Serial builder over executor + coil, poolsim harness, numbers.
2. Prefetch (warm) stage.
3. Streamed state root.
4. Speculative lanes (`sched`).
5. JIT for hot contracts (by code hash, after N executions).

## Speculation (implemented)
`build_with(.., speculator)`: plan dry-run, `sched::speculate_all`, then the serial selection loop with `commit` before `execute`. Output equals the serial builder's. Details and numbers: docs/SCHED.md.

## Shadow build on mainnet state (`tools/node`, `--shadow-pool K`)
Before the follower executes block N, the driver builds a block on the same parent state (coil + rootd), seals it with rootd's state root and the message passer storage root as withdrawals root, then reverts rootd to N-1 (`roots_revert`, checked against the prior root). Coil is never written by the shadow path.
- Attributes come from block N: timestamp, prevrandao, fee recipient, gas limit, Jovian extra data, beacon root, deposits. Parent fields from block N-1.
- Pool: non-deposit txs of blocks N..N+K (senders from the recovery threads when ready). `--shadow-order insertion|tip`.
- `--shadow-warm 1`: an untimed build of the same pool first, standing in for pre-execution of pool txs at arrival (pages and code resident before attributes arrive).
- Oracle: K=0 with insertion order must reproduce block N's hash (status `same`); any other status with K=0 is a builder bug. Other statuses: `withdrawals` (all txs included, withdrawals root differs), `state`, `differ` (expected for K>0 or tip order).
- B line fields: warm, candidates, txs, gas, considered, rejected, page misses, ingest, pre, plan, exec, seal, seal_finish, seal_txroot, root, total (build + root), priority fees.

Run: `tools/node/run.py --coil <snapshot> --overlay <scratch> --roots <rootd> --anchor A --count N --shadow-pool K [--shadow-order tip] [--shadow-warm 1]`.

First numbers (300 blocks after 72131931, serial exec, 40M gas limit):

| mode | built gas p50 | txs p50 | exec p50 | root p50 | total p50 / p99 (ms) |
|---|---|---|---|---|---|
| K=0 insertion, warm (299/299 `same`) | 3.5M | 26 | 1.4 | 1.1 | 2.7 / 15.2 |
| K=10 tip, cold | 38.4M | 275 | 28.1 | 3.4 | 35.0 / 138 |
| K=10 tip, warm | 38.7M | 278 | 14.8 | 4.1 | 20.9 / 31.0 |

Speculation over coil (`--shadow-parallel W`, `follow::CrewSpeculator`: the follower's `sched::Crew` with parked reads served by the build thread; the build reads through `sched::ReaderDb` over the same `Settled` view). `--shadow-budget P` sets the plan budget in percent of remaining gas (by tx gas limit). `--shadow-prespeculate 1` (with warm and W>0) runs the speculation in the untimed warm pass and hands the results, keyed by tx hash, to the timed build: the model of speculating pool txs at arrival against the parent, so the timed build is validation and commit only. The K=0 oracle holds with speculation and with replayed speculations (299/299 `same` each).

| mode (K=10 tip, warm, 8 workers unless noted) | planned | committed | speculate | exec | root | total p50 / p99 (ms) |
|---|---|---|---|---|---|---|
| serial | - | - | - | 14.4 | 4.8 | 20.9 / 31.0 |
| budget 200 | ~180 | 169 | 3.4 | 13.4 | 4.6 | 20.6 / 33.0 |
| budget 1000 | 326 | 286 | 7.6 | 9.0 | 4.5 | 15.0 / 25.3 |
| budget 1000, 16 workers | 312 | 280 | 9.3 | 11.0 | 5.0 | 17.3 / 43.8 |
| budget 1000, prespeculated | 322 | 284 | 0.4 | 3.3 | 5.3 | 9.5 / 21.8 |
| budget 1000, prespeculated, warm root | 329 | 288 | 0.5 | 4.0 | 2.6 | 8.7 / 13.4 |
| budget 1000, prespeculated, root hints | 322 | 284 | 0.4 | 3.1 | 3.0 | 7.8 / 12.3 |

Exec and root columns are means. `--shadow-warm-root 2` hands the warm pass's written keys to `RootState::hint` and drains the prefetches (what a sequencer can do with arrival-time write sets); `--shadow-warm-root 1` instead applies and reverts the warm pass's block in rootd (untimed): an upper bound for warming rootd and coil paths from arrival-time write sets; root drops to 2.5 p50 / 6.4 p99, so most of the root's cost and almost all of its tail are cold pages. With prespeculation the timed build is plan 0.15, commit loop about 3.3 (about 10 us per commit), seal 1.3 (tx and receipts roots), state root 4.1 p50 / 17.6 p99. The speculate stage scales poorly past 8 workers (abort chains on same-sender nonce chains); off the critical path that matters less than root and commit cost.

Next: root work during the commit loop (speculated write sets are known before the build: pre-hash storage tries), cheaper commit validation, seal roots in keccak lanes, warm stage as real arrival-time pre-execution in the follower.

### Gas headroom (Stage 0)
`--shadow-gas-limit G` overrides the attributes' gas limit; `--shadow-late P` drops the prespeculated result of P% of txs (by tx hash), standing in for txs that arrive too late to speculate; they execute in the commit loop. With `--shadow-pool K > 0` the driver waits until blocks N..N+K are fetched.

| gas limit | pool | late | built gas mean | txs | exec | seal | root | total p50 / p99 (ms) |
|---|---|---|---|---|---|---|---|---|
| 40M | 10 blocks | 0% | 35.6M | 286 | 3.1 | 1.3 | 3.0 | 7.8 / 12.3 |
| 40M | 10 blocks | 10% | 33.9M | 257 | 4.8 | - | 2.9 | 9.4 / 12.1 |
| 400M | 100 blocks | 0% | 334M | 2690 | 25.7 | 11.4 | 16.5 | 54.6 / 72.9 |
| 400M | 100 blocks | 10% | 334M | 2690 | 40.9 | 11.5 | 17.2 | 71.7 / 101.0 |

At ten times today's gas limit the build fits the 150 ms seal offset with margin. Per tx at 400M: commit about 9.5 us, late tx about 53 us, seal about 4 us (transactions and receipts roots, serial), root about 6 us.

At 400M, seal_finish (receipts root) was the largest seal term; both roots are now `types::OrderedRoot`: the executor appends each receipt and the fill loop each transaction as it is included, and every eighth item hashes eight leaves in keccak lanes. A key that ends where its branch begins has a leaf that does not depend on its neighbours, so its hash is final at once; that is every item but index 0 and the odd last one of a group. The seal hashes those and the branch levels, again in lanes, on one thread.

## Engine API mode (`--engine-listen [ADDR:]PORT`)
| flag | default | meaning |
|---|---|---|
| `--engine-listen [ADDR:]PORT` | off | serve the OP Stack's Engine API there (127.0.0.1 without an address) instead of following peers |
| `--engine-jwt FILE` | `jwt.hex` in the data directory, written on the first start | the secret that the consensus client signs its calls with |
| `--rpc-listen [ADDR:]PORT` | off | JSON-RPC without a secret, `eth_sendRawTransaction` included |
| `--engine-workers N` | `--parallel`, or 4 where that is 0 | threads that execute waiting transactions ahead of the block; 0 builds on one thread, inside the call |
| `--engine-order tip\|insertion` | `tip` | which transaction goes first: the highest priority fee, or the earliest arrival |
| `--engine-inclusion covered\|exact` | `covered` | what `getPayload` returns: the newest finished version of the block, at once, or a block with everything that has arrived, which may take longer. With `--engine-workers 0` it is always the second |
| `--engine-budget P` | 1000 | how much gas is executed ahead, in percent of what is left in the block |
| `--engine-reseal-txs N`, `--engine-reseal-ms MS` | 1, 0 | a new version of the open block after N arrivals, or MS after the first one |
| `--engine-reseal-budget-us US` | 3000 | the longest that execution for one new version may take |

The driver serves the OP engine API with JWT auth, over coil + rootd, instead of following peers. The first start begins at the anchor (or at genesis with `--genesis`); `--engine-parent HEX` carries the anchor's header RLP (run.py encodes it; the driver checks it hashes to the anchor). Later starts go on from the persisted head. Its header is kept in `PREFIX.head`, written beside each save, and a start unwinds the store's log to that block, so after a kill the consensus client sends only the blocks since the last save. A clean stop saves the head itself.
- `engine_forkchoiceUpdatedV3` with attributes builds at once (sequencer txs from attributes, `noTxPool`, gas limit, EIP-1559 params, min base fee), seals with rootd and stores the payload under the spec payload id. The sealed rootd state stays applied; a later build, a foreign payload or shutdown reverts it first. Head mismatch: SYNCING.
- `engine_getPayloadV4` returns the stored envelope (block value = priority fees).
- `engine_newPayloadV4` is read once: the front writes each transaction's hex straight into the SSZ payload, and `executor::Roll` holds that payload with the place of every transaction. Helper threads work through the roll in slices while the engine is already busy with the block: first the leaf hashes of the transactions trie, then sender, hash and FastLZ size of each transaction. Plain transfers at the end of the block are parsed there too, and because each of them uses exactly 21,000 gas, their receipts are known from the header's `gasUsed` before they run: a helper hashes the leaf of the receipts trie as well, and the engine takes it only if the transfer succeeded with that cumulative gas. The engine takes each result when it needs it, does an unclaimed slice itself and waits only for a slice in the making; the import line's `recover` is that waiting time. Execution, storage and history all read the one copy of the transactions that arrived (`types::Bundle`).
- `engine_newPayloadV4` checks the block hash and moves the head to the child. A payload this engine built is recognised by its transactions, so its transactions root is reused and only its header is hashed. If it is also the sealed one, rootd already stands on its root: the engine moves the head and answers, then commits the state (the build's cumulative diff plus the storage roots kept from each seal, `follow::adopt_storage_roots`) and does its bookkeeping before it takes the next call. If that commit fails the state is declared lost: every later call gets an error and the node exits. Any other payload executes through the follower path (`coil_check`: execution, state root, withdrawals root) and is answered as soon as its roots match; it goes into the store afterwards (`coil_store`). For at most 2 ms the store waits for the `forkchoiceUpdated` that names the block, so that this one is answered first too. Every other call finds the block stored. A payload whose parent is a known block other than the head is kept as a side block (ACCEPTED); unknown parent: SYNCING. Failure: INVALID with the parent as latest valid hash.
- Threads (both inclusion modes): a front thread owns the listening socket, HTTP and JSON (`crates/front`, polled by `rpcserver`); the engine thread keeps the store, rootd, the crew and all block state. They exchange jobs and answers over two wait-free single-producer queues with eventfd wakeups. `eth_sendRawTransaction` is read by the front: decoded, deduplicated by hash, sender-recovered and checked against every rule that needs no state there (batches of more than 4 on helper threads), then queued to the engine in arrival order. A transaction that fails there is answered at once; the others are answered when the pool has decided (see "The pool"). In exact mode getPayload is forwarded like any other call. Everything forwarded is one FIFO behind those transactions, so a forkchoiceUpdated sent after a batch sees all of it, across clients too. If the engine stops or fails, forwarded calls get an error reply and getPayload gets the last good seal or an error; nothing waits forever.
- Reorgs: the engine keeps the canonical blocks above the finalized block, at most 64. forkchoiceUpdated to a canonical ancestor or to a side block walks back to the fork point, unwinds each block (`coil::Store::unwind_changes` returns the restored values of every key the block touched; rootd applies them and must land on the parent's state root), gives the unwound user txs back to the pool and moves the blocks to the side set, then executes the side chain forward. Unwound blocks can be re-adopted the same way. A finalized hash in the window drops every block up to it and the side blocks at or below its height; a safe or finalized hash that names a side block is rejected with -38002 (Invalid forkchoice state).
- `eth_sendRawTransaction` (also on the engine port) offers a transaction to the pool, which is the one `txpool::Pool` the Ethereum node uses too (see "The pool" below). What the pool has to know about it (`txpool::Vetted`: hash, sender, nonce, fees, limits, FastLZ size, the parsed call if it is a plain transfer, and its leaf hash for the transactions trie) and the hashed keys of its two accounts are worked out by the front's helpers and kept with it. A build therefore neither parses nor hashes a pool transaction again: a plain transfer goes straight to the short path of the executor, and the transactions root starts from ready leaves. `--shadow-order` sets the order of picks (default insertion).
- Prewarm (`--engine-warm 1`, default): when the server is idle and txs arrived since the last pass, build from the pool on the head with guessed attributes (next timestamp from the Denim schedule, head's randao, fee recipient, gas limit and EIP-1559 params; the head's L1 info deposit with the sequence number advanced, plus the Denim base-time deposit for the next block; import reports whether the guess matched: 196 of 199 blocks exact, the rest at L1 origin changes), hint rootd with the written keys and drain the prefetches. Each pass keeps its speculations, keyed by tx hash. Passes are incremental: kept speculations enter the crew as already executed (`Speculator::speculate_known`; sched records their writes, credits and deltas at their batch positions and marks them executed), so only new arrivals execute, they read through earlier transactions' effects, and validation re-executes any kept entry a predecessor invalidated. The forkchoiceUpdated build hands the kept set in the same way; when every planned tx is kept the crew is skipped and commit validates. The stash is cleared on import.
- Speculations carry a context stamp (`executor::ContextStamp`): fork, spec, L1 fee parameters, base fee, coinbase and gas limit always; number, timestamp, prevrandao and blob base fee only if the transaction read them (the journal marks BLOCKHASH/NUMBER, TIMESTAMP including native token deadlines, PREVRANDAO, BLOBBASEFEE). `BlockExecutor::commit` refuses a speculation whose stamp does not admit the block's context, so a wrong guess costs a re-execution, never a wrong block. The build line reports `reused`, `committed`, `stale` and `unstamped`.
- Open payload: forkchoiceUpdated with attributes builds once and keeps the payload open; every arrival until the next import reseals it (`cause extend`: full build with the exact attributes, the kept speculations of earlier reseals committed and the new arrivals speculated, then roots), and getPayload hands out the latest seal, resealing first only if a transaction arrived since (`cause get`). Reseals are not bounded: exact inclusion means getPayload would have to do the same work. Idle passes on guessed attributes run only while no payload is open.
- Idle passes are bounded: 4 ms from the crew's start, after which no new execution starts (`sched` deadline) and parked reads give up (`Parked::set_cutoff`); the abandoned reads stay posted and keep warming the page pool, and the next pass picks the transaction up again. A call queued for the engine (`front::Asked`) stops the pass at its next storage wait and skips the prefetch drain; what was speculated so far is kept.

### The pool

One structure, `txpool::Pool`, holds the waiting transactions of a Base sequencer, on the engine thread. It knows the rules, the limits and the order, and the builder picks from it directly (`builder::Source`); there is no second copy to fill before a build. The Ethereum node uses the same structure behind `poolservice::Door`.

- Order without a scan. Each sender offers one head: the first transaction of its run of consecutive nonces that its balance covers. A head lies in one of two heaps, by priority fee if its fee cap leaves room for all of it above the base fee, else by fee cap. The best head is the better of the two tops; a top that lies in the wrong heap for today's base fee is moved when it is seen. A new base fee is therefore one number, and a pick, an arrival, a replacement or a removal costs the logarithm of the number of senders. Ties go to the earlier arrival.
- A build is a session on that pool: `best`, then `take` (included), `pass` (not in this block: no room, over a data limit, cannot run now) or `defer` (covered mode: not executed yet). `rewind` ends the session and puts every head back. A plan for speculation is the same picks made and undone (`mark`, `rewind_to`). An idle pass on guessed attributes is a session that is rewound.
- Room. The builder asks for the best head that still fits (`best_within`). Heads are kept in bins by the room they need: one bin for each power of two of the gas limit and of the compressed size, each bin a heap in the pool's order, and a short list of the bins by their best head. A bin whose every head fits answers with its best head; a bin of which nothing can fit is not looked at; only in a bin that the limit cuts through are heads looked at one by one, best first and at most 16 (`REACH`), and a bin that had none among them is not asked again in the same block until it changes. So a block that is nearly full costs a few bins, not a pass over everything that waits, and a change to the pool costs what it did without the bins. What this gives up: a head that fits but lies behind 16 better-paying heads of its own bin that do not fit waits for the next block. The data limits of the batcher and the DA footprint use the same search from the first transaction that is too large for them. Two cases are still a pass over the heads: the limit on uncompressed bytes, and insertion order when heads lie under the base fee.
- Admission. The helpers check what needs no state: type (0, 1, 2 and 4; deposits and blob transactions are refused), chain id, size, intrinsic and floor gas, the gas limit against the block's and the transaction cap, fee cap against tip. The engine thread then asks the pool, which needs the sender's nonce, balance and whether it has code. A sender that already has transactions in the pool is known. Any other is looked up in the store without waiting: if the account is in memory the answer is immediate, if not, the read is started and the transaction waits beside the pool (at most 16,384 of them, at most 2 s; then it is refused with "state is not available yet"). **The reply to `eth_sendRawTransaction` is the pool's verdict**, so a client sees `nonce too low`, `insufficient funds for gas * price + value`, `replacement transaction underpriced`, `already known`, `txpool is full` and the like, with geth's texts and code -32000; it is sent when the pool has decided, which for a sender on disk is one read later.
- The balance has to cover the value, the gas at the fee cap, the L1 data fee and the operator fee at the head block's parameters, for all waiting transactions of the sender together. Consecutive nonces that are covered can run; the rest wait (`queued` in `txpool_status`) and nothing is dropped only because it waits. A higher nonce than the next one waits for the gap to close, up to 64 nonces ahead of the account.
- An account with code is taken for a delegated one (EIP-7702), because telling a delegation from a contract needs the code and a contract cannot have signed: it may have one transaction in flight. If execution then says the sender is a contract, the transaction is removed.
- Replacement: same sender and nonce, fee cap and tip both at least 10% higher.
- What is proved and what is tested: the rules that compare prices (replacement, what a transaction pays, the balance sum, which head goes first, which tail leaves) are pure functions with contracts that hold for every input (`crates/txpool/src/order.rt`, [PROOFS.md](PROOFS.md)). The heaps and lists around them are compared, step by step, with a pool that sorts everything: a model test in `poolmodel`, and the `pool-model` fuzz target ([FUZZING.md](FUZZING.md)).
- Limits: `--txpool-count` (default 262,144 transactions), `--txpool-mb` (default 512), `--min-tip` (default 0), `--txpool-hours` (default 3; by the clock, not by blocks; 0 keeps for ever), and 64 nonces a sender. When the pool is over a limit the transaction that earns the builder least at the current base fee leaves, last nonce of its sender first; if that is the newcomer, it is refused with `txpool is full`. A flood of cheap transactions therefore cannot push out better-paying ones, and each one costs the pool one insertion and one removal.
- Import takes out the included transactions by hash and refreshes the pool's senders among the accounts the block changed (from the built diff, or from the change set of an executed block). An unwound block gives its transactions back and re-reads their senders and recipients. Both cost in proportion to the block, not to the pool. A sender whose transaction was turned down for its nonce or its funds is read again at the next import.
- `miner_setMaxDASize(maxTxSize, maxBlockSize)` (engine and RPC port; answers `true`) sets the batcher's limits for the estimated compressed size (the Fjord estimate of the L1 fee, in bytes): a transaction above the first is left out of every block while the limit stands, and a block stops taking transactions that would lift its sum above the second. 0 means no limit.
- `txpool_status`, `txpool_content`, `txpool_contentFrom`, `txpool_inspect`, `eth_getTransactionByHash` and `eth_getTransactionCount(…, "pending")` read the same pool.
- The pool lives in memory. After a restart it is empty; clients send again.

`tools/node/base_pool_test.py` checks this from the outside on a small invented chain: answers and their texts, the lists, a gap, a full pool, a reorg, the data limits, a transaction that cannot run in both inclusion modes, arrivals while a payload is open, a restart. `tools/poolbench` measures the pool alone (see MEASURED.md).

`tools/node/engine_test.py` runs a builder and validators on a small invented chain: every kind of call right after an answer, the same block twice, a reorg right after an answer, and a kill or a stop after every block. Signed transactions of twenty accounts go through it in each mode as well: every one lands in exactly one block, best tip first, also when blocks are replaced or the builder is killed.

Harness `tools/engine/drive.py` plays op-node over real mainnet blocks: per block N, forkchoiceUpdated with all of N's txs as attributes and `noTxPool`, getPayload, require the built hash to equal mainnet N, newPayload (VALID), forkchoiceUpdated to N. Blocks and raw txs come from a public RPC (batched `eth_getRawTransactionByHash`) before the node starts.

Run: `tools/engine/drive.py --anchor A --count N --work <dir> --log <file> -- --coil <snapshot> --overlay <scratch> --roots <rootd>`.

First run (20 blocks after 72131931, serial, cold): 20/20 exact block hashes. Build 8-133 ms (cold storage misses; the build is the first touch), newPayload 1.1-5.1 ms (warm, re-executes), getPayload 0.2-0.4 ms, head update 0.1-0.2 ms, all including HTTP and JWT.

300 blocks, 8 speculation workers, built-state import: 300/300 exact hashes, every import committed the built diff. After the first 50 blocks: build p50 19.7 / p90 72 / p99 196 ms, newPayload p50 0.90 / p99 4.2 ms. The build is the first touch of each block's state (the harness hands all txs over at forkchoiceUpdated), so its latency is cold storage reads; a sequencer sees pool txs earlier and can pre-execute them at arrival (the shadow builder's prespeculated mode: 7.8 ms p50 at 40M gas).

Sequencer mode (`drive.py --pool --gap-ms G [--trickle K] [--reorg-every R] [--open-slot]`): deposits in the attributes, user txs through `eth_sendRawTransaction`, sent right after the previous block becomes head (in K chunks spread over the gap with `--trickle`), forkchoiceUpdated G ms later; insertion order keeps the oracle exact. Safe and finalized trail the head by `--finalized-lag` blocks (default 8; zero hash before that). `--reorg-every R` exercises reorgs after every R-th block N: rewind to N's parent and build a deposits-only sibling, import it, reorg back to N, reorg to the sibling and back again, rewind and rebuild N (same hash), rewind three blocks and roll forward, and check that a side block named as finalized is rejected. 60 blocks with R = 5: 60/60 exact, 96 unwinds, each landing on the parent's state root. 200 blocks, G = 100, 8 workers, after the first 50 blocks:

| prewarm | exact | build p50 / p90 / p99 (ms) | newPayload p50 / p99 (ms) |
|---|---|---|---|
| off | 200/200 | 10.8 / 40.3 / 156 | 0.89 / 5.8 |
| on | 200/200 | 3.4 / 6.2 / 12.9 | 0.98 / 3.2 |
| on, reuse | 200/200 | 2.6 / 3.8 / 9.1 | 0.96 / 3.2 |
| on, reuse, sealed import | 200/200 | 2.1 / 4.6 / 68 | 0.47 / 3.4 |

Prewarm passes took 20-50 ms for 90-190 pending txs (off the critical path). With reuse, every kept speculation committed (timestamp readers included, once the guess followed the Denim schedule rather than head + 2 s) and the build's execution stage fell from 1.67 to 0.81 ms p50 (8.3 to 3.9 ms p99). An idle pass that runs past the gap (cold reads, up to ~200 ms while the disk is busy) delays the forkchoiceUpdated behind it; the p99 of the last row is those passes.

Trickled arrivals (K = 8, so about 8 idle passes per block), 200 blocks: 200/200 exact, 1190 idle passes carried 14634 kept speculations forward and executed 4652 times for 4301 txs; idle pass p50 2.5 ms; forkchoiceUpdated p50 1.7 ms with build execution 0.46 ms p50; 7 of 4301 kept speculations failed at commit while the guess copied the head's deposit; with the advanced deposits, 0 of 2129. Sending a block's txs (one batched request) took 0.85 ms p50. Open slot (`--open-slot`, the sequencer's order: forkchoiceUpdated with attributes right after the previous head, the block's txs trickled over the next G ms, then getPayload), K = 8, G = 150, 200 blocks, 200/200 exact: getPayload, now the critical path, p50 0.32-0.36 / p90 0.5-1.3 / p99 5.6-23.5 ms across runs; forkchoiceUpdated 0.42 ms p50; 1190 reseals, p50 2.0-2.5 ms. The same blocks with the build inside forkchoiceUpdated: 1.6 + 0.2 ms p50, about 20 ms p99. Bounding the reseals (reseal only once a 4 ms idle pass covered every pending tx) made getPayload worse (p99 61 ms): uncovered cold txs fell to getPayload itself. With the read cutoff, idle passes over 20 ms fell from 91 of 1221 to 4 of 1536 (pass p99 52.7 to 11.5 ms) while the disk served another node's catch-up; the forkchoiceUpdated tail did not move (p99 37-46 ms across runs either way): it is the build executing the 1-5 late transactions against cold state, each cold read several ms on the contended disk.

### Delta reseal, covered inclusion, fixed-deadline harness

A reseal now costs the delta, not the block so far:
- Pool: the build picks straight from the engine's pool and the picks of an open payload stay marked in it (a session: `take`, `pass`, `defer`). A reseal goes on where the last one stopped: it puts back what was deferred (`Pool::resume`) and asks for the best head again, so it sees the arrivals since and nothing it has already decided. What it costs does not depend on what waits.
- Execution: `builder::extend_with` resumes the executor on the previous seal and speculates only the newly planned transactions. The crew's version-0 overlay is the engine's cumulative state of the earlier seals, kept per account and updated with each delta. A speculation therefore reads through every earlier seal, and commit validation re-reads against the executor.
- Roots: the transactions and receipts tries (`types::OrderedRoot`) of a seal carry over to the next one, so only new items are encoded and hashed as leaves; branch levels are hashed again at every seal. rootd gets a change set built from the cumulative state, restricted to the account-trie buckets (prefix at the account trie's current depth) that the delta touches, with every cumulative slot of each included account. rootd rescans a bucket or a storage trie from coil on a memo miss, and coil still holds the parent. Applying only the delta on top of an earlier seal would drop the earlier seal's writes in that bucket; on mainnet replay that gave a wrong state root once a hot contract's storage trie was rescanned. With the bucket rule, every range rootd may scan has all its deviations from coil in the change set. If the account trie's depth changes during the apply, the reseal falls back to revert plus whole apply (`reseal_whole` in the log).
- Rendering: in exact mode the SSZ and JSON envelope are built lazily, when getPayload asks or when the slot is idle, never per reseal. In covered mode a seal is published with the JSON text of the transactions it added. Import merges the per-seal change sets, the later entry winning.

Covered inclusion (`--engine-inclusion covered`, the default when `--engine-workers` is not 0):
- getPayload never executes and never waits for the engine thread. The front thread answers it from the newest published seal (only a getPayload that beats the first seal waits, at most 4 s, and gets that seal).
- Publishing (`front::Publisher`, `front::Track`): one atomic word per payload id holds the number of published seals and a closed flag. The engine appends the seal to a wait-free list, then moves the count by compare-and-swap; the front claims by setting closed in the same word. The count it reads back is exactly the seal handed out, and a publish that loses to a claim fails. A seal carries its header and the JSON text of the transactions it added, so publishing costs the delta and getPayload splices ready text, whatever the block size.
- Closing: a reseal checks closed before it starts, at every storage wait and before it touches rootd, then drops its delta; the transactions stay pending for the next block. If the claim lands after the root step, the engine takes the delta back out of the cumulative state (`builder::Cumulative::undo_recent`, `follow::retreat_changes`), applies the difference to rootd and requires the claimed seal's state root; on a mismatch it reverts to the parent. Import of the claimed seal commits the kept state either way; after a revert rootd applies the block again.
- A cold read holds back its own transaction, not the seal. The sender and target accounts are prefetched on arrival; a transaction whose sender account is not in memory enters the pool only when that read has landed. A finished speculation is committed only if every trie range rootd will read for it is in memory; `follow::Warmth` finds out through the store's non-blocking read view, posts the page that is missing, and the chain is deferred. Both are retried as soon as a read lands (`builder::Retry`), for at most 64 attempts in a row without progress. The first seal, built inside forkchoiceUpdated, follows the same rules.
- A reseal commits only speculations. A transaction without a speculation, or whose speculation fails validation, defers its chain to the next reseal; it is never executed on the critical path. A chain that was executed and found invalid is not helped by a read, so it is retried with exponential backoff (1 ms × 2^min(fruitless, 4)) while nothing new arrives. A speculation that was refused for this block's context is a verdict: a transaction that can never run (wrong chain, gas below the intrinsic cost, a sender with contract code) leaves the pool, one that cannot run now (nonce, funds) steps aside for this block and its sender's account is read again at the next import, where the pool drops or parks it. Only a refusal that comes after an earlier transaction of the same sender in this block defers, because the speculation may not have seen that one yet.
- Each reseal's crew run is bounded by `--engine-reseal-budget-us` (default 3000). Reseals are scheduled after `--engine-reseal-txs` arrivals (default 1) or `--engine-reseal-ms` after the first unsealed arrival (default 0, immediately).
- Mandatory (sequencer) transactions are always in the first seal.

`tools/engine/deadline.py` drives the engine at fixed slot boundaries:
- Per slot it sends forkchoiceUpdated with attributes at slot start.
- Pool transactions go on an absolute arrival schedule from N sender threads in a separate process, so they never delay the timed calls (`--arrival uniform|bursty|tail|chunks`). A thread sends its next transaction after the reply to its last one, so a stalled server shows up as send lag (`send_lag_p99_ms`).
- getPayload is called at slot start + `--deadline-ms` whatever is in flight, then the payload is imported. With `--arrival tail` nearly every getPayload lands on a reseal in progress.
- Per transaction it records the arrival offset, the block that included it and the inclusion delay. Per block it records getPayload latency, overrun past the deadline, reseal count and cost, and next-slot backlog.
- `--save-payloads FILE` writes every envelope and the forkchoice state after it, one JSON per line. `--replay-payloads FILE` plays only newPayload and forkchoiceUpdated, in order, against a fresh engine at the same anchor, and reports per-block newPayload latency and status. `--gas-limit` and `--pool-blocks` raise the gas limit and feed each slot from several mainnet blocks.

Measured, 300 slots of 200 ms, deadline 150 ms, transactions of one mainnet block per slot spread over 200 ms, 8 workers, first 20 slots dropped. "Early" means sent ≥ 10 ms before the deadline; "early in block" is the fraction of those included in their own slot. In this table the engine thread still answered getPayload.

| arrivals | build | getPayload p50 / p99 / p99.9 (ms) | overruns > 1 / 5 / 20 ms | early in block |
|---|---|---|---|---|
| uniform | before | 0.82 / 142 / 174 | 131 / 40 / 17 | 99.0% |
| uniform | exact | 0.45 / 77 / 100 | 75 / 36 / 12 | 98.6% |
| uniform | covered | 0.34 / 14.7 / 32.7 | 53 / 9 / 2 | 95.3% |
| bursty | before | 0.55 / 74 / 316 | 76 / 55 / 19 | 99.2% |
| bursty | exact | 0.49 / 78 / 877 | 54 / 29 / 13 | 98.8% |
| bursty | covered | 0.49 / 11.4 / 17.7 | 48 / 9 / 1 | 98.7% |
| last 5 ms | before | 23.7 / 411 / 1155 | 280 / 274 / 163 | - |
| last 5 ms | exact | 2.56 / 46.7 / 160 | 228 / 81 / 10 | - |
| last 5 ms | covered | 2.39 / 27.1 / 89 | 232 / 49 / 5 | - |

In the last-5-ms case "before" executes every arrival inside getPayload (one reseal of the whole burst); exact and covered include 68% and 60% of the burst in its own block and roll the rest to the next one. Replaying 300 exact and 300 covered payloads on a fresh engine: all VALID (independent re-execution and roots).

Covered with the engine thread answering getPayload (before) and with the front thread (after). Same slots and arrivals as above, three interleaved runs each, 840 slots per row; p50 / p99 in ms:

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

Reseal cost against block size (`--arrival chunks --chunk 100 --pool-blocks 100`, 2 s slots so every chunk gets its own reseal; median of reseals that appended 80-130 transactions; total / root ms):

| gas limit | included before the reseal | before | after |
|---|---|---|---|
| 1G | ~100 | 45.7 / 2.8 | 25.5 / 2.7 |
| 1G | ~2500+ | 51.6 / 17.6 | 25.0 / 6.3 |
| 400M | ~100 | - | 30.5 / 3.0 |
| 400M | ~2500+ | - | 24.8 / 5.9 |

Before, the 400M slots resealed in merged steps of up to 700 transactions (each reseal slower than a chunk interval), so there is no +100 sample. At 40M the block fills at about 400 transactions. Execution of the 100 new transactions (cold reads) dominates both columns. The part that grows with the block is the root: about 2.3× from 100 to 2500 included after, against 6× before. It grows with the cumulative storage of hot contracts the delta touches again. Replaying the eight 400M payloads (370M gas mean) on a fresh engine: 8/8 VALID.

Warm state, isolating the reseal overhead: `tools/bench/trickle.py` over a captured devnet workload, about 2850 transactions per block in batches of 100, with a second engine validating every payload (all VALID). Median reseal of +100 transactions (ms):

| included before the reseal | before | after, exact | after, covered |
|---|---|---|---|
| 0-500 | 0.89 | 1.29 | 1.40 |
| 1000-1500 | 1.38 | 1.64 | 1.70 |
| 2500+ | 1.58 | 1.56 | 1.80 |

Before grows 1.8× with the block, after 1.2× (exact) and 1.3× (covered). On warm, small state the crew costs more than it saves for small blocks; on mainnet state with cold reads it halves the reseal (table above).

Attribute timestamps: once Denim sub-second blocks are active, consecutive blocks can share a second. forkchoiceUpdated therefore accepts attributes whose timestamp equals the head's, as long as it is the Denim schedule's timestamp for the next block; before Denim it must be greater than the head's.

## Ethereum
Experimental and unaudited. Code: `crates/txpool` (the pool), `crates/poolservice` (its queues and workers), `crates/ethbuilder` (order and state root), `crates/ethmaker` (workers and block assembly), `crates/ethereum/src/assembly.rs` (a block that is put together by the rules that also check one), `tools/node/pool.rs` and `ground.rs` (the node's side). What a validator has to know is in [ETHEREUM.md](ETHEREUM.md#validating).

**Before the request.** After each head, threads of low priority run the pool's transactions on its state, sender by sender, for up to three blocks of gas, as if the next block came one slot later with the last fee recipient. Each result keeps what it read and what it writes. The nodes of the state trie above everything written are fetched too, and drafts of the block are put together every 400 ms, so that the trie is there and mostly hashed. The threads stop while the node executes a block from the network.

**At the request** (`forkchoiceUpdated` with attributes):
1. An empty block, with withdrawals and system calls, is there first. From then on there is an answer.
2. The first block with transactions is the last draft, committed again with the timestamp and the randomness of the request, if the fee recipient, the gas limit and the slot were guessed right and the draft holds at least 16 transactions. Without such a draft, and for every block after the first, the pool gives its best transactions, the order is found (below), and the results are committed one after the other. A result counts if everything it read is still so, and no field of the block that it looked at has changed. Otherwise the transaction is executed again, there and then.
3. A second thread takes the storage writes as they are committed, puts them into the trie and hashes it. After the last system call only the accounts are left, and what changed since.
4. The header is sealed. Every 20 ms, if the pool has changed, and once more with a longer search if it has not, a new block is put together. It replaces the old one only if it pays more. That ends when the payload is fetched, or after 12 seconds.

`engine_getPayload` gives the best block so far and does not wait for one that is being improved. One exception: within the first 400 ms after the order it waits for the first attempt with transactions to end, because a consensus client that asks at once would otherwise get the empty block. Clients wait a second for the answer. The answer is already written as JSON then.

**The order.** A block has up to three limits: gas for execution, gas for new state (from Amsterdam on, each as large as the block's gas limit) and blobs. Which transactions to take is a knapsack with three limits, in which the transactions of one sender must stay in their order. `plan.rs` gives each limit a price, found by lowering the bound that the prices imply (Lagrange multipliers). A transaction costs what it uses of each limit times the price, so gas that is not scarce costs nothing. Transactions of a sender that pay more than those before them are joined with them. The best payers per cost go in until nothing fits. After that every limit is tried alone, and exchanges of one sender's transactions for another's are tried if there is time. The bound says how much a perfect choice could pay at most.

The pool hands over the best payers for three blocks of gas (two for a first block without a draft). It knows only their gas limits, which are often a multiple of what they use, so the builder asks for as many times more as the last ones used less, up to 30 times. A transaction counts there as no better than the worst one of its sender before it. A good one behind a bad one can so be missed.

The gas limit of a transaction must fit when it starts, not only what it uses. So one with a high limit and a low use goes in early. The rest is sorted by tip, highest first.

**How far from the best.** An exact search over small invented pools (400 with one limit, 400 with three) says that the first plan pays 0.3% and 0.24% less than the best choice on average, and the longer search 0.27% and 0.15%. It finds the best one in 377 and 391 of the 400. The worst single case loses about 30%: a block that only two or three transactions fit into. For 8,000 transactions the bound proves that no more than 0.7 to 1.8% can be missing.

**Times** (`python3 -I tools/ethbuild/run.py speed ERA MEGAGAS ROUNDS WORKERS`, medians of four to six blocks, eight threads ahead of time, full blocks of transfers, token and pool calls and some heavy contracts):

| from `forkchoiceUpdated` | Prague 60 M gas | Amsterdam 60 M | Prague 200 M | Amsterdam 200 M |
|---|---:|---:|---:|---:|
| empty block | 0.5 ms | 0.7 ms | 1.1 ms | 1.0 ms |
| first full block, 1.5 s after the head | 4.5 ms | 7.2 ms | 10.9 ms | 14.9 ms |
| first full block, at the same moment as a new head | 22 ms | 27 ms | 64 ms | 75 ms |
| an improvement after new transactions | 10 ms | 13 ms | 27 ms | 31 ms |
| `getPayload` in the builder, best block at hand | 1 µs | 1 µs | 1 µs | 1 µs |

- With a draft at hand the time goes into committing the results one after the other: 2.2 of 4.5 ms, 3.3 of 7.2, 6.2 of 10.9, 9.0 of 14.9. The root takes less than 1 ms, since the trie is hashed already. The rest is the empty block that comes first, and the hand-over between threads.
- With a new head at the same moment nothing has run yet. Running the transactions takes 40 to 45% of the time, the root 26 to 35%.
- These are the times of the builder alone, over a small state in memory. Reading a large state from disk comes on top when nothing ran ahead. The way through the socket is not in them either.
- The pool takes in a transaction in about 8 µs on one thread, signature included.
