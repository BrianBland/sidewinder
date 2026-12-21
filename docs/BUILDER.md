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
          [seal] header, receipts root (HashBuilder), bloom, block hash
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

At 400M, seal_finish (receipts root) was the largest seal term; receipts and transactions roots now overlap finish and finalize, and trie roots hash leaves and each branch level in keccak lanes.

## Engine API mode (`tools/node`, `--engine-port P`)
The driver serves the OP engine API on 127.0.0.1:P with JWT auth (`--engine-jwt FILE`), over coil + rootd at the anchor, instead of following peers. `--engine-parent HEX` carries the anchor header RLP (run.py encodes it; the driver checks it hashes to the anchor).
- `engine_forkchoiceUpdatedV3` with attributes builds at once (sequencer txs from attributes, `noTxPool`, gas limit, EIP-1559 params, min base fee), seals with rootd and stores the payload under the spec payload id. The sealed rootd state stays applied; a later build, a foreign payload or shutdown reverts it first. Head mismatch: SYNCING.
- `engine_getPayloadV4` returns the stored envelope (block value = priority fees).
- `engine_newPayloadV4` checks the block hash and moves the head to the child. A payload this engine built commits the build's state diff; if it is the sealed one, the rootd apply from sealing and its change set (with storage roots) are reused, so import is the coil commit alone; any other payload executes through the follower path (`coil_block`). A payload whose parent is a known block other than the head is kept as a side block (ACCEPTED); unknown parent: SYNCING. Failure: INVALID with the parent as latest valid hash.
- Reorgs: the engine keeps the canonical blocks above the finalized block, at most 64. forkchoiceUpdated to a canonical ancestor or to a side block walks back to the fork point, unwinds each block (`coil::Store::unwind_changes` returns the restored values of every key the block touched; rootd applies them and must land on the parent's state root), returns the unwound user txs to the pending set and moves the blocks to the side set, then executes the side chain forward. Unwound blocks can be re-adopted the same way. A finalized hash in the window drops every block up to it and the side blocks at or below its height; a safe or finalized hash that names a side block is rejected with -38002 (Invalid forkchoice state).
- `eth_sendRawTransaction` (also on the engine port) adds to the pending set: sender recovered once at ingest, duplicates by hash ignored. Each build rebuilds a `builder::Pool` from the pending set unless `noTxPool`; import drops included txs; entries expire after 64 blocks. `--shadow-order` sets the plan order (default insertion).
- Prewarm (`--engine-warm 1`, default): when the server is idle and txs arrived since the last pass, build the pending set on the head with guessed attributes (next timestamp from the Denim schedule, head's randao, fee recipient, gas limit and EIP-1559 params; the head's L1 info deposit with the sequence number advanced, plus the Denim base-time deposit for the next block; import reports whether the guess matched: 196 of 199 blocks exact, the rest at L1 origin changes), hint rootd with the written keys and drain the prefetches. Each pass keeps its speculations, keyed by tx hash. Passes are incremental: kept speculations enter the crew as already executed (`Speculator::speculate_known`; sched records their writes, credits and deltas at their batch positions and marks them executed), so only new arrivals execute, they read through earlier transactions' effects, and validation re-executes any kept entry a predecessor invalidated. The forkchoiceUpdated build hands the kept set in the same way; when every planned tx is kept the crew is skipped and commit validates. The stash is cleared on import.
- Speculations carry a context stamp (`executor::ContextStamp`): fork, spec, L1 fee parameters, base fee, coinbase and gas limit always; number, timestamp, prevrandao and blob base fee only if the transaction read them (the journal marks BLOCKHASH/NUMBER, TIMESTAMP including native token deadlines, PREVRANDAO, BLOBBASEFEE). `BlockExecutor::commit` refuses a speculation whose stamp does not admit the block's context, so a wrong guess costs a re-execution, never a wrong block. The build line reports `reused`, `committed`, `stale` and `unstamped`.
- Open payload: forkchoiceUpdated with attributes builds once and keeps the payload open; every arrival until the next import reseals it (`cause extend`: full build with the exact attributes, the kept speculations of earlier reseals committed and the new arrivals speculated, then roots), and getPayload hands out the latest seal, resealing first only if a transaction arrived since (`cause get`). Reseals are not bounded: exact inclusion means getPayload would have to do the same work. Idle passes on guessed attributes run only while no payload is open.
- Idle passes are bounded: 4 ms from the crew's start, after which no new execution starts (`sched` deadline) and parked reads give up (`Parked::set_cutoff`); the abandoned reads stay posted and keep warming the page pool, and the next pass picks the transaction up again. Not yet: preempting a pass the moment forkchoiceUpdated arrives (the bound caps the delay instead).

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
