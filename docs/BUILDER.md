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
