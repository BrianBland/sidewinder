# NODE

Machine-oriented. Status of the sync pipeline (`crates/node`, `tools/node`).

## Status
- Works end to end on Base mainnet: anchor = coil snapshot block (72131931), EL backfill (elnet), serial execution, per-block gasUsed/receiptsRoot/logsBloom/blobGasUsed check, coil overlay commit, rootd state root == header stateRoot every block, crash-safe persistence and resume, clnet gossip tip following with EL gap fill.
- The driver is a rustc stand-in (`tools/node`, target-cpu=native); Rattle `rattle_binary` not done.
- Execution: speculative parallel (`--parallel N`, sched; use this to follow mainnet) or serial with prewarm (the flag default, `--parallel 0`; it wins only on chains of dependent transactions, where speculation keeps aborting). Engine API (sequencer and validator) and public JSON-RPC including `eth_call`/`eth_estimateGas` (`executor::Simulator`, reth-compatible estimation).
- Sync from genesis: blocks 0 onward over public peers with every state root checked; docs/STATE.md says how far it has been run.
- Not done: reorg handling beyond parent choice among pending candidates.

## Crate `node` (proved, Rust dialect)
- `header::parse_header(raw) -> Option<ExecHeader>`: header RLP fields needed for execution and checks (parent, coinbase, stateRoot, receiptsRoot, bloom, number, gasLimit, gasUsed, timestamp, mixHash, baseFee, blobGasUsed, parentBeaconBlockRoot).
- `state::Backing`: read-only anchor state source (`account`, `storage`, `code` by hash, `block_hash`).
- `state::Overlay<B: Backing>`: implements `evm::Database`. Read-through cache plus all writes since the anchor (accounts, slots keyed by limbs, code, block hashes, wiped-storage set). The backing is never written. `apply(&StateDiff)`: code, then destroyed, then accounts (wipe before slots).
- `sync::process_block(config, overlay, natives, header, hash, body) -> (BlockReport, overlay)`: body -> tx envelopes (`ethwire::decode_block_body`), `executor::execute_block`, compare with header. The diff is applied only when all four checks pass. `BlockReport.receipts` holds (type, success, cumulative gas, log count) per tx for mismatch triage.
- Tests: header vector from mainnet 72131931 (`vectors/gen.py`, self-certified by keccak == block hash), overlay shadowing, destroy/recreate, body split.

## Driver `tools/node` (rustc stand-in)
- `run.py` builds the driver (cargo, `DIRECT` crates) under `--work`, then runs it. Two state modes:
  - coil (`--coil SNAPSHOT --overlay TOP --roots ROOTD`): `Store::open_overlay` over the read-only snapshot, `follow::CoilBacking`, rootd over the read-only frontier snapshot. Each block: execute, `changes_from_diff`, `commit_block` (coil commit + rootd apply, root compared with header).
  - genesis (`--genesis FILE --datadir DIR`): writes the genesis allocation to a new store under DIR on first use and resumes from the persisted head afterwards. `--until N` stops at block N. Blocks come from peers that keep the whole history (about 28 of the 120 we asked advertise it).
  - rpc (default): lazy `eth_get*` reads at `latest` from a frozen local reth (oracle; slow, historical).
- `--persist PREFIX` (+ `--persist-every N`, default 512): coil sync + rootd incremental frontier persist (`.fpages/.fstate/.fjournal`) + `PREFIX.hashes` (last 1100 `number hash timestamp`). Restart with the same flags resumes: rootd block from a complete `.fjournal`, else `.fstate`; coil unwound to it. `--persist-pace-mb-s R` spreads each background persist at R MB/s (0 = as fast as one write at a time); shutdown or the next persist lifts the limit. `--persist-pace-alternate 1` paces every other persist, for a paired comparison.
- `--follow`: clnet reactor in the loop. Gossip V4 envelopes -> `follow::block_from_envelope` (header keccak == block hash) -> pending map keyed by number, candidate whose parent matches the head wins. Gaps go to elnet `start_backfill_known`; the proven tip is the lowest pending gossip block, else the time estimate head + (wall - head_ts - 2 s) * observed block rate (covers silent gossip), else peers' advertised latest.
- `--recover-threads N`: `node::Recovery` workers recover senders when a block arrives; execution takes them in order.
- `--arena-gb`, `--pool-gb`: rootd arena and coil page pool sizes. `--wrap CMD`: prefix the driver (e.g. `perf record ... --`). `--cl-peer ip:port`: static clnet peer.
- Prewarm (serial path; `--prewarm N` workers, default 8, 0 disables; `--prewarm-rounds R`, default 3): `follow::prewarm_store` simulates every non-deposit, non-transfer tx of the block in parallel against the pre-block state (`executor::Simulator` over `StoreRead`, gas price 0, journal reverted per tx). Accounts and slots read go into the coil hot cache where absent; reads that miss the pool are never recorded as absent but queued as prefetches, and the next round runs once they land. Codes come from a shared mirror filled from the store between rounds.
- Value prediction: each run reports the slots it wrote with start and end values. A tx that writes a slot an earlier tx also wrote is re-run with that slot set to start + the sum of the earlier writers' deltas in tx order, so counters, cursors, nonces and balances reach the keys serial execution will read.
- Precompile memo (`precompiles::memo`, enabled with prewarm): sharded table keyed by (precompile, fork rank, full input) holding gas used and output for pure precompiles; a hit counts only when the recorded gas fits the call's limit. Prewarm computes distinct inputs in parallel; serial execution hits them.
- Analyzed bytecode is cached across blocks by code hash (`node::CodeCache`, two generations, 512 MB budget).
- Output lines (tab separated): `I` info, `E number txs gas exec_ms status`, `G number txs exec_ms receive_to_commit_ms slot_to_commit_ms` (gossip blocks), `P` progress every 5 s, `C` clnet counters every 5 s, `T`/`W` mismatch triage, `H` per-block phases (exec, root, commit, misses, rounds, io, `ck` checkpoint phase, `crec` / `capply` log record and page apply inside the commit, `relaid` accounts whose moved storage still waits for its check), `F` final counters (incl. `F prewarm`: rounds, runs, chained re-runs, misses, fetched, memo hits). Execution halts at the first mismatch or error.

## Commands
```
python3 -I tools/node/run.py --genesis base.json --datadir D --until 10000000 --parallel 4 --quiet
python3 -I tools/node/run.py --coil SNAP/coil --overlay R/coil --roots ROOTD/state --anchor 72131931 --count 2000 --pool-gb 4 --quiet
python3 -I tools/node/run.py --coil SNAP/coil --overlay R/coil --roots ROOTD/state --persist R/rootd --count 1000000 --duration 3600 --pool-gb 16 --quiet --follow
python3 -I tools/node/run.py --build-only
python3 -I crates/node/vectors/gen.py
```

## Measured (2026-12-18, loaded shared host, rustc release, target-cpu=native)
- Run A: anchor 72131931, 300 s budget. 1270 consecutive blocks 72131932..72133201 verified (gas, receipts root, bloom, blob gas), 44286 txs, 6285.0 Mgas, 0 mismatches.
- Wall: 4.3 blocks/s, 21.3 Mgas/s. Execute loop 288.2 s, of which 261.3 s inside 208966 backing RPC calls (1.25 ms each under load). Excluding backing reads: about 27 s, about 47 blocks/s, about 233 Mgas/s (derived, not separately timed).
- Backing reads: 19773 accounts, 149647 slots, 4374 codes.
- Run B: `run.py --count 10000 --duration 1440 --quiet`. 10000/10000 consecutive blocks 72131932..72141931 verified (head hash `0x488e1477...0e91b1`), 317810 txs, 47166.3 Mgas, 0 mismatches. Fetch 10000 blocks in 16.9 s. Wall 1432 s: 7.0 blocks/s, 33.0 Mgas/s. Execute loop 1418.0 s, of which 1278.3 s in 968151 backing RPC calls; excluding them about 140 s, about 72 blocks/s, about 338 Mgas/s (derived). Backing reads: 82269 accounts, 721344 slots, 9260 codes. Oracle Execution stage unchanged after the run.
- Peer tip during run B: 72292058 (about 150k blocks ahead); not reached.

## Mismatch found and fixed
- Block 72131933 tx 16 (to `0x278d858f05b94576c1e6f73285886876ff6ef8d2`): gas 364404 computed vs 366904 in the peer receipt (-2500 = cold 2600 - warm 100), same logs.
- Cause: `impl NativeSet for BaseNatives` (crates/native) did not override `prewarmed` or `run_native`. The trait default `prewarmed = contains` made every B-20 token address (here `0xb2000000000000000000002d0ba3164cc74f58b7`) warm at first access. The default `run_native` also dropped `gas_refund` and passed `call.address` as the native target, losing the delegate-call rejection.
- The replay harness never saw it because `tools/replay/driver.rs` wraps the natives in its own `NativeProbe` with the correct overrides.
- Fix: both methods implemented on `BaseNatives` (fixed warm list; target/storage address split; refund passed through). Regression test `mainnet_token_address_is_native_but_not_prewarmed`.

## Next
1. rootd off the critical path: root pipelined during execution, trie-input prefetch at SSTORE, incremental updates inside bottom cells, level-batched wide keccak; target is under 1 ms added after the last tx even when it is a gas-cap tx of cold writes (bench: `tools/rootd/worst.py` key files with `tools/rootd/run.py bench`).
2. Parallel startup verification of the rootd snapshot (chunk sums are independent).
3. Inbound clnet reachability (CL mesh starves behind NAT; most op-nodes refuse at their connection limit).
4. Rattle o3 `rattle_binary` replacing the rustc stand-in.
