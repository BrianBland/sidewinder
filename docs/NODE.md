# NODE

Machine-oriented. Status of the sync pipeline (`crates/node`, `tools/node`).

## Status
- Works: anchor at reth's Execution checkpoint, EL backfill (elnet, basev0 peers), serial execution (executor), per-block check of gasUsed, receiptsRoot, logsBloom, blobGasUsed against the peer-served header, forward parent-hash chain from the anchor hash.
- Not done: coil-backed state, rootd state root, clnet tip following, Rattle o3 `rattle_binary`, persistence/restart. The driver is a rustc stand-in only.
- State root is NOT verified. Post-state is checked only indirectly: every later block's receipts depend on it.

## Crate `node` (proved, Rust dialect)
- `header::parse_header(raw) -> Option<ExecHeader>`: header RLP fields needed for execution and checks (parent, coinbase, stateRoot, receiptsRoot, bloom, number, gasLimit, gasUsed, timestamp, mixHash, baseFee, blobGasUsed, parentBeaconBlockRoot).
- `state::Backing`: read-only anchor state source (`account`, `storage`, `code` by hash, `block_hash`).
- `state::Overlay<B: Backing>`: implements `evm::Database`. Read-through cache plus all writes since the anchor (accounts, slots keyed by limbs, code, block hashes, wiped-storage set). The backing is never written. `apply(&StateDiff)`: code, then destroyed, then accounts (wipe before slots).
- `sync::process_block(config, overlay, natives, header, hash, body) -> (BlockReport, overlay)`: body -> tx envelopes (`ethwire::decode_block_body`), `executor::execute_block`, compare with header. The diff is applied only when all four checks pass. `BlockReport.receipts` holds (type, success, cumulative gas, log count) per tx for mismatch triage.
- Tests: header vector from mainnet 72131931 (`vectors/gen.py`, self-certified by keccak == block hash), overlay shadowing, destroy/recreate, body split.

## Driver `tools/node` (rustc stand-in)
- `run.py`: builds under `$SW_NODE_DIR` (default `~/work/sidewinder-node/build`), reads `eth_syncing`, refuses to run unless Execution == AccountHashing == StorageHashing == anchor, passes anchor number/hash/timestamp plus bootnodes and trusted peers, re-checks the Execution stage after the run.
- `driver.rs`: single thread. elnet `poll`, tip = max `latest_block` over accepted eth/69 statuses, `start_backfill(anchor+1, min(tip, anchor+count), None)`, executes queued blocks in 30 ms slices between polls. Fetch validation shares the thread, so execution is slow until the fetch completes.
- State source today: `Rpc` backing = lazy `eth_getBalance`/`eth_getTransactionCount`/`eth_getCode`/`eth_getStorageAt` at tag `latest` over one keep-alive socket. Valid only while reth sits in MerkleExecute with plain state frozen at the anchor (history indices end earlier, so `latest` reads plain state). This is an oracle read, a stand-in for the coil snapshot, and it bounds throughput.
- Output lines (tab separated): `I` info, `E number txs gas exec_ms status`, `P` progress every 5 s, `T`/`W` per-tx summary and raw receipts/body on mismatch, `F` final counters. Exit 1 on any mismatch or error; execution halts at the first one.

## Commands
```
python3 -I tools/node/run.py --count 3000 --duration 300 --log ~/work/sidewinder-node/run.log
python3 -I tools/node/run.py --build-only
python3 -I crates/node/vectors/gen.py
SW_RUSTC_DIR=~/work/sidewinder-node/rustc-gate python3 -I tools/rustc_check.py node native
```

## Measured (2026-12-18, shared 32-core box, load 100-180, rustc release, target-cpu=native)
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
1. `Backing` over coil (`Store::account`/`storage`/`code`) once `~/work/coil/mainnet-72131931.READY` exists. The snapshot is 1.3 TB on ext4 (no reflink): no copy. coil opens files `O_RDWR|O_CREAT`, truncates `.code` to the meta length and writes extents directly, so it needs a read-only open mode before pointing it at the original.
2. State root: rootd needs prior blocks committed to the store it reads; with a read-only snapshot that means a private WAL plus never-checkpointed pool, or rootd reading through an overlay.
3. Persist the overlay (restart currently replays from the anchor). Move network polling off the execute thread; prefetch backing reads.
4. clnet tip following with per-block latency; Rattle o3 `rattle_binary`.
