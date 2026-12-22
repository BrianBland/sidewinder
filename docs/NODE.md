# NODE

Machine-oriented. Status of the sync pipeline (`crates/node`, `tools/node`).

## Status
- Works end to end on Base mainnet: anchor = coil snapshot block (72131931), EL backfill (elnet), execution (serial or parallel, below), per-block gasUsed/receiptsRoot/logsBloom/blobGasUsed check, coil overlay commit, rootd state root == header stateRoot every block, crash-safe persistence and resume, clnet gossip tip following with EL gap fill.
- The driver is a rustc stand-in (`tools/node`, target-cpu=native); Rattle `rattle_binary` not done.
- Execution: speculative parallel (`--parallel N`, sched; use this to follow mainnet) or serial with prewarm (the flag default, `--parallel 0`; it wins only on chains of dependent transactions, where speculation keeps aborting). Engine API (sequencer and validator) and public JSON-RPC including `eth_call`/`eth_estimateGas` (`executor::Simulator`, reth-compatible estimation).
- `--jit N`: compile contract code to x86-64 once a block of it has been visited N times (JIT.md; off by default). `--jit-mb` bounds the memory for it. `J` lines, printed about every five seconds and at exit, report contracts, how many of them have tables in code memory (`furnished`), traces, trace bytes, blocks turned away because the memory was full (`crowded`), memory used and compile time.
- Sync from genesis: blocks 0 onward over public peers with every state root checked; docs/STATE.md says how far it has been run.
- Follows L1 as well (`--l1`): safe and finalized heads, sequencer and L1 reorgs, building from L1 when gossip stops.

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
- `--rpc-listen [ADDR:]PORT`: JSON-RPC in `--coil` and `--genesis` mode, on its own threads (RPC.md). `rpc_service.rs` gets each committed block, rewind and checkpoint through a channel.
- `--recover-threads N`: `node::Recovery` workers recover senders when a block arrives; execution takes them in order.
- `--arena-gb`, `--pool-gb`: rootd arena and coil page pool sizes. `--wrap CMD`: prefix the driver (e.g. `perf record ... --`). `--cl-peer ip:port`: static clnet peer.
- Prewarm (serial path; `--prewarm N` workers, default 8, 0 disables; `--prewarm-rounds R`, default 3): `follow::prewarm_store` simulates every non-deposit, non-transfer tx of the block in parallel against the pre-block state (`executor::Simulator` over `StoreRead`, gas price 0, journal reverted per tx). Accounts and slots read go into the coil hot cache where absent; reads that miss the pool are never recorded as absent but queued as prefetches, and the next round runs once they land. Codes come from a shared mirror filled from the store between rounds.
- Value prediction: each run reports the slots it wrote with start and end values. A tx that writes a slot an earlier tx also wrote is re-run with that slot set to start + the sum of the earlier writers' deltas in tx order, so counters, cursors, nonces and balances reach the keys serial execution will read.
- Precompile memo (`precompiles::memo`, enabled with prewarm): sharded table keyed by (precompile, fork rank, full input) holding gas used and output for pure precompiles; a hit counts only when the recorded gas fits the call's limit. Prewarm computes distinct inputs in parallel; serial execution hits them.
- Analyzed bytecode is cached across blocks by code hash (`node::CodeCache`, two generations, 512 MB budget).
- Output lines (tab separated): `I` info, `E number txs gas exec_ms status`, `G number txs exec_ms receive_to_commit_ms slot_to_commit_ms` (gossip blocks), `P` progress every 5 s, `C` clnet counters every 5 s, `T`/`W` mismatch triage, `H` per-block phases (exec, root, commit, misses, rounds, io, `ck` checkpoint phase, `crec` / `capply` log record and page apply inside the commit, `relaid` accounts whose moved storage still waits for its check), `F` final counters (incl. `F prewarm`: rounds, runs, chained re-runs, misses, fetched, memo hits). Execution halts at the first mismatch or error.

## One command (`./sidewinder`, `tools/node/launch.py`)
[QUICKSTART.md](QUICKSTART.md) is the page for someone running it for the first time; this section is what the launcher does.
- `./sidewinder run --datadir DIR [--network base-mainnet|base-sepolia]`: builds the driver under `target/node` (`--work`), unpacks `fixtures/<network>/genesis.json.gz` into DIR after checking its SHA-256 (the driver then checks that the genesis block hashes to the chain's), and runs genesis mode with `--follow`, no time or block limit, `--graceful`, and sizes taken from the machine (`launch.sizing`): `--parallel` cores/4 within 2..8, `--pool-gb` RAM/4 up to 16, `--value-mb`, `--sieve-mb`, `--jit 16 --jit-mb`. With the 512 MB code cache these never take more than half of RAM, and a cgroup limit counts as RAM. `--arena-gb` is three quarters of RAM up to 48: address space, used as the state grows. A flag on the command line overrides its default and every `run.py` flag passes through. `--until N` syncs to N and stops instead of following.
- With `--coil S --overlay O --roots R` it starts from a snapshot as `run.py` does and persists to `rootd` beside the overlay (Snapshots, below). `./sidewinder import` and `./sidewinder frontier` run `tools/import/run.py` and `tools/rootd/run.py frontier`.
- `--graceful` (driver): SIGINT and SIGTERM are blocked and polled once per turn of the loop (`sysraw::signal`); the node leaves the loop and takes the normal exit path (persist, final checkpoint, saves). The launcher sends SIGTERM at the first interrupt and SIGKILL at the second. Without the flag a signal kills the driver as before.
- Bootnodes come from `fixtures/<network>/bootnodes.txt` unless the file `SW_BASE_CHAINS` names exists. `SW_TARGET_CPU` (default `native`) sets `-C target-cpu` for the driver.
- While the head is 4,096 blocks or more behind (`FAR_GOSSIP`), gossip blocks are not kept; the highest number seen stands in as the proven tip. Before, every gossip block of a long sync stayed in memory until the head reached it. L1 derivation starts only within that distance of the tip.
- `DIR/LOCK` (flock) and `DIR/network` keep a second node or another network out of a datadir. Everything the driver prints goes to `DIR/sidewinder.log`, moved to `.1` at 256 MB.
- `./sidewinder check [--datadir DIR]` (`tools/node/preflight.py`; `run` does it first, `--no-check` skips it): one line each for platform, CPU features, kernel, io_uring (a ring is really set up), open files, memlock, memory, disk (free space and a direct I/O open in DIR), Rust and clock (`adjtimex`). `ok`, `warn` or `FAIL` with what to do; any `FAIL` stops `run` before it builds.
- Output (`tools/node/status.py`): the launcher shows one line every five seconds (`--status-every`), made from the `P`, `C`, `G` and `S` lines: head, distance to the highest block a peer has named, blocks and Mgas per second since the last line, execution and gossip peers, safe and finalized heads once L1 is read, resident memory. `I`, `R` and failed `E` lines become sentences. When the node ends it says why: asked to stop, a block that did not reproduce (`F halted`), killed, or died with its last stderr lines. `--raw` prints the driver's lines as `run.py` does. The driver's own output is unchanged.
- Tests: `python3 -I tools/node/launch_test.py`, `preflight_test.py`, `status_test.py` (sizes, flags against the driver's parser, bundled files, stopping, with a stand-in for the node).

## Snapshots: starting from a reth database instead of from genesis
For someone who holds a reth database of Base, for instance the snapshot Base publishes, unpacked. Four steps; each says what it wrote and what to run next. `./sidewinder import --help` and `./sidewinder frontier --help` print the same in more detail.

1. **Bring reth to rest on the database.** Start it on the unpacked snapshot without its consensus client (op-node or base-consensus). Alone it has nothing to import, stays at its last block N and answers JSON-RPC. The importer needs reth's `AccountHashing` and `StorageHashing` stage checkpoints at N, which is where a cleanly stopped node stands.
2. **Import the state**: `./sidewinder import --db RETH/db/mdbx.dat --rpc http://localhost:8545 --out SNAP`. It reads the MDBX tables `HashedAccounts`, `HashedStorages`, `Bytecodes` and `StageCheckpoints` read-only (`crates/mdbx`, `crates/import`), writes `SNAP/mainnet-N/coil.*`, then reads every entry back, recomputes the state root and compares it with the header of block N. `RESULT ok` and a file `SNAP/mainnet-N.READY` mean the snapshot is checked; anything else means it is not, and the node should not be started on it. If reth moved during the pass the importer notices (`stability`) and the result is void.
3. **Build the frontier**: `./sidewinder frontier --store SNAP/mainnet-N/coil --out SNAP/rootd-N/state`. One pass over all accounts and slots; writes `state.frontier` and `state.rootd`, the upper levels of the state trie that the node holds in memory, and refuses to keep them unless their root is the one in `.READY`.
4. **Start the node**: `./sidewinder run --coil SNAP/mainnet-N/coil --overlay NODE/coil --roots SNAP/rootd-N/state --anchor N --rpc http://localhost:8545`. The first start asks the RPC for the header of N and the 256 block hashes before it (any Base RPC with history will do; reth can be stopped afterwards). Later starts need neither `--anchor` nor `--rpc`: the node resumes from `NODE/rootd.*`. The snapshot is opened read-only; everything the node writes goes under `NODE`. From N it fetches blocks from peers, executes them and follows the chain like a genesis start.

What it costs, in round terms, for Base mainnet's state of late 2026 (733 million accounts, 8.7 billion storage slots):
- Disk: about 1.5 TB for the snapshot (1.4 TB of pages, 0.1 TB of contract code) beside reth's own database, which must stay until the import has been checked, plus 20 GB for the frontier. NVMe; the store uses direct I/O. The overlay under `NODE` grows with the chain after N.
- Time: the import is hours, not days, on a machine with many cores and fast disks, and is limited by reading reth's database; the frontier pass is under an hour. Catching up from N to the tip depends on how old the snapshot is.
- Memory to run on it: the frontier (20 GB) is held in RAM beside the page cache of the store, so 64 GB is the practical floor for mainnet. `./sidewinder check` says what this machine has.

What was run: the import and the frontier build once each on Base mainnet at block 72,131,931, where the node has followed since. The `frontier` command and a snapshot start through `./sidewinder run --coil` were tried end to end on a small snapshot (the genesis state, then 90,000 blocks with a stop and a resume in between), not again at mainnet size. Only one database was ever read, written by reth with its state tables in MDBX; other layouts and pruning settings were not tried.

- `tools/import/run.py`: `--db`, `--rpc`, `--out`, `--name`, `--block`, `--build-only`; other flags go to `tools/import/driver.rs` (`--threads`, `--mode all|import|verify|spot`). Defaults from the environment: `SW_RETH_MDBX`, `SW_BASE_RPC`, `SW_COIL_DIR`, `SW_IMPORT_DIR`; `SW_TARGET_CPU` for the build. A node that reports no sync is taken at `eth_blockNumber`; the importer still checks the checkpoints itself.
- `tools/rootd/run.py frontier`: the `bench` mode of `tools/rootd/driver.rs` with no blocks to apply, `--save 1`, account leaves 1 and storage leaves 8 as the node loads them. `--account-hint N` (the account count the importer printed) saves the counting pass; without it the tree is sized by counting, which also fits small states.
- `tools/node/run.py --anchor 0` is a valid anchor now (it was read as "not given").

## Following without trusting the sequencer (`--l1 URL --l1-beacon URL`)
- `l1rpc` (crate) reads an L1 execution node (`eth_getBlockByNumber`, `eth_getBlockReceipts`) and a beacon node (blob sidecars) and rebuilds what they claim: the header must hash to the block hash, the transactions and receipts must give the header's roots. A lying execution node is caught unless it invents a whole chain (L1 consensus itself is not checked). Every blob is checked against its KZG commitment, and the commitment against the versioned hash in the transaction (`kzg::Committer`: all blobs of an L1 block in one multiplication over the 4,096 ceremony points), so the beacon node is not trusted either.
- `derive` turns the batches into payload attributes. `safehead::Follower` compares each with our block at that height: equal advances the safe head; different, or missing, asks for a block built from those attributes. It keeps a mark per L1 block, so an L1 reorg takes back exactly the blocks the lost L1 blocks proved, and finality follows the L1 block that carried the batch.
- `tools/node/l1.rs` runs all of this on its own thread (`l1`). `tools/node/keeper.rs` is the main loop's side: the trail of recent blocks, requests for older ones, and the decision to go back.
- Start: once caught up, the node fetches the last 10,800 headers below its head by hash and assumes the block 9,000 below the head is safe (30 minutes at 200 ms). The first batch that extends that chain confirms the assumption, because a batch names its parent's hash. Nothing is persisted: a restart repeats this, about two minutes.
- A block L1 contradicts: go back to its parent (`rewind_to`, root checked), build the block from the attributes with the normal builder, execute and check it like any other. If a batch's transactions cannot run, the block is built from its deposits alone (Holocene rule).
- No gossip for 10 s while L1 has more blocks: the node builds them from L1. `--l1-only 1` does this always and opens no gossip connections.
- Sequencer reorgs: when signed blocks stop extending our head, the node fetches their ancestors by hash, finds the last shared block and switches, never below the safe head or a block L1 made us build. `coil` keeps 16,384 blocks of undo in follow mode.
- Lines: `S number hash l1 finalized behind` whenever L1 has nothing new, `R` for every change of course, `I l1_start`.
- Drills: `--l1-doubt N` treats every Nth safe block as wrong, so it is unwound and rebuilt, and must come out with the same hash; `--stray-every N` commits four blocks of our own making at every Nth height and must find the way back to the real chain.
- `tools/safehead/run.py` checks derivation alone against blocks fetched from peers, without any state.
- Going back survives a crash at any point (`rewind_to`): `coil::Store::undo_changes` reads what the undone blocks changed without touching the store, `rootd` applies that, and if the persisted frontier was newer it is written again at the older block, all before the store unwinds. So the store is never behind the persisted frontier, and a start unwinds the store to it as after any crash. 256 blocks at a time. `--rewind-crash 1|2` kills the process before or halfway through the store's part.

## Commands
```
python3 -I tools/node/run.py --genesis base.json --datadir D --until 10000000 --parallel 4 --quiet
python3 -I tools/node/run.py --genesis base.json --datadir D --count 100000000 --parallel 4 --quiet --rpc-listen 8545
python3 -I tools/node/run.py --coil SNAP/coil --overlay R/coil --roots ROOTD/state --anchor 72131931 --count 2000 --pool-gb 4 --quiet
python3 -I tools/node/run.py --coil SNAP/coil --overlay R/coil --roots ROOTD/state --persist R/rootd --count 1000000 --duration 3600 --pool-gb 16 --quiet --follow
python3 -I tools/node/run.py --coil SNAP/coil --overlay R/coil --roots ROOTD/state --persist R/rootd --count 1000000 --duration 3600 --pool-gb 16 --quiet --follow --l1 http://127.0.0.1:8545 --l1-beacon http://127.0.0.1:5052
python3 -I tools/node/run.py --build-only
python3 -I crates/node/vectors/gen.py
```

## Measured on the first day (2026-12-18, rustc release, target-cpu=native; state read over RPC from another node, serial execution: not how the node runs now)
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
