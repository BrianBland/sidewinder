# SCHED

Machine-oriented. Speculative concurrent execution of an ordered tx list (`crates/sched`), the executor hooks it uses, and the builder integration. Numbers at the end.

## Pipeline
```
BlockExecutor (serial journal over D)
  pre-block system calls, leading deposits (serial prefix)
  overlay = capture_writes(journal)            -> MV version 0
sched::speculate_all (N workers, Block-STM)    -> Vec<Option<Speculation>>, Report
commit loop, tx order:
  BlockExecutor::commit(speculation)            validate reads by value against the serial journal, apply writes, credit fees
  else BlockExecutor::execute(raw)              serial fallback, always correct
finish()                                        receipts root over leaves hashed at each commit, StateDiff from the serial journal
```
The serial journal is the only authority for the output. `commit` accepts a speculation only if every value it read equals the committed state, so a scheduler bug costs time, not correctness.

## Executing a stride

During distant genesis backfill the driver can reuse the same committed base for a sequence of blocks (NODE.md). Each block still has its own environment, system calls, deposits, scheduler, transaction ordering, fee settlement and receipt checks. Between blocks the driver folds the journal's final diff into a map keyed by address and plain slot. Both the serving thread and the borrowed worker lens read that map first. A lens holds an immutable reference only for the current block. New code is available by hash, and BLOCKHASH sees earlier blocks in the same stride.

A deletion shadows the account and all its storage. Recreating the account retains that barrier, including for slots no block has written since the wipe. A recreation over nonempty storage in coil goes through the single-block path because coil needs a separate deletion record. At the stride boundary the last value of each surviving write goes through the usual change conversion. Rootd fills in storage roots once for the combined state before the header comparison. The lookahead workers still only warm reads.

## Executor and evm hooks
- `evm::Journal::{set_balance,set_nonce,set_code}` mark the field observed in the read set. Every written field is therefore validated, and "settled value differs from value loaded" is a sound write test. This is the only evm change (3 lines in `journal.rs`).
- `executor::execute_with_fees(.., defer_fee_credits)`: with deferral the four fee credits (coinbase tip, L1 fee vault, base fee vault, operator fee vault) are returned as `FeeCredits` and not applied. `credit_fees` applies them.
- `executor::speculate(machine, context, natives, db, raw, sender) -> (Speculation, db)`: fresh `Journal` per tx, block gas and DA remainders set to the block limit, fees deferred. `Speculation { sender, result, fees, type_byte, gas_limit, reads: evm::ReadSet, writes: Vec<AccountWrite>, codes }`.
- `AccountWrite { address, balance: Option, nonce: Option, code: Option<hash>, cleared, storage }`: per field, present only where the settled value differs from the value loaded. `cleared` is the journal's `storage_cleared` (created or destroyed in the tx).
- `BlockExecutor::commit(speculation) -> bool`: refuses on tx error, block gas remainder, DA remainder or any stale read; otherwise applies writes through the journal API (`mark_created` for created accounts, field setters, `sstore`), credits fees, `end_tx`, pushes the receipt. `overlay` snapshots the journal as writes; `context()` and `base()` expose what workers share.
- `account_read_holds(seen, now, fields)`: masked comparison of balance, nonce and code hash with absent == empty; an existing-but-empty account must match exactly.

## MV memory (`versions.rs`, `memory.rs`, `shared.rs`)
- Version index: 0 = overlay, tx position + 1 otherwise. A reader at version v sees entries with tx < v.
- `Versions`: sorted `Vec<Entry { tx, round, estimate, value: U256 }>`, binary search, one per location.
- Locations: `Balance(a)`, `Credit(a)`, `Nonce(a)`, `Code(a)`, `Cleared(a)`, `Slot(a, key)`. Account fields live in one `AccountCell` per address, slots in a map keyed by (address, key). 64 shards by address bytes, one `Mutex<Shard>` each; an account and its slots share a shard.
- Balance = latest absolute entry below v (else base) + sum of `Credit` entries from that entry's tx up to v. Fee vault and coinbase credits are `Credit` entries: they commute, and a tx that really reads such a balance is validated by value like any other read.
- Slot = latest slot entry below v, unless a later `Cleared` entry of the account shadows it (then zero). `Cleared` lookups are skipped while a global counter of cleared writes is zero.
- Account resolution composes fields over the base account; all fields empty after composition means absent.
- New code is kept by hash in a side list; each worker builds its own `Rc<Bytecode>`.
- `record` replaces a tx's entries and reports whether any location is new; `sweep` drops entries of older rounds; `mark` turns a tx's entries into estimates.

## Scheduler (`scheduler.rs`, pure, one lock)
Block-STM: `execution_index`, `validation_index`, `active`, per-tx `Status { Ready, Executing, Executed, Aborting, Suspended }`, incarnation, dependents.
- `next_task`: validation first while `validation_index < execution_index`, else execution; `Done` iff both indices are past the end and `active == 0`.
- `finish_execution(tx, wrote_new_location)`: resumes dependents (incarnation + 1, lowers `execution_index`); lowers `validation_index` to tx on a new location, else hands back the validation of tx.
- `try_validation_abort` / `finish_validation`: one validator wins the abort, the tx's entries become estimates, `validation_index` drops to tx + 1, the tx is re-executed.
- `add_dependency(tx, blocker)`: false if the blocker has already executed (the caller retries at once).
- Invariants: a Ready tx is at or above `execution_index` or has been handed out; a Suspended tx has an unexecuted blocker below it; estimates exist only for txs that are not Executed.

## Engine (`engine.rs`)
- Workers: `std::thread::scope`, the caller is worker 0, at most one worker per tx. Each has a `Machine`, a `View` (`evm::Database` over MV memory + `StateReader`, own bytecode cache) and a `Lane` (natives plus a taint probe).
- Execute: before a re-execution the previous read set is probed for estimates; a hit suspends the tx on the blocker without running it. An estimate met during execution on an observed field or any slot discards the result and suspends (or retries if the blocker has finished).
- Validate: re-resolve every read at the tx's version; an estimate or a different value aborts.
- Taint: a lane that reports taint, or any read the base could not answer, drops the speculation, and the commit loop executes that tx serially. Lock order: tx slot, then shard or scheduler.
- `StateReader { account, storage, code, block_hash }` returns `None` for state the base does not hold. `ReaderDb` adapts it to `evm::Database` for the serial journal. `SharedNatives` shares one `NativeSet` across lanes.

## Reads during a block (`park.rs`)
- One thread, the caller of `Parked::serve`, owns the store and its IO ring. Workers do not wait for it to learn whether a value is in memory: for the length of `serve` the source lends a `Lens`, a read-only view of the store that any thread may use.
- A worker that finds no cell for a key consults the lens under the lock of the key's shard. `Sight::Held(value)` fills the cell at once. `Sight::Away` marks the cell deferred and posts the key, so a copy can start without waiting for a verdict from the serving thread. Code always goes to the serving thread, because it lives in a file.
- Every shard holds its own clone of the lens and uses it only under its lock. Taking the lens out of all shards therefore proves that no reader is left, which is what `Source::recall` needs before the store may change or reuse pages. `serve` recalls the lens before it returns. When the source reports `starving` (no spare pages left to load into), the serving thread recalls it, lets the source refill, and lends it again.
- Serving loop: take new keys, revisit the waiting keys whose page has landed, start the new ones, poll the ring. `Fetch::Pending(token)` names the page or code span a key waits for, `Source::landed` returns the tokens that completed since the last call, and only their keys are fetched again. Token 0 means "unknown": such a key is revisited after every landing. Hints and `Source::chores` (prefetching pages the state root will need) run in slices of four; when a landing has yet to be handed out, one hint and no chores.

## Runahead (`park.rs`, `shared.rs`; driver `--runahead 1`, `--runahead-alternate 1` = even blocks)
- `Parked::set_ahead(true)` makes a `View` answer `stalls` for a read that needs the base state and is not in a cell. The lens answers a resident read on the spot; only a read that needs IO is posted and starts a copy (see EVM.md, Runahead). Without a lens the worker spins briefly for the serving thread to say which it is.
- The copy reads multi-version memory and cells without blocking. A location whose latest entry is an estimate is unknown; its base read is still posted if no write shadows it. An absent key the lens cannot answer is reserved, posted as a hint, and unknown to the copy.
- Hints use a separate queue, served after the reads that workers wait on. A loop starts at most four new hints, and one when a landing has yet to be handed out, so many hints cannot slow the reads workers wait on. A real read of a hinted key claims it and posts it as an ordinary read; the hint is then no longer polled. When a hinted account lands and it is a contract whose code no worker holds, the serving thread posts the code read as another hint, so a call the copy could not enter is ready when the real run reaches it. Hints nobody claimed are dropped at the end of the block, and their cells are released. A block may have 2,048 unclaimed hints; after that a copy posts nothing until a real read claims one, so a transaction that steers copies into reads it never makes cannot flood the device.
- Before the first transaction runs, `Parked::expect` requests what the block names: every sender, every callee, the callee's code, and the access lists. An account that is already in memory is followed at once to its code, and code that is an EIP-7702 pointer to the account it points at, at most four steps; one that is not in memory is followed when it lands. These are hints like any other: a worker that wants the key claims it, and the rest are dropped with the block. The requests are made by the serving thread itself, so they are in flight while the serial prefix runs.
- Runahead touches no `missing` count, `hits`, read set or published entry. While it is on, patience and miss rounds are off.
- `Parked::ahead_stats`: copies started, work units, guesses, hints posted and used, and the same two counts for hints that needed IO.

## Builder (`builder::build_with`, `builder::Parallel`)
- After the pool heads are scheduled, `Pool::plan` dry-runs the pop order (nonce chains advance as if every candidate were included; no rejection-cache or counter side effects) until the sum of gas limits passes `budget_percent` of the remaining block gas.
- The plan is speculated as one ordered list over the post-sequencer overlay. The selection loop is unchanged except that it tries `commit(speculation)` before `execute`. Order, limits, gates and rejections are the serial builder's, so the built block is the serial builder's block.
- `BuildStats.speculation { planned, workers, executions, aborts, suspensions, tainted, committed, stale }`, `StageNanos.speculate` (inside `exec`).
- poolsim: `WindowDb` holds an `Arc<WindowState>` (`StateReader`); `ProbeLanes` gives each worker a `SimProbe` whose native touches taint. `tools/poolsim/run.py --parallel N --budget-percent P`.

## Limits
- The views answer `has_storage` false: EIP-7610 collision checks are off on Base. With that spec flag on, the parallel path needs a per-account nonzero-slot index.
- A slot loaded before the same tx creates the account keeps its loaded value (as in the journal).
- Value transfers into one hot account conflict (balance read-modify-write inside the interpreter). A blind-increment `add_balance` in the journal would turn them into credits.
- Threads are spawned per block. No pinning, no spinning, a condvar `notify_all` on every scheduler step.

## Measured
rustc release stand-in. The host was shared and overloaded for every run, so parallel wall times are pessimistic and noisy. Per-block best-of-K.

Replay, `tools/replay/replay.py --from 71988786 --to 71990672 --offline --parallel N` (1887 blocks, 61477 txs; serial and parallel output compared as text in the driver, serial compared with mainnet receipts):

| workers | best-of | blocks equal to serial | serial p50 / p99 (us) | parallel p50 / p99 (us) | aggregate speedup | executions/tx | aborts/tx | suspensions/tx | commit fallbacks |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 5 | 1887/1887 | 4859 / 23092 | 5074 / 24476 | 0.96x | 1.000 | 0 | 0 | 0 |
| 8 | 3 | 1887/1887 | 4933 / 22660 | 2342 / 14032 | 1.95x | 1.282 | 0.221 | 0.106 | 0 |
| 4 | 3 | 1887/1887 | 5915 / 28471 | 3471 / 22732 | 1.54x | 1.140 | 0.118 | 0.035 | 0 |
| 16 | 2 | 1887/1887 | 5514 / 25806 | 3110 / 25091 | 1.46x | 1.403 | 0.305 | 0.182 | 0 |
| 31 | 2 | 1887/1887 | 4872 / 20566 | 2652 / 12599 | 1.77x | 1.487 | 0.354 | 0.241 | 0 |

The 4-worker row was re-measured with two replay jobs running; every row was taken on a loaded host. Serial time includes sender recovery, which the parallel path spreads over the workers. Speedup does not grow past 8 workers: aborts and suspensions rise with the worker count and the blocks are small (33 txs on average).

Abort causes at 8 workers: 99.9% contract storage or balance, 0.1% B-20 tokens, none on fee vaults. Share of aborts by account: `d201895832661482f3f0ac2300a5bf47d88bd34c` 17.2% (balance + code fields: value transfers into one contract), `e844701934d9c6085b292e428f41b911cc0b3872` 9.2%, WETH `4200..0006` 6.9%, `61040e143a77f165ba44543af4a079f2c809d14b` 5.1%, `66c4aa1fa656240acf941779272b6ba29038b432` 5.0% (slot 2), USDC `833589fc..2913` 4.8%. Slots 0, 2 and 6 of pool contracts lead the per-location list.

Builder, `tools/poolsim/run.py --from 71989000 --to 71989040 --all-visible --lookahead 10 --repeat 3 [--parallel N]` (22 native-free blocks, 78.5% fill, 265 pool txs per block, re-execution identical 22/22 in every mode, same built gas):

| mode | exec p50 / p99 (ms) | total p50 / p99 (ms) | speculate stage p50 (ms) | planned | committed / included | aborts / planned |
|---|---|---|---|---|---|---|
| serial | 28.3 / 79.5 | 30.7 / 82.2 | - | - | - | - |
| 1 worker | 37.4 / 141.7 | 39.9 / 156.5 | 17.2 | 146 | 0.55 | 0 |
| 8 workers | 106.5 / 469.8 | 108.2 / 501.5 | 38.8 | 146 | 0.55 | 0.197 |

The builder path is correct and currently slower than serial. With one worker the speculate-then-commit path costs 1.3x serial. With eight, on an overloaded host, the speculate stage alone took longer than the whole serial build; candidates from ten blocks contain long same-sender nonce chains, which run as abort chains with a condvar wake per step. 100% fill was not measured.

## Open
1. Wake latency: every scheduler step does `notify_all`. Spin-then-futex, wake-one, and a lock-free task cursor (atomics for the two indices, a status word per tx) come next. They need `sysraw` futex and affinity, which makes that layer unproved: keep `scheduler.rs`, `versions.rs` and `memory.rs` proved and put only wait/wake and pinning behind a small trait.
2. Persistent pinned worker pool, NUMA-local.
3. MV memory layout: per-location version arrays in a `HugeArena`, cache-line aligned, locations pre-hashed once with `keyed`, batched AVX-512 compares for read-set validation. Not started. Measure shard-lock and HashMap cost on a quiet host first.
4. Same-sender nonce chains in the builder plan: execute a chain as one lane.
5. The speculation budget is static (sum of gas limits); at 200%, 45% of included txs were not planned.
6. Sender recovery runs inside the workers; move it to ingest.
7. Re-measure everything on an idle host, with 100% fill in particular.
