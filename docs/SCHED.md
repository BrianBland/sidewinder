# SCHED

Machine-oriented. Speculative concurrent execution of an ordered tx list (`crates/sched`), the executor hooks it uses, and the builder integration. Numbers at the end.

## Pipeline
```
BlockExecutor (serial journal over D)
  pre-block system calls, leading deposits (serial prefix)
  overlay = capture_writes(journal)            -> MV version 0
sched::speculate_all (N workers, Block-STM)    -> Vec<Option<Speculation>>, Report
  meanwhile the caller settles in order: a finished speculation is committed, a conflicting one is executed again directly
commit loop, tx order, for what is left:
  BlockExecutor::commit(speculation)            validate reads by value against the serial journal, apply writes, credit fees
  else BlockExecutor::execute(raw)              serial fallback, always correct
finish()                                        receipts root over leaves hashed at each commit, StateDiff from the serial journal
```
The serial journal is the only authority for the output. `commit` accepts a speculation only if every value it read equals the committed state, so a scheduler bug costs time, not correctness.

## Executing a stride

During distant genesis backfill the driver can reuse the same committed base for a sequence of blocks (NODE.md). The stride is cut into groups of at most 2,048 transactions. For a busy group, `execute_stride` numbers transactions across block boundaries and runs one board on the crew. Each transaction selects the environment, L1 attributes and native set of its own block. A worker switches lanes on a block change and replaces its machine on a spec change. The driver has checked the parent links, so each child supplies the hash of its parent before any worker starts. The board can predict writes across blocks. Its base remains the store before the stride. A value that a run read from this base needs no second look at the store when the run is committed: only what the stride itself has written since can have changed it (`Database::basic_since`, `storage_since`).

The caller commits transactions in order while the workers run the later ones. It opens a fresh `BlockExecutor` for each block on an overlay of all earlier final diffs and block hashes. This runs deployments and system calls in order. The board can miss their effects. Every speculation, including every deposit, goes through `commit` against the current journal. A missing or rejected result runs again there. Gas limits, fee credits and the storage seen by each new journal follow the same order as in serial execution. Threads beside the caller turn the accepted outcomes of each block into receipts, blooms and a root and compare them with the header. The caller waits for the verdict on every block of a window before it commits the window; if one is wrong, it takes back the state root it may have applied by then. Only the caller publishes state.

What would keep the workers waiting between two groups happens beside them (`tools/node/aides.rs`). One thread recovers the senders that are still missing, builds the board of the next group (`Plan`) and asks for the accounts and slots its transactions name, so that they are on their way from the disk before the group starts. One folds the final diff of every block into a map keyed by address and plain slot. The serving thread and the workers' lens read that map first. It exists twice: while a group reads one copy, the thread writes the other; between groups the two change places, and the thread repeats on the older copy what it missed. A lens keeps its copy only for the current group. New code is available by hash, and BLOCKHASH sees earlier blocks in the same stride. The workers free the board of the group before.

A deletion shadows the account and all its storage. Recreating the account retains that barrier, including for slots no block has written since the wipe. A recreation over nonempty storage in coil goes through the single-block path because coil needs a separate deletion record. At the stride boundary the last value of each surviving write goes through the usual change conversion. Rootd fills in storage roots once for the combined state before the header comparison. The lookahead workers still only warm reads.

## Executor and evm hooks
- `evm::Journal::{set_balance,set_nonce,set_code}` mark the field observed in the read set. Every written field is therefore validated, and "settled value differs from value loaded" is a sound write test. This is the only evm change (3 lines in `journal.rs`).
- `executor::execute_with_fees(.., defer_fee_credits)`: with deferral the four fee credits (coinbase tip, L1 fee vault, base fee vault, operator fee vault) are returned as `FeeCredits` and not applied. `credit_fees` applies them.
- `executor::speculate(machine, context, natives, db, raw, sender) -> (Speculation, db)`: fresh `Journal` per tx, block gas and DA remainders set to the block limit, fees deferred. `Speculation { sender, result, fees, type_byte, gas_limit, reads: evm::ReadSet, writes: Vec<AccountWrite>, codes }`.
- `AccountWrite { address, balance: Option, nonce: Option, code: Option<hash>, cleared, storage }`: per field, present only where the settled value differs from the value loaded. `cleared` is the journal's `storage_cleared` (created or destroyed in the tx).
- `BlockExecutor::commit(speculation) -> bool`: refuses on tx error, block gas remainder, DA remainder or any stale read; otherwise applies writes through the journal API (`mark_created` for created accounts, field setters, `sstore`), credits fees, `end_tx`, pushes the receipt. `overlay` snapshots the journal as writes; `context()` and `base()` expose what workers share.
- A plain transfer takes a short path (`executor/lane.rs`), wherever `execute` or `execute_trailed` gets a known sender: exactly 21,000 gas, no data, a value, two different accounts without code, not a precompile or native. `types::transfer_of` reads it without building a `Transaction`; anything it does not recognise goes to the decoder. The L1 fee factor and the operator fee are worked out once per block (`l1fee::Tariff`), FastLZ runs once instead of twice, and no frame, undo log or warmth is needed, because nothing can fail after the checks. What the four fee collectors are owed is summed up and credited before anything else touches the journal; until then their balances are only too low, so a transfer they could not pay for goes the long way and gets the exact answer. Every other case, and every refusal, is left to `execute_with_fees`. The test `transfers_in_the_short_lane_end_as_in_the_general_path` runs both on random transfers and compares errors, published changes, receipts and state.
- `account_read_holds(seen, now, fields)`: masked comparison of balance, nonce and code hash with absent == empty; an existing-but-empty account must match exactly.

## MV memory (`timeline.rt`, `view.rt`, `cell.rt`, `versions.rs`, `memory.rs`, `shared.rs`)
- Version index: 0 = overlay, tx position + 1 otherwise. A reader at version v sees entries with tx < v.
- `Versions`: a `Timeline`, which is a sorted `Vec<Entry { tx, round, estimate, delta, value: U256, start }>` with binary search, one per location; its operations are proved (docs/PROOFS.md). `start` is the value a slot had when the transaction that wrote it began.
- Locations: `Balance(a)`, `Credit(a)`, `Nonce(a)`, `Code(a)`, `Cleared(a)`, `Slot(a, key)`. Account fields live in one `Cell` per address (64 shards by address), slots in a map keyed by (address, key) (256 shards by a keyed hash of both, so the slots of one busy contract do not share a lock). Each shard is an `RwLock`; readers do not exclude each other. An account and its slots are recorded one after the other, not in one step: a reader that sees half of a write fails its validation, like any reader that came too early.
- `Written`: a bitmap of 65,536 bits, set by a keyed hash before a location's first entry is recorded. A read of a location whose bit is clear takes no lock at all.
- `Ground`: each worker keeps the pre-block accounts and slots it has read. They do not change during the block, so a repeated read, a validation or a second run asks no shared structure for them.
- Balance = latest absolute entry below v (else base) + sum of `Credit` entries from that entry's tx up to v. Fee vault and coinbase credits are `Credit` entries: they commute, and a tx that really reads such a balance is validated by value like any other read.
- Slot = latest slot entry below v, unless a later `Cleared` entry of the account shadows it (then zero). `Cleared` lookups are skipped unless that account was cleared in this block (one counter and one bit filter). A touched account that never existed leaves no write at all.
- Account resolution composes fields over the base account; all fields empty after composition means absent.
- A sender's nonce is foretold: before any worker starts, `Board::new` writes the nonce of each sender's next transaction as the `Nonce` entry of the one before it (`types::nonce_of` reads it from the encoded transaction). The sender's balance is a floor and a credit already, so transactions of one sender run side by side. The entry is replaced when its transaction executes, stays certain through aborts and early rounds, and the commit checks every read as always, so a foretelling that is wrong (an authorization that raises the nonce again) costs a serial execution. A transaction whose follower's nonce cannot be read, or whose sender is unknown, still holds its follower back.
- New code is kept by hash in a side list; each worker builds its own `Rc<Bytecode>`.
- A slot that grows by steady steps is foretold (a counter, an index, a total supply, the number of the next token). A transaction that runs again from another starting value and changes the slot by the same amount shows that the amount does not depend on the start: from then on the slot `climbs`. A reader of such a slot gets the last committed value plus the changes of the transactions between that and itself (at most 256), instead of the last value written:
  - of one that has run, what it did, also when the run was aborted: the change of an aborted run is the best guess for the next one, so the reader does not wait;
  - of one that has not run yet, what the last call of the same function did (`Cast`: contract and selector of each transaction, and which have run).
- One transaction that changes the slot by a different amount from another start, or writes the same value from both, ends this for the block (`Trend`). The slots that climb and the steps of up to four functions each go on to the next block (`Climbers`, at most 256 slots, dropped after 64 blocks without a write), so there the first run already starts from the right values. The commit compares every read with the real value as always: a wrong forecast costs a run and never a result.
- `record` replaces a tx's entries; `sweep` drops entries of older rounds; `mark` turns a tx's entries into estimates. Each reports the keys of the places where a later reader could now see something else. A new entry that says what was foretold is not one of them.

## Who has to be checked again (`pages.rt`, `naming.rt`; `ledger.rs`, one lock)
A finished run is checked again only if something it read has changed since. The ledger holds, per transaction, a small filter of what its last run read (32 bits a read, three of them set), and a list of notes: who touched which keys, in order.
- A run remembers how long the list was when it began. When it ends, `finish` compares the notes that came later, of earlier transactions, with its own filter. A hit means it was overtaken, and the worker checks it at once.
- `finish` then adds the keys the run itself touched, and names the later finished runs whose filter holds one of them. Those are doubted, and the scheduler hands them out for a check.
- Aborts and what the caller does itself are noted in the same way (`note`).
- The filter leaves out balances that were only compared with a floor, and a wrong hit costs one check. Nothing rests on the ledger: the commit compares every read by value in any case.

## Scheduler (`scheduler.rs`, pure, one lock)
Block-STM: `execution_index`, `validation_index`, `active`, `kept`, per-tx `Status { Ready, Executing, Executed, Aborting, Suspended, Settled, Kept }`, incarnation, dependents.
- `next_task`: first the doubted transactions below `execution_index`, else execution; `Done` iff both indices are past the end, `active == 0` and no kept transaction is left.
- `doubt(tx)`: marks a transaction for a check and lowers `validation_index` to it. The mark goes away when the check or a new run is handed out.
- `finish_execution(tx, incarnation, overtaken, readers)`: resumes dependents (incarnation + 1, lowers `execution_index`), doubts the readers, and hands back the validation of tx if it was overtaken or doubted while it ran.
- `try_validation_abort` / `finish_validation`: one validator wins the abort, the tx's entries become estimates, those who read them are doubted, the tx is re-executed.
- `add_dependency(tx, incarnation, blocker)`: false if the blocker has already executed (the caller retries at once).
- `claim(tx, race)`: the caller takes over a transaction. With `race` it takes one that a worker is running: the incarnation goes up, and the worker finds at its next step (`owns`) that it lost the transaction and drops its result. Every write to multi-version memory by a worker is made under the lock of the transaction's slot and after that check, so an overtaken worker cannot overwrite the settled entries. `land` settles the transaction, `give_back` returns it unexecuted.
- Invariants: a Ready tx is at or above `execution_index` or has been handed out; a Suspended tx has an unexecuted blocker below it; estimates exist only for txs that are not Executed.

## The caller takes part (`engine.rs` `settle_next`, `block.rs` `Front`)
The thread that calls `execute_block_crewed` owns the serial journal and the store. Between IO it settles transactions in order, so the commit runs beside the workers and not after them. For the next transaction in line:

Everything that is particular to a kind of block sits in a `Frame`: `open` makes the serial executor and runs what comes before the first transaction, `close` runs what comes after the last. `execute_block*` use the frame of a Base block; `execute_framed*` take any other (crate `ethereum` has one).
1. A finished speculation whose reads hold by value is committed.
2. If it does not hold, or an earlier run was suspended or is being repeated, the caller executes the transaction itself, directly on the serial journal. Its reads are in memory, because the earlier run asked for them. The journal keeps a trail of what the transaction changed (`Journal::set_trailing`, `trail_changes`), and the trail is published to multi-version memory for the workers. So a chain of conflicting transactions advances at the pace of serial execution, whatever the workers do.
3. If no worker has started it, the caller runs it as a speculation over a reader that never blocks (`Glance`). A read that is not in memory is posted, and the transaction goes back to the workers.
4. If a worker is on its first run, the caller waits: it cannot know that the reads are in memory.
5. The workers rest while the caller is quicker alone (`solo.rs`). In a chain where each call needs what the one before wrote, every speculation is wasted, and the workers slow the caller down through the shared caches. The caller measures legs of four transactions: the time its own and the workers' accepted runs took, divided by the time that passed. This gain is smoothed (half old, half new), kept from block to block, and measured only once the workers have finished four runs, because the time they need to wake up says nothing. Below 1.25 `Scheduler::rest` hands out no more work and the caller runs the next 8 transactions alone. If that was quicker per gas than the leg before, the next rest is four times as long, up to 1,024; if not, the next one needs twice as many poor legs first. While alone, the caller keeps what its transactions changed to itself, and publishes it in one go when the workers wake (`Board::wake`), or not at all if the block is over. A rest also ends as soon as the caller cannot go on, whether or not it still has reads to watch. In a stride nobody rests: its caller does not run transactions itself (`Settler::rests`). A slot newly found to climb gives the workers a fresh start (`Solo::learned`): what was measured before was measured without the forecast.

2 and 3 are limited to transactions of at most 3M gas, and happen only while no read is outstanding, so IO is served in time. A larger one the caller runs itself only when nothing is left for the workers to do (`Scheduler::stalled`).

Plain transfers (gas limit 21,000, sender known) never go to a worker: the work of a speculation and its commit is more than the transfer. The scheduler marks them `Kept`. The caller executes them on the serial journal when their turn comes and both accounts are in memory; a missing account is requested together with those of the next 128 transfers. What they change is published if a later transaction can read it. The transfers at the end of a block are not given to the scheduler at all: they run in the commit loop, with the same lookahead. A block of nothing but transfers therefore runs serially.

An invalid transaction at the head halts the scheduler; the workers finish what they are running, and the commit loop reports it.

A kept transaction makes workers wait for the caller, so the caller must never wait for them without one of them having something to do. Two rules keep it so. A worker that finds nothing to do while nobody else runs anything wakes the caller, which then executes the next transaction whatever its size. And the caller announces that it is going to sleep before it looks at the board for the last time, so a result either is seen by that look or finds the announcement and wakes it.

## Engine (`engine.rs`)
- Workers: `std::thread::scope`, the caller is worker 0, at most one worker per tx. Each has a `Machine`, a `View` (`evm::Database` over MV memory + `StateReader`, own bytecode cache) and a `Lane` (natives plus a taint probe).
- Execute: before a re-execution the previous read set is probed for estimates; a hit suspends the tx on the blocker without running it. An estimate met during execution on an observed field or any slot suspends the transaction (or retries if the blocker has finished); its read set is kept for that probe, so a resumed transaction does not run again only to find the next estimate.
- Validate: re-resolve reads at the tx's version. An estimate or a different value aborts. A validator holds a transaction slot that the serving thread may need, so it never waits for IO. A read no longer resident after a recall is left to the mandatory serial check.
- Taint: a lane that reports taint, or any read the base could not answer, drops the speculation, and the commit loop executes that tx serially. Lock order: tx slot, then shard or scheduler.
- `StateReader { account, storage, code, block_hash }` returns `None` for state the base does not hold. `ReaderDb` adapts it to `evm::Database` for the serial journal. `SharedNatives` shares one `NativeSet` across lanes.

## Reads during a block (`park.rs`)
- One thread, the caller of `Parked::serve`, owns the store and its IO ring. Workers do not wait for it to learn whether a value is in memory: for the length of `serve` the source lends a `Lens`, a read-only view of the store that any thread may use.
- Each worker keeps a weak handle to a loan for the current view. The first access attaches it under a mutex. Later account and slot reads upgrade the handle for one lookup before taking a cell lock. A hit goes straight to the worker’s ground cache, including a hit while checking for a runahead stall. The layer of earlier blocks takes precedence inside the stride lens. Code still goes to the serving thread.
- Separate loan handles spread reference counts across cache lines. Recall stops issuing handles and takes sole ownership of each loan before returning the lens. A handle from a previous loan cannot upgrade again. Warmers, hints and the serving thread can also consult a lens under the cell lock, so recall removes those copies under the same locks before calling `Source::recall`. When the source reports `starving`, the serving thread recalls the lens, lets the source refill and lends again.
- Serving loop: take new keys, revisit the waiting keys whose page has landed, start the new ones, poll the ring. `Fetch::Pending(token)` names the page or code span a key waits for, `Source::landed` returns the tokens that completed since the last call, and only their keys are fetched again. Token 0 means "unknown": such a key is revisited after every landing. Hints and `Source::chores` (prefetching pages the state root will need) run in slices of four; when a landing has yet to be handed out, one hint and no chores.

## Runahead (`park.rs`, `shared.rs`; driver `--runahead 1`, `--runahead-alternate 1` = even blocks)
- `Parked::set_ahead(true)` makes a `View` answer `stalls` for a read that needs the base state and is not in a cell. The lens answers a resident read on the spot; only a read that needs IO is posted and starts a copy (see EVM.md, Runahead). Without a lens the worker spins briefly for the serving thread to say which it is.
- The copy reads multi-version memory and cells without blocking. A location whose latest entry is an estimate is unknown; its base read is still posted if no write shadows it. An absent key the lens cannot answer is reserved, posted as a hint, and unknown to the copy.
- A source that `heeds_writes` gets the hashed keys that executed transactions wrote (`Source::written`), so that it can load what the state root will need while the block still runs. Workers hash their own; keys of transactions that the serving thread ran itself are hashed four per loop, when no read is urgent, and dropped if the block ends first.
- Hints use a separate queue, served after the reads that workers wait on. A loop starts at most four new hints, and one when a landing has yet to be handed out, so many hints cannot slow the reads workers wait on. A real read of a hinted key claims it and posts it as an ordinary read; the hint is then no longer polled. When a hinted account lands and it is a contract whose code no worker holds, the serving thread posts the code read as another hint, so a call the copy could not enter is ready when the real run reaches it. Clearing the board releases unclaimed hints and their reserved cells, including hints posted for a block that never started workers. Real waiters keep their queued requests. A block may have 2,048 unclaimed hints; after that a copy posts nothing until a real read claims one, so a transaction that steers copies into reads it never makes cannot flood the device.
- Before the first transaction runs, `Parked::expect` requests what the block names: every sender, every callee, the callee's code, and the access lists. An account that is already in memory is followed at once to its code, and code that is an EIP-7702 pointer to the account it points at, at most four steps; one that is not in memory is followed when it lands. These are hints like any other: a worker that wants the key claims it, and the rest are dropped with the block. The requests are made by the serving thread itself, so they are in flight while the serial prefix runs.
- Runahead touches no `missing` count, `hits`, read set or published entry. While it is on, patience and miss rounds are off.
- Scouts (`scouts.rs`, `Parked::set_scouts`, driver `--scouts 1`, the default; 0 is off, N is on in every other group of N blocks): a worker with nothing to do takes an errand (EVM.md, Survey) before it goes to sleep and runs that call in the place of its transaction in the block: writes of earlier transactions from multi-version memory, the state the transaction had changed from the errand's `Aside`, the rest from the base. While other calls are queued, a scout does not wait for a read. It lets the copy post what comes after (EVM.md, Runahead), goes to the back of the queue and starts anew when its turn comes, twice at most; then it waits for its reads like any other run, so it can follow a chain of them. Nothing it does reaches the memory, a read set, a report or a taint.
- A call often needs what an earlier one does: a swap fails without the approval before it. A call that reverts in a scout is therefore run again, at once, after the nearest call before it in the same list that can write, and if it still reverts after the four nearest, all on one state. A call with only static calls before it is not run again.
- A scout ends early when its transaction has finished (`Mission::over`) or when there is a transaction to run and no idle worker. It looks at every call, return and read, and one that sleeps on a read is woken, so a block does not wait for its scouts. Strides have none, because their workers are not idle; they have outriders.
- Outriders (`outrider.rs`, driver `--outriders N`, by default half the number of workers): threads beside a stride that run some of the next group's transactions once on the state before the current group, only for the reads. `Habits` keeps an average of the time that calls of a contract and selector waited for reads, 16,384 entries, and `Plan::rides` picks the transactions whose average is 0.1 ms or more. The sender gets the nonce the transaction needs and ample balance, so the run does not fail early. A run that comes after its group has started reads nothing. Its own waiting replaces the average, so a call that no longer waits is let go.
- `Report::scouts`: calls listed, calls run, how often one was run again after its predecessors, how many of those then went through, and the time spent.
- `Parked::ahead_stats`: copies started, work units, guesses, hints posted and used, and the same two counts for hints that needed IO.

## Builder (`builder::build_with`, `builder::Parallel`)
- After the pool heads are scheduled, `Pool::plan` dry-runs the pop order (nonce chains advance as if every candidate were included; no rejection-cache or counter side effects) until the sum of gas limits passes `budget_percent` of the remaining block gas.
- The plan is speculated as one ordered list over the post-sequencer overlay. The selection loop is unchanged except that it tries `commit(speculation)` before `execute`. Order, limits, gates and rejections are the serial builder's, so the built block is the serial builder's block.
- `BuildStats.speculation { planned, workers, executions, aborts, suspensions, tainted, committed, stale }`, `StageNanos.speculate` (inside `exec`).
- poolsim: `WindowDb` holds an `Arc<WindowState>`, which the crew's workers read through a lens; `ProbeLanes` gives each worker a `SimProbe` whose native touches taint. `tools/poolsim/run.py --parallel N --budget-percent P`.

## Limits
- The views answer `has_storage` false: EIP-7610 collision checks are off on Base. With that spec flag on, the parallel path needs a per-account nonzero-slot index.
- A slot loaded before the same tx creates the account keeps its loaded value (as in the journal).
- Value transfers into one hot account conflict (balance read-modify-write inside the interpreter). A blind-increment `add_balance` in the journal would turn them into credits.
- No pinning. A worker without a task sleeps on a condvar. A step that creates work wakes one sleeper, and a worker that takes a task while there are more wakes the next.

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

Builder, `tools/poolsim/run.py --from 71989000 --to 71989040 --all-visible --lookahead 10 --unchecked [--parallel N] [--budget-percent P]`: a whole block from a full pool in one go, on the node's crew and with state in memory. 22 native-free blocks, 265 pool transactions per block, 31 Mgas each, interpreter; best of 9 runs per block, the modes in turn on a busy host. Re-execution of every built block agrees.

| mode | budget | exec p50 / p90 / max (ms) | sum of 22 blocks (ms) | speculate stage p50 (ms) | aborts / planned |
|---|---|---|---|---|---|
| serial | - | 10.5 / 13.9 / 15.9 | 228 | - | - |
| 1 worker | 1000% | 16.7 / 20.8 / 28.5 | 365 | 15.6 | 0 |
| 4 workers | 1000% | 7.5 / 8.8 / 12.4 | 148 | 5.8 | 0.12 |
| 8 workers | 1000% | 7.2 / 10.3 / 15.2 | 153 | 5.2 | 0.20 |
| 8 workers | 200% | 9.8 / 12.8 / 16.4 | 216 | 1.9 | 0.22 |

Four workers are enough here: with eight, more runs are repeated. At a budget of 200%, more than half of the included transactions were not planned, because the budget counts gas limits. An open payload does not work this way: it speculates transactions as they arrive and keeps the results (BUILDER.md).

In memory, no IO, interpreter and rustc release build, best of 200 runs (transfers: of 16), 8 workers and the caller, on a busy host (microseconds):

| block | serial | parallel |
|---|---|---|
| 19,000 transfers from 1,000 senders | 13,531 | 15,528 |
| 100 calls of 20 us each, 100 senders | 1,840 | 344 |
| the same calls, one sender | 1,833 | 347 |
| 100 calls of 20 us that all add to one slot | 1,843 | 328 |
| 100 calls of 5 us, each reading 130 slots that the call before chose | 478 | 757 |
| 100 calls of 90 us, each using 70 slots and 17 accounts that the call before chose | 9,247 | 1,756 |

The fourth row was as slow as serial execution before climbing slots were foretold. In the fifth, a run on a worker takes 12 us instead of 5, because each of its reads goes through the shared memory, and the caller needs 7 us to check and apply it: the workers never win there, and the rest rule does not notice, because it counts the workers' time as if it were the caller's.

## Open
1. Wake latency: spin-then-futex and a lock-free task cursor (atomics for the two indices, a status word per tx) come next. They need `sysraw` futex and affinity, which makes that layer unproved: keep `scheduler.rs`, `versions.rs` and `memory.rs` proved and put only wait/wake and pinning behind a small trait.
2. Persistent pinned worker pool, NUMA-local.
3. MV memory layout: per-location version arrays in a `HugeArena`, cache-line aligned, locations pre-hashed once with `keyed`, batched AVX-512 compares for read-set validation. Not started. Measure shard-lock and HashMap cost on a quiet host first.
4. The speculation budget is static (sum of gas limits); at 200%, 57% of included txs were not planned.
5. Re-measure everything on an idle host, with 100% fill in particular.
