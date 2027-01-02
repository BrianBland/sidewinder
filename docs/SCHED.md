# SCHED

Machine-oriented. Speculative concurrent execution of an ordered tx list (`crates/sched`), the executor hooks it uses, and the builder integration. Numbers at the end.

## Pipeline
```
BlockExecutor (serial journal over D)
  pre-block system calls, leading deposits      in order, by the caller
Round (transactions of one block or a stride, Memory, state of each run)
  workers: Round::work                          read the latest earlier values, run, publish what was written
  caller:  Cursor::step, transaction order      commit a finished run whose reads hold, else run the transaction again in order
finish()                                        receipts root over leaves hashed at each commit, StateDiff from the serial journal
```
The serial journal is the only authority for the output. `commit` accepts a speculation only if every value it read equals the committed state, so a mistake of the scheduler costs time, not correctness. With one worker there are no speculations: the cursor finds nothing finished and runs every transaction in order, on the same path.

## Executing a stride

During distant genesis backfill the driver can reuse the same committed base for a sequence of blocks (NODE.md). The stride is cut into groups of at most 2,048 transactions. For a busy group, `execute_stride` numbers transactions across block boundaries and runs one round on the crew. Each transaction selects the environment, L1 attributes and native set of its own block. A worker switches lanes on a block change and replaces its machine on a spec change. The driver has checked the parent links, so each child supplies the hash of its parent before any worker starts. A worker sees writes of earlier blocks of the stride. The base remains the store before the stride. A value that a run read from this base needs no second look at the store when the run is committed: only what the stride itself has written since can have changed it (`Database::basic_since`, `storage_since`).

The caller commits transactions in order while the workers run the later ones. It opens a fresh `BlockExecutor` for each block on an overlay of all earlier final diffs and block hashes. This runs deployments and system calls in order. The round can miss their effects. Every speculation, including every deposit, goes through `commit` against the current journal. A missing or rejected result runs again there. Gas limits, fee credits and the storage seen by each new journal follow the same order as in serial execution. Threads beside the caller turn the accepted outcomes of each block into receipts, blooms and a root and compare them with the header. The caller waits for the verdict on every block of a window before it commits the window; if one is wrong, it takes back the state root it may have applied by then. Only the caller publishes state.

What would keep the workers waiting between two groups happens beside them (`tools/node/aides.rs`). One thread recovers the senders that are still missing, builds the round of the next group (`Plan`) and asks for the accounts and slots its transactions name, so that they are on their way from the disk before the group starts. One folds the final diff of every block into a map keyed by address and plain slot. The serving thread and the workers' lens read that map first. It exists twice: while a group reads one copy, the thread writes the other; between groups the two change places, and the thread repeats on the older copy what it missed. A lens keeps its copy only for the current group. New code is available by hash, and BLOCKHASH sees earlier blocks in the same stride. The workers free the round of the group before.

A deletion shadows the account and all its storage. Recreating the account retains that barrier, including for slots no block has written since the wipe. A recreation over nonempty storage in coil goes through the single-block path because coil needs a separate deletion record. At the stride boundary the last value of each surviving write goes through the usual change conversion. Rootd fills in storage roots once for the combined state before the header comparison.

## Executor and evm hooks
- `evm::Journal::{set_balance,set_nonce,set_code}` mark the field observed in the read set. Every written field is therefore validated, and "settled value differs from value loaded" is a sound write test. This is the only evm change (3 lines in `journal.rs`).
- `executor::attempt(machine, journal, context, natives, tx, sender, fees) -> Done { outcome, gas, owed }` runs one transaction of either network. With `Fees::Deferred` the credits of the fee collectors come back in `owed` (`Owed::Vaults` on Base, `Owed::Tip` on Ethereum) and are not applied. The block executor, `speculate` and the pre-run of an access list all go through it.
- `executor::speculate(machine, context, natives, db, raw, sender, capture) -> (Speculation, db)`: fresh `Journal` per tx, block gas and DA remainders set to the block limit, fees deferred. `Speculation { sender, result, fees, type_byte, gas_limit, reads: evm::ReadSet, writes: Vec<AccountWrite>, codes }`.
- `AccountWrite { address, balance: Option, nonce: Option, code: Option<hash>, cleared, storage }`: per field, present only where the settled value differs from the value loaded. `cleared` is the journal's `storage_cleared` (created or destroyed in the tx).
- `BlockExecutor::verdict(speculation, base) -> Verdict`: `Stale` when a value it read no longer holds or the block has no room left for it (gas, DA, blobs), else `Refused(error)` for a transaction that cannot run and `Holds` for one that did. `apply` applies the writes through the journal API (`mark_created` for created accounts, field setters, `sstore`), credits fees, `end_tx`, pushes the receipt; `commit` is the two together. `Base::Same` says that the speculation ran on the store this executor stands on, so its reads of the store need no second look. `overlay` snapshots the journal as writes; `context()` and `base()` expose what workers share.
- A plain transfer takes a short path (`executor/lane.rt`), wherever `execute` or `execute_trailed` gets a known sender: exactly 21,000 gas, no data, a value, two different accounts without code, not a precompile or native. `types::transfer_of` reads it without building a `Transaction`; anything it does not recognise goes to the decoder. The L1 fee factor and the operator fee are worked out once per block (`l1fee::Tariff`), FastLZ runs once instead of twice, and no frame, undo log or warmth is needed, because nothing can fail after the checks. What the four fee collectors are owed is summed up and credited before anything else touches the journal; until then their balances are only too low, so a transfer they could not pay for goes the long way and gets the exact answer. Every other case, and every refusal, is left to `attempt`. The test `transfers_in_the_short_lane_end_as_in_the_general_path` runs both on random transfers and compares errors, published changes, receipts and state.
- `account_read_holds(seen, now, fields)`: masked comparison of balance, nonce and code hash with absent == empty; an existing-but-empty account must match exactly.

## Memory (`memory.rt`, `view.rt`)
- Version index: 0 = what lies beneath the round (the caller's overlay, or nothing), transaction position + 1 otherwise. A reader at version v sees entries below v.
- `Versions<T>` is a list of `(version, change)` in order, one per account and one per slot, in 64 shards by address, each behind a mutex. An account and its slots share a shard.
- `AccountChange { balance, credit, nonce, code, cleared }`: fields that are set replace, `credit` adds. Fee vaults and the coinbase receive credits, so transactions that pay fees do not conflict. A transaction that reads such a balance is checked by value like any other read.
- A slot's entry is its new value. A `cleared` entry of the account hides earlier entries of its slots and the slot in the store.
- The nonce of a sender's next transaction is written ahead as a change of the one before it, so transactions of one sender run side by side. The entry is replaced when that transaction runs.
- `replace` takes back what the previous run of a transaction published and publishes the new run. A reader in between sees an older value and fails its check.
- New code is kept by hash in a side list; each worker builds its own `Rc<Bytecode>`.

## Rounds (`engine.rt`)
Each transaction has one state behind one lock: `Waiting`, `InOrder` (left to the caller), `Running`, `Overtaken` (running, and an earlier transaction has ended since), `Done(speculation)`, `Lost` (a read had no answer) or `Settled`.
- A worker takes the lowest transaction whose check is due, else the next one that waits. It never waits for another transaction: it reads the latest earlier value there is, right or wrong.
- Whenever a run ends, the finished runs after it are due for a check: `Memory::holds` reads their values again, without a lock, because a read may wait for the disk. One that no longer holds runs again. An overtaken run is checked as soon as it ends.
- The cursor looks at the next transaction in order. `Done`: `Settler::commit` compares every value read with the serial journal and applies the writes. `Running`, or `Waiting` while there are workers: come back later. The caller never takes a transaction that a worker could still run, because every value it misses would hold up the reads of all workers. `Lost`, or `Done` with a stale read: the caller runs the transaction itself on the serial journal and publishes what changed (`Journal::set_trailing`, `trail_changes`), so a chain of conflicting transactions advances about as fast as serial execution.
- Plain transfers (gas limit 21,000) never go to a worker: a speculation and its commit cost more than the transfer. The caller runs them when their turn comes. The transfers at the end of a block are not part of the round.
- A `Report` counts the executions of the workers, the transactions the caller ran because no result was there (`led`), and those it ran because a read was stale (`refused`).
- `StateReader` answers `None` for state the base does not hold. A run with such a read is `Lost`.

## Running ahead (`ahead.rt`)
A transaction that reads many cold slots one after the other waits for each of them, and no other worker can help it by running other transactions. So a worker that has nothing left to run looks at the transactions that still run, and runs one of them a second time, only to find out what it will read.
- A pass over a transaction starts each time its real run has to wait for the store, until a pass finds every value or the real run has ended. Each pass gets further, because what the pass before it asked for has landed.
- A pass never waits for a slot. It asks for it, takes zero and goes on. For an account or a code it waits a short while, because without them there is nothing to run.
- A wrong zero often fails a check in the contract. `Machine::forgive` lets a reverted call count as a successful one for its caller, so that the pass goes on to what lies behind it.
- The outcome of a pass is thrown away. It writes nothing to `Memory` and fills no cell. All that remains of it are reads the store has been asked for, so it can cost a read but cannot change a result. A pass may outlast its round for the same reason: the worker has left the round before it starts.

## Blocks and strides (`block.rt`, `stride.rt`, `crew.rt`)
`Walk` carries the cursor over a range of transactions of one or more blocks. Everything that is particular to a kind of block sits in a `Frame`: `open` makes the serial executor and runs what comes before the first transaction, `close` runs what comes after the last. A Base block, an Ethereum block (crate `ethereum`) and a stride differ only in their frames.
`Crew` keeps the workers' threads from block to block. The thread that calls `execute` owns the serial journal and the store: between IO it moves the cursor, so the commit runs beside the workers and not after them. `execute_block` does the same with scoped threads over a base that needs no IO, and moves the cursor after the workers have ended.
A transaction that is not valid ends the walk. The workers still run what is left of the round, and the caller waits for them.

## Reads during a block (`park.rt`)
- One thread, the caller of `Parked::serve`, owns the store and its IO ring. Workers do not wait for it to learn whether a value is in memory: for the length of `serve` the source lends a `Lens`, a read-only view of the store that any thread may use.
- Each worker keeps a weak handle to a loan for the current view. The first access attaches it under a mutex. Later account and slot reads upgrade the handle for one lookup before taking a cell lock. A hit is answered at once. The layer of earlier blocks takes precedence inside the stride lens. Code still goes to the serving thread.
- Separate loan handles spread reference counts across cache lines. Recall stops issuing handles and takes sole ownership of each loan before returning the lens. A handle from a previous loan cannot upgrade again. Warmers, hints and the serving thread can also consult a lens under the cell lock, so recall removes those copies under the same locks before calling `Source::recall`. When the source reports `starving`, the serving thread recalls the lens, lets the source refill and lends again.
- Serving loop: take new keys, revisit the waiting keys whose page has landed, start the new ones, poll the ring. `Fetch::Pending(token)` names the page or code span a key waits for, `Source::landed` returns the tokens that completed since the last call, and only their keys are fetched again. Token 0 means "unknown": such a key is revisited after every landing. Hints run in slices of four; when a landing has yet to be handed out, one hint and no `Source::chores`.
- A place that will be written is known long before the state root needs its trie cell. The store instruction reports a slot when it first leaves the value it had before the transaction (`evm::Database::will_write`), a finished transaction reports its accounts. The serving thread passes them on once a block each (`Source::written`), oldest first and 16 at a time, and the source asks for the pages that the cells of the trie miss (STORE.md).
- The serving thread never waits for the lock of its queue. When a worker holds it, the next turn of the loop looks again. Workers give the lock back before they wake it.

## Reads started early (`Parked::ask_for`)
- Two callers know keys before anything asks for them: an Ethereum block with an access list names its accounts and slots, and the transfers at the end of a block name their two accounts, 512 transfers ahead of the one that runs.
- The serving thread asks the source for each key itself, so the read is in flight at once. An account in memory is followed to its code, and code that is an EIP-7702 pointer to the account it points at, at most four steps.
- A key whose read has not landed is a hint: a cell that nobody waits on and an entry in a second queue of at most 2,048 keys, served after the reads that workers wait on, four to a loop. A worker that wants the key turns the hint into an ordinary request. Hints nobody claimed are dropped with the block.

## Builder (`builder::Cursor`, `follow::Staff`)
- `plan` picks from the pool as the selection would (nonce chains advance as if every candidate were included) and then rewinds it (`mark`, `rewind_to`). It takes transactions until the sum of their gas limits passes ten times the gas left in the block.
- The plan is speculated as one ordered list over the state after the sequencer's transactions. The selection loop then picks again, and takes a transaction only if `verdict` and `apply` accept its speculation. One that is missing or stale is deferred with everything its sender has behind it.
- `BuildStats { planned, committed, stale, unfinished, doubted }`.

## Limits
- The views answer `has_storage` false: EIP-7610 collision checks are off on Base. With that spec flag on, the parallel path needs a per-account nonzero-slot index.
- A slot loaded before the same tx creates the account keeps its loaded value (as in the journal).
- No pinning. A worker without a transaction to run sleeps until the next round.

## Measured
`tools/replay/replay.py`, every 12th block of 71988786 to 71990672 (158 blocks, 4,864 transactions), release build. Every block equals serial execution.

| state | workers | executions beyond one per transaction | stale at commit, run again in order | instructions (millions) |
|---|---|---|---|---|
| in memory | 4 | 0.109 | 0.000 | 25,234 |
| in memory | 8 | 0.181 | 0.001 | 26,970 |
| through the crew | 4 | 0.134 | 0.008 | 25,706 |
| through the crew | 8 | 0.215 | 0.014 | 26,830 |
| through the crew, late answers | 4 | 0.148 | 0.001 | 53,816 |
| through the crew, late answers | 8 | 0.245 | 0.001 | 50,287 |

What the parts save in the first two rows: without the nonces that the block itself tells, 0.127 and 0.194.

## Open
1. Wake latency: spin-then-futex. It needs `sysraw` futex and affinity, which makes that layer unproved.
2. Pinned workers, NUMA-local.
3. The speculation budget of the builder is static (sum of gas limits).
4. Wall times on an idle host, with 100% fill in particular.
