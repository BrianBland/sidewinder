# EVM and execution design

## Scope order
1. **Current rules first.** Base mainnet now runs Denim: EVM spec Osaka plus Base Cobalt/Denim precompile and native rules. Snapshot import plus tip-following only needs the current rules. `Spec` carries flags so forks are data, not code paths: `Fork::{Merge, Shanghai, Cancun, Prague, Osaka}` cover every rule set Base has had since genesis (Merge = Bedrock/Regolith, Shanghai = Canyon, Cancun = Ecotone through Holocene). `Fork::Amsterdam` is Ethereum's next rule set (see below). Bytecode for Merge and Shanghai is analysed from a copy with opcodes unknown to that fork blanked out, so the interpreter loop has no fork checks. The CREATE2 deployer Canyon installs by fiat is `executor::deployer`.
2. Everest (0x79 Base tx, EIP-8430) is unscheduled. Keep a hook in the tx-type dispatch.

## Crates
- `evm`: `Spec`, `Env`, `Database` trait, `Journal` (state overlay plus undo log), `Interpreter`, the frame loop for CALL/CREATE, the `Precompiles` dispatch trait, gas tables and access lists.
- `precompiles`: implements `evm::PrecompileSet` with the standard precompiles from the crypto crates (`secp256k1`, `sha256`, `ripemd160`, identity, `modexp`, `bn254`, `blake2f`, `kzg`, `bls12_381`, `p256`).
- `native`: Base stateful precompiles (ActivationRegistry, PolicyRegistry, B-20 factory and tokens, NonceManager, TxContext). They run against the `Journal`.
- `executor`: tx validation and execution with OP/Base rules (deposits, L1 and operator fee, fee vaults), receipts, and block execution (system calls: EIP-4788 beacon root, EIP-2935 history, L1Block info, BaseTime). Outputs a state diff, receipts and gas.

## Core types (crate `evm`, file `src/types.rs`)

```rust
pub type Address = [u8; 20];
pub type B256 = [u8; 32];

pub struct AccountInfo { pub balance: U256, pub nonce: u64, pub code_hash: B256 }

pub trait Database {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo>;
    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode>;
    fn storage(&mut self, address: &Address, slot: &U256) -> U256;
    fn block_hash(&mut self, number: u64) -> B256;
}
```

The trait also has default no-op methods for runahead (`stalls`, `landed`, `glimpse_*`, `foreseen`) and for scouts (`scouts`, `dispatch`, `quits`); see below.

`Bytecode` holds the raw code padded with 33 zero bytes, the original length, and a lazily built `JumpTable` (a bitset of valid JUMPDESTs). Bytecode is shared by code hash across txs and blocks.

`Journal` owns `HashMap<Address, Account>` with `Account { info, original_info, status flags (loaded/created/selfdestructed/touched/cold), storage: HashMap<U256, Slot { original, present, is_cold }> }`, transient storage, logs, the access-list warmth sets and an undo log of `JournalEntry` values with checkpoints. A revert pops entries back to the checkpoint. The journal records every `Database` read in a read set: (address, field) and (address, slot) with the value seen. That read set is the substrate for speculative parallel validation: validation compares values, not versions.

## Interpreter (`docs/JIT.md` has the details and the compiler)
- One loop per frame over raw bytecode with `pc`, `sp`, `gas` in locals. Stack is `[U256; 1024]` per frame window with masked indexing. Memory is one `Vec<u8>` shared by all frames with a per-frame base; expansion cost is computed only when memory grows.
- What an instruction does to stack, memory, `pc` and gas is a proved function, `step` of `crates/step`, for every instruction that needs nothing else. The loop has one arm for each opcode and gives `step` the opcode as a constant, so that each arm compiles to its own instruction only; one arm for all of them makes the loop 13% slower.
- Static gas and both stack bounds are checked once per basic block from `Bytecode::analysis` (cached per code hash object). Gas-observing ops (GAS, SSTORE, CALL and CREATE families) end their block, so gas is exact wherever it is observable. The same table is the JUMPDEST map.
- CALL/CREATE: an explicit frame stack in a `Vec<Frame>` with no native recursion. Depth limit is 1024. The 63/64 rule, value-transfer stipend, cold/warm costs (EIP-2929), EIP-7702 delegation resolution (code `0xef0100 || address`), EIP-3860 initcode limits, EIP-170 code size, EIP-3541 `0xEF` prefix rejection, EIP-6780 SELFDESTRUCT, EIP-1153 transient storage, EIP-5656 MCOPY, EIP-7939 CLZ (Osaka), EIP-2200/3529 SSTORE.
- Output: `ExecResult { status: Success|Revert|Halt(reason), gas_used, gas_refund, output, logs }` at the tx level. The halt reason inside a block may be an earlier one than a per-op interpreter would report; all exceptional halts are equivalent.

## Traced runs (`watch.rs`, `traced.rs`, `crates/tracer`)
- The frame loop takes a `Watch`: what is told of each frame that opens and closes, and of each instruction. `Unwatched` says with two constants that it wants neither, so nothing of it is compiled into a normal run.
- With frames only (`callTracer`, `trace_*`) the usual engines run, compiled code included, and the watch is asked where the frame loop already stops: at calls, creations and ends of frames.
- With instructions (struct logs, `vmTrace`) a third loop runs, `run_traced`. It checks gas, stack and fork before every instruction and not once per block, because a trace has to show the instruction that failed and its reason. What an instruction does is the same code: `step` for those that touch only stack, memory and code, and the interpreter's own functions for the rest.
- A frame that halts in the usual engines may have only a coarse reason. If a trace has to name it, that transaction is run again with instructions. The same happens where a contract destroyed itself, which only the third loop shows as a frame.
- The tracers write JSON as they go and build no tree. `callTracer` keeps a flat list of frames with their inputs and outputs in one buffer.
- Checks: every generated program of `contest.rs` and every state test also runs traced and must end the same. `tools/eest/steps.py` compares each step with the Python execution specs, `tools/traces/geth.py` the tracers with a go-ethereum binary, `tools/traces/run.py` with go-ethereum's own test data, `tools/replay/replay.py --traced` all tracers' runs with recorded Base blocks.

## Amsterdam (`amsterdam.rs`, `touches.rs`, `crates/gas/src/amsterdam.rt`)
- `spec.amsterdam` switches all of it on. Rules: EIP-7708, 7778, 7843, 7928, 7954, 7976, 7981, 8024, 8037, 8038, 8246 and 2780. EIP-7997 needs nothing from a client: the factory is an ordinary contract.
- Two gas sums. A transaction buys one amount of gas. Up to 2^24 of it (less the intrinsic gas) goes to the first frame as execution gas, the rest is the state reserve. Creating an account, a slot or code costs state gas, which comes out of the reserve first and out of the frame's gas when that is empty. `gas::Meter` keeps the reserve and what was used of it. It lives in the frame, and only the operations that create state look at it, so neither the interpreter's loop nor compiled code carries a second counter. A frame that reverts or halts gives its state gas back to the frame above.
- The result is `GasUse { charged, execution, state }`: what the sender pays, and the two sums that a block counts apart. Before Amsterdam `state` is zero and the other two are equal.
- Opcodes whose behaviour changes are not tested for the fork in the loop. The code image has one more reading for Amsterdam, in which such an opcode is a number from `FIRST_OUTER` on that no contract can contain in that place. Its block ends there, and `Machine::act` runs it outside the loop, for every engine. DUPN, SWAPN and EXCHANGE are decoded once: the decoded program and compiled code hold the two stack positions.
- Transfers of value write a log (EIP-7708). A contract that destroys itself in the transaction that made it keeps its balance (EIP-8246). `Journal::bury` clears its code, nonce and storage; the caller runs it after paying the fees, because a fee can arrive at such an account.
- Touches: with `Journal::record_touches(true)` the journal lists each account and slot that EIP-7928 counts as accessed, also those of reverted frames, but not those that are only on the access list. `take_touches` returns them sorted. When it is off, the cost is one test on paths that already load an account or a cold slot.
- State that no chain could reach (a balance near 2^256, a nonce at 2^64 - 1) ends the transaction with `TxError::ImpossibleState` and leaves no writes. Nothing wraps or panics. Block access lists need this: a transaction can be run on a state that a wrong list claims.
- Runahead charges Amsterdam's costs approximately, since its gas is only a guess there. Native contracts are Base's and do not exist under Amsterdam.

## Runahead (`runahead.rs`, `shade.rs`, `branch.rs`)
- When an SLOAD, SSTORE, BALANCE, EXTCODE* or CALL-family op needs a slot or account the journal does not hold, the interpreter asks `Database::stalls`. The default answer is `false` and compiles away. If a database answers `true`, a copy of the machine runs on from the blocked op until `Database::landed` says the read arrived, the transaction ends, or its work limit is spent. The copy is then dropped and the real run does its read.
- The copy (`Ghost`) has its own stack, memory, return data, frames, state overlay and undo log. It sees the journal only through `Past`, which holds shared references, so it cannot write the journal, the read set or the logs. Its only effect is the `glimpse_*` calls, which a database may use to start reads.
- Nobody pays gas for what a copy does, so its work is bounded. A copy has 20,000 units: one per op, plus units for bytes hashed, copied, analysed or grown, for journal entries undone, for precompile gas and for each `glimpse`. It asks `landed` every 32 units. One op may cost at most 2,048. A larger hash, a larger initcode or a precompile above 6,000 gas gives an unknown value; a larger copy, memory growth or revert ends the copy. It takes the memory of the frame it starts in, and that of a caller only when it returns there, so a payout deep below callers that hold hundreds of kilobytes still gets copies. No copy starts in a frame with more than 256 KB of memory and input, or when all frames hold more than 4 MB.
- Every stack word, memory byte, storage value and transient value carries an unknown bit. Arithmetic propagates it, except that AND and MUL with a known zero are known. KECCAK over an unknown byte is unknown. An unknown offset or length is used as guessed and does not taint the data, except that EXTCODECOPY with an unknown length writes at least 64 unknown bytes. An unknown slot key or address is never read.
- JUMPI on an unknown condition: if one side runs straight into REVERT or INVALID, take the other; else ask a table of saturating counters keyed by pc and a sampled hash of the code (a collision can only cause a wrong guess); else fall through. The same jump guessed 64 times in one frame flips. If a frame that guessed then fails, the last guess made in that frame is turned round and the copy starts again from the blocked op, at most 8 times and only in the first half of its work limit. When a run gets through, the turned guesses go into the table. When none does, a last run keeps the first guesses, returns an unknown success flag from the failed frame and keeps its writes.
- A call to an unknown address, to an account or code not yet loaded, or to a native is skipped with an unknown result. Creates run. Precompiles run when their input is known.
- Gas is exact while everything is known, because the copy charges the same basic blocks. The tests use this: with every value known, each copy must end with the status, gas and output of the real run.
- Survey: a copy sees only as far as one read allows, and it is dropped when the read lands, so it rarely reaches the later calls of a contract that makes many (a multicall, a batch of swaps). If `Database::scouts` says that workers are idle, a stalled transaction first lists the calls it has still to make (`send_scouts`). For each open frame, from the outermost inward, a copy goes on from the call under way as if that call had succeeded with unknown return data, writes down every further call whose target is known, and skips it in the same way. Unknown words of its input keep the guessed value, or 1 if that is zero: the pool of a swap or the account of a transfer is right even if the amount is not. A frame is surveyed again at a later stop until a survey has reached its end with every call known. After a survey that found nothing new, the frame's next 1, 3, 7, 15 and then 31 stops are left out. One survey lists at most 32 calls and has 20,000 units for all frames. A call is listed once per transaction, and once more if a word that was unknown has become known.
- Each `Errand` names the caller, target, value, input and gas. It goes to `Database::dispatch` together with an `Aside`: every balance, nonce, code, slot and transient value that the journal has changed, as they were when the frame's current call began. The state of this moment would not do, since the call under way may hold a reentrancy lock.
- `Machine::scout` runs an errand as a real call on a journal of its own. The result is thrown away. Its use is the reads it has made by the time the transaction gets there.
- After a transaction has stalled once, its real run continues in a second instance of `run` (`LEARN = true`) that records JUMPI outcomes for the table. The first instance has no recording code.

## Executor (OP/Base specifics)
- Deposit (0x7E): no signature, mint to `from` first (persists even on failure), no nonce check, gas purchased at price 0 and not refunded (Regolith+), the system tx flag is unused after Regolith, and a failed deposit consumes its full gas limit and still increments the nonce. Receipt carries the deposit nonce and version.
- Fees: base fee to `0x…0019`, priority tip to coinbase (`0x…0011`), L1 data fee to `0x…001a`, operator fee to `0x…001B`. The L1 fee is charged upfront along with the gas cost.
- Block start: L1-info deposit at tx 0, BaseTime deposit at tx 1 (Denim), EIP-4788 and EIP-2935 system calls pre-execution. The Isthmus withdrawals root is the storage root of `0x…0016`.

## Hot-path design notes (for wave B onward)
- The analysis cache is keyed by code hash. Hot contracts (USDC, WETH, Uniswap/Aerodrome pools, routers) stay resident.
- Warm-slot cache in the journal: a direct-mapped table in front of the HashMap.
- Execution must never block on disk. Pool txs get their state prefetched before the slot.
- The parallel scheduler wraps `Database` to record the read set per tx. Read and write sets come from the journal's undo log at tx commit.
- Journal setters (`set_balance`, `set_nonce`, `set_code`) mark the field observed, so the read set covers every written field. `sched` relies on this; keep it when changing the journal.
