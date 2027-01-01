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

`Bytecode` holds the raw code padded with 33 zero bytes, the original length, and a lazily built `JumpTable` (a bitset of valid JUMPDESTs). Bytecode is shared by code hash across txs and blocks.

`Journal` owns `HashMap<Address, Account>` with `Account { info, original_info, status flags (loaded/created/selfdestructed/touched/cold), storage: HashMap<U256, Slot { original, present, is_cold }> }`, transient storage, logs, the access-list warmth sets and an undo log of `JournalEntry` values with checkpoints. A revert pops entries back to the checkpoint. The journal records every `Database` read in a read set: (address, field) and (address, slot) with the value seen. That read set is the substrate for speculative parallel validation: validation compares values, not versions.

## Interpreter (`docs/JIT.md` has the details and the compiler)
- One loop per frame over raw bytecode with `pc`, `sp`, `gas` in locals. Stack is `[U256; 1024]` per frame window with masked indexing. Memory is one `Vec<u8>` shared by all frames with a per-frame base; expansion cost is computed only when memory grows.
- What an instruction does to stack, memory, `pc` and gas is a proved function, `step` of `crates/step`, for every instruction that needs nothing else. The loop has one arm for each opcode and gives `step` the opcode as a constant, so that each arm compiles to its own instruction only; one arm for all of them makes the loop 13% slower.
- Static gas and both stack bounds are checked once per basic block from `Bytecode::analysis` (cached per code hash object). Gas-observing ops (GAS, SSTORE, CALL and CREATE families) end their block, so gas is exact wherever it is observable. The same table is the JUMPDEST map.
- CALL/CREATE: an explicit frame stack in a `Vec<Frame>` with no native recursion. Depth limit is 1024. The 63/64 rule, value-transfer stipend, cold/warm costs (EIP-2929), EIP-7702 delegation resolution (code `0xef0100 || address`), EIP-3860 initcode limits, EIP-170 code size, EIP-3541 `0xEF` prefix rejection, EIP-6780 SELFDESTRUCT, EIP-1153 transient storage, EIP-5656 MCOPY, EIP-7939 CLZ (Osaka), EIP-2200/3529 SSTORE.
- Output: `ExecResult { status: Success|Revert|Halt(reason), gas_used, gas_refund, output, logs }` at the tx level. The halt reason inside a block may be an earlier one than a per-op interpreter would report; all exceptional halts are equivalent.

## Traced runs (`watch.rt`, `traced.rs`, `crates/tracer`)
- The frame loop takes a `Watch`: what is told of each frame that opens and closes, and of each instruction. `Unwatched` says with two constants that it wants neither, so nothing of it is compiled into a normal run.
- With frames only (`callTracer`) the usual engines run, compiled code included, and the watch is asked where the frame loop already stops: at calls, creations and ends of frames.
- With instructions (struct logs) `run_traced` calls the plain loop for one instruction at a time. It checks gas, stack and fork before each one and not once per block, because a trace has to show the instruction that failed and its reason.
- A frame that halts in the usual engines may have only a coarse reason. If a trace has to name it, that transaction is run again with instructions. The same happens where a contract destroyed itself, which only `run_traced` shows as a frame.
- The tracers write JSON as they go and build no tree. `callTracer` keeps a flat list of frames with their inputs and outputs in one buffer.
- Checks: every generated program of `contest.rs` and every state test also runs traced and must end the same. `tools/eest/steps.py` compares each step with the Python execution specs, `tools/traces/geth.py` the tracers with a go-ethereum binary, `tools/traces/run.py` with go-ethereum's own test data, `tools/replay/replay.py --traced` all tracers' runs with recorded Base blocks.

## Amsterdam (`amsterdam.rs`, `touches.rt`, `crates/gas/src/amsterdam.rt`)
- `spec.amsterdam` switches all of it on. Rules: EIP-7708, 7778, 7843, 7928, 7954, 7976, 7981, 8024, 8037, 8038, 8246 and 2780. EIP-7997 needs nothing from a client: the factory is an ordinary contract.
- Two gas sums. A transaction buys one amount of gas. Up to 2^24 of it (less the intrinsic gas) goes to the first frame as execution gas, the rest is the state reserve. Creating an account, a slot or code costs state gas, which comes out of the reserve first and out of the frame's gas when that is empty. `gas::Meter` keeps the reserve and what was used of it. It lives in the frame, and only the operations that create state look at it, so neither the interpreter's loop nor compiled code carries a second counter. A frame that reverts or halts gives its state gas back to the frame above.
- The result is `GasUse { charged, execution, state }`: what the sender pays, and the two sums that a block counts apart. Before Amsterdam `state` is zero and the other two are equal.
- Opcodes whose behaviour changes are not tested for the fork in the loop. The code image has one more reading for Amsterdam, in which such an opcode is a number from `FIRST_OUTER` on that no contract can contain in that place. Its block ends there, and `Machine::act` runs it outside the loop, for every engine. DUPN, SWAPN and EXCHANGE are decoded once: the decoded program and compiled code hold the two stack positions.
- Transfers of value write a log (EIP-7708). A contract that destroys itself in the transaction that made it keeps its balance (EIP-8246). `Journal::bury` clears its code, nonce and storage; the caller runs it after paying the fees, because a fee can arrive at such an account.
- Touches: with `Journal::record_touches(true)` the journal lists each account and slot that EIP-7928 counts as accessed, also those of reverted frames, but not those that are only on the access list. `take_touches` returns them sorted. When it is off, the cost is one test on paths that already load an account or a cold slot.
- State that no chain could reach (a balance near 2^256, a nonce at 2^64 - 1) ends the transaction with `TxError::ImpossibleState` and leaves no writes. Nothing wraps or panics. Block access lists need this: a transaction can be run on a state that a wrong list claims.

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
