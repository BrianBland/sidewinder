# EVM and execution design

## Scope order
1. **Current rules first.** Base mainnet now runs Denim: EVM spec Osaka plus Base Cobalt/Denim precompile and native rules. Snapshot import plus tip-following only needs the current rules. Older forks come later, for EEST coverage of their deltas and for historical replay. `Spec` carries flags so forks are data, not code paths.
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

## Interpreter (tier 1, see `docs/JIT.md`)
- One loop per frame over raw bytecode with `pc`, `sp`, `gas` in locals. Stack is `[U256; 1024]` per frame window with masked indexing. Memory is one `Vec<u8>` shared by all frames with a per-frame base; expansion cost is computed only when memory grows.
- Static gas and both stack bounds are checked once per basic block from `Bytecode::analysis` (cached per code hash object). Gas-observing ops (GAS, SSTORE, CALL and CREATE families) end their block, so gas is exact wherever it is observable. The same table is the JUMPDEST map.
- CALL/CREATE: an explicit frame stack in a `Vec<Frame>` with no native recursion. Depth limit is 1024. The 63/64 rule, value-transfer stipend, cold/warm costs (EIP-2929), EIP-7702 delegation resolution (code `0xef0100 || address`), EIP-3860 initcode limits, EIP-170 code size, EIP-3541 `0xEF` prefix rejection, EIP-6780 SELFDESTRUCT, EIP-1153 transient storage, EIP-5656 MCOPY, EIP-7939 CLZ (Osaka), EIP-2200/3529 SSTORE.
- Output: `ExecResult { status: Success|Revert|Halt(reason), gas_used, gas_refund, output, logs }` at the tx level. The halt reason inside a block may be an earlier one than a per-op interpreter would report; all exceptional halts are equivalent.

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
