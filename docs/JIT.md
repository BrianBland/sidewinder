# EVM execution tiers and JIT design

Machine-oriented. Tier 1 is implemented; tiers 2 and 3 are designs. Measurements: `tools/bench/bench.py` (see "Bench").

## Tier 1 (implemented): block-analysed interpreter

Files: `crates/evm/src/analysis.rs`, `interpreter.rs`, `types.rs` (`Bytecode::analysis`).

- `analyze(padded, len, table) -> Analysis { blocks: Vec<u64> }`, one entry per pc (`len + 1`), non-zero only at block starts. Cached in `Bytecode` (two `OnceCell`s: opcode table with and without CLZ), so it is shared by code hash wherever the `Rc<Bytecode>` is shared.
- Entry layout: bits 0..40 static gas of the block, 40..51 stack items required on entry, 51..62 max stack growth, bit 63 "starts with JUMPDEST". Heights clamp at 1025, which always fails the check.
- Block starts: pc 0, every JUMPDEST, the op after a terminator. Terminators: STOP, JUMP, JUMPI, RETURN, REVERT, SELFDESTRUCT, undefined ops, and every op that observes exact gas: GAS, SSTORE (sentry), CALL, CALLCODE, DELEGATECALL, STATICCALL, CREATE, CREATE2. Because gas observers end their block, no per-instruction gas correction table exists.
- Runtime: block entry charges static gas and checks both stack bounds once. Entry points: `run()` entry (frame start or resume after CALL/CREATE), JUMP/JUMPI taken (the table lookup is also the jumpdest check; the JUMPDEST op is skipped), JUMPI fallthrough, after GAS, after SSTORE, fallthrough into a JUMPDEST.
- Per op: fetch, one `match`, handler. No validity, gas or stack checks. `pc`, `sp`, `gas` are locals, written back to `Frame` only on exit. Stack is `&mut [U256; 1024]` indexed `sp.wrapping_sub(n) & 1023`, so there is no bounds check and no checked arithmetic.
- Soundness: within a block an early OutOfGas, StackUnderflow or StackOverflow replaces a later exceptional halt of the same frame. Every exceptional halt consumes all gas and reverts the frame, so the observable result is identical. Dynamic gas inside a block sees gas lowered by the rest of the block's static gas; a charge that fails only because of that would be followed by OutOfGas later in the same block. Checked by EEST (both suites) and the mainnet window.
- CLZ is the only spec-dependent opcode; its handler checks `spec.eip7939_clz`, and the analysis is keyed by that flag.

## Tier 2 (next): pre-decoded stream with superinstructions

Profile after tier 1 (rustc, window): `interpreter::run` self 50%, of which the indirect dispatch branch and the U256 stack traffic dominate (46 M branch misses per 1.15 G gas). u256 mul/div are under 2%. So the next win is fewer dispatches, not faster arithmetic.

- `Decoded { ops: Vec<Ins>, pc_to_ip: Vec<u32> (block starts only), consts: Vec<U256> }`, cached beside `Analysis`.
- `Ins { op: u16, arg: u32 }` (8 bytes). `arg`: small immediate, const-pool index, jump target ip, or original pc (PC op).
- Block header becomes an instruction (`BLOCK gas/req/growth` in a side array indexed by `arg`), so entry needs no table lookup.
- Fusion set, chosen by pair/triple frequency over the window (generate with a counting build; do not guess): `PUSHn JUMP` (static target resolved at decode; invalid target becomes `INVALID`), `PUSHn JUMPI`, `ISZERO PUSHn JUMPI`, `PUSH1 ADD/SUB/AND/SHL/SHR`, `DUPn PUSHn EQ`, `SWAP1 POP`, `PUSH1 MLOAD`, `PUSH1 MSTORE`, `DUP1 ISZERO`, `PUSH4 EQ PUSHn JUMPI` (selector dispatch).
- Fused instructions never span a block boundary and never contain a gas observer, so tier 1 accounting is unchanged.
- Admission: decode on the Nth execution of a code hash (N around 2) so one-shot initcode stays on tier 1. Decode is linear.
- Proof status: Rust dialect, memory-safe by construction, same as tier 1. Oracle: tier 1 (differential test: run both tiers on every EEST case and window tx, compare `FrameResult`, gas and journal diff).

## Measured limits of tier 1 (Zen 5, rattle o3, window stride 4)

- 2.88 Ggas/s; `interpreter::run` 58.6% self, keccak-f 8.8%.
- Dispatch: the opcode `match` becomes a jump table over 0xf0..0x60 and a 4-compare chain for the PUSH/DUP/SWAP/LOG range arms. Spelling the ranges as literal alternatives gives one 256-entry table: instructions -1.7%, branch misses +18%, L1i misses +13%, 13% slower. One shared indirect jump predicts worse than the split dispatch. Threaded dispatch (a jump per handler) cannot be written in source.
- Store forwarding: about 100M `ls_bad_status2.stli_other` per window pass (4.6G cycles); at 10-15 cycles each that is up to a quarter of the cycles. Samples sit after the 32-byte SWAP load of the stack top, the 32-byte `vandps`/`vorps` memory operands of AND/OR, and the second 16-byte half of DUP. Results computed in GPRs (arithmetic, comparisons, pushes) are stored as four 8-byte moves; `U256` copies are 16- or 32-byte loads, which cannot forward from them. Limb-wise loads behind `black_box` cut the stalls 30% but add 19% instructions (net 9% slower); a `Simd<u64, 4>` store in `poke` compiles to the same code. Source cannot pick access widths here.
- Consequence for tier 3: templates keep a stack slot's store and load widths consistent (scalar limbs for GPR results and loads, or ymm both ways) and cache the top of stack in registers across a block, which removes both the dispatch and the forwarding stalls.

## Tier 3: native template JIT (x86-64)

Scope: straight-line template emission per basic block, no register allocation across blocks in v1.

### Memory
- `sysraw::Mapping` RW region (2 MiB hugepage granules), emit, then `mprotect` to RX; never RWX. One arena per exec thread; bump allocation; whole-arena reset on fork change or when full (hot set is small: about 5 k code hashes in the window).
- Entry: `extern "C" fn(ctx: *mut JitCtx) -> u32` reached through Rattle FFI. Measure the FFI adapter cost first (RATTLE_NOTES: register-shuffling adapter); it is paid once per `run()` entry, i.e. per frame start and per CALL return, not per op.

### Register convention inside JIT code
- `rbx` = stack top pointer (`&stack[sp]`, 32-byte slots), `r12` = gas left, `r13` = `JitCtx*`, `r14` = memory base pointer, `r15` = memory size. TOS cached in `r8..r11` (4 limbs) in v2.
- `JitCtx` (repr(C)): stack base, memory ptr/len/cap, gas, pc for resume, exit code, pointers to helper table.

### Templates
- Block prologue: `sub r12, gas; jb oog` plus two stack-bound compares, from the tier 1 block entry.
- ADD/SUB: `add/adc` chains on `[rbx-32..]`. LT/GT/EQ/ISZERO: `sub/sbb` + `setb`, `or` chains. AND/OR/XOR/NOT: two AVX `vmovdqu`/`vpand` on ymm. PUSH: `mov imm64` per non-zero limb, zero limbs via `vmovdqu` of a zero ymm. DUP/SWAP: ymm load/store. SHL/SHR by constant: `shld/shrd` with immediates after constant propagation, else helper. MUL: `mulx` + `adcx/adox` 4x4 low half. MLOAD/MSTORE: bounds compare against `r15`, `movbe` (or `bswap`) four limbs; slow path calls `grow_memory`.
- JUMP with constant target: direct `jmp rel32`. Dynamic: jump table indexed by pc (`Analysis.blocks` gains a parallel `Vec<u32>` of code offsets).
- Everything else (SLOAD, SSTORE, CALL family, CREATE, LOG, KECCAK256, copies, DIV/MOD family, EXP, ADDMOD/MULMOD) exits to the interpreter-side helper through `JitCtx.exit = op` and resumes at the next block. These ops are dominated by host cost. This keeps emitted code free of calls into Rattle code, so no Rattle ABI is assumed.

### Tiering
- Counters per `Bytecode` (Cell<u32>): frames started. Tier 2 at 2, tier 3 at about 1000 or by a static allow-list of code hashes shipped with the node (deterministic admission; no timing-dependent behaviour in consensus-visible results because all tiers are equivalent).
- Compile on the exec thread at block boundaries, or on a helper thread with the arena handed over when done.

### What is provable
- Proved (Rattle, with contracts): the emitter as a pure function `fn emit(block: &[Ins]) -> Vec<u8>`: buffer bounds, encodings as data (`ensures` relating each emitted template to a byte-level spec list), jump fixup arithmetic (rel32 range), arena bookkeeping.
- Proved with the x86 model where practical: single templates expressed as `asm fn` (ADD, SUB, LT, MUL kernels) against the `u256` spec; the JIT copies those verified byte sequences, so template semantics inherit the `asm fn` proofs. Model gaps (adcx/adox, vprolq, vpmadd52) limit this today; see RATTLE_NOTES.
- Unproved (list in UNPROVED.md when it lands): `jit_rt` crate = mmap/mprotect, the indirect call into emitted code, `JitCtx` raw pointers. Exit plan: per-call contracts as axioms plus translation validation (differential run of tier 1 vs tier 3 on the admission corpus before a code hash is admitted).

## u256 kernels (not done; planned with the compiler fork)

Generator-script-produced `asm fn` kernels (`mulx` + dual carry chains for MUL/MULMOD/ADDMOD, `shlx/shrx` shifts, `lzcnt` normalisation in div) are specified but not implemented. Measured share of u256 arithmetic in the window is small (`div_rem_limbs` 0.85%, mul not visible), so they matter for microbenches and for tier 3 templates, not for window throughput. An unproved build runs an `asm fn` reference body, so they must be benchmarked from proved builds.

## Bench

- `python3 -I tools/bench/bench.py [--stride N] [--reps R] [--build rustc|rattle|both]` writes a corpus from `fixtures/large` (window blocks, prestate, senders), builds `crates/evmbench` with cargo release and as a Rattle `o3` whole-program binary, and runs both. Set `SW_BENCH_DIR`.
- The driver executes every block `R` times, sums the per-transaction minimum time, and checks gas used and receipts root of every block against the header (`bad_gas`, `bad_root` must be 0). `contract` lines attribute gas and time to the transaction target: the hot-contract microbench set.
- Under machine load use `perf stat -e instructions:u,cycles:u` deltas between two rep counts; instructions per gas is deterministic.
