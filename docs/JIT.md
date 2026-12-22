# EVM interpreter and JIT

Machine-oriented. Two tiers: a block-analysed interpreter (`crates/evm`), and a compiler of hot paths to x86-64 (`crates/jit`, `crates/forge`). The interpreter runs everything the first few times, every operation that needs the host in a way compiled code does not cover, and everything when the JIT is off.

## Interpreter

Files: `crates/evm/src/analysis.rs`, `program.rs`, `exec.rs`, `threaded.rs`, `interpreter.rs`, `machine.rs`, `types.rs` (`Bytecode`).

- `analyze(padded, len, table) -> Analysis { starts, ranks, blocks }`, a rank-indexed bitvector of block starts and packed block headers. Cached in the code image behind `Bytecode` (two `OnceLock`s: opcode table with and without CLZ, plus separate elder caches for Merge/Shanghai). `Bytecode` and `FrozenCode` share one image, so every worker thread sees the same analysis, decoded program, and JIT handle.
- Entry layout: bits 0..40 static gas of the block, 40..51 stack items required on entry, 51..62 max stack growth, bit 63 "starts with JUMPDEST". Heights clamp at 1025, which always fails the check.
- Block starts: pc 0, every JUMPDEST, the op after a terminator. Terminators: STOP, JUMP, JUMPI, RETURN, REVERT, SELFDESTRUCT, undefined ops, and every op that observes exact gas: GAS, SSTORE (sentry), CALL, CALLCODE, DELEGATECALL, STATICCALL, CREATE, CREATE2. Because gas observers end their block, no per-instruction gas correction table exists.
- Cold contracts run the raw bytecode `match` loop in `interpreter.rs` with block entry checking static gas and stack bounds once per block.
- Warmth-gated pre-decoding (`program.rs`): once a contract reaches 32 entries or 512 backward jumps in a single call, it is decoded once per code image into a compact 16-byte instruction stream (`Program`) cached in `Bytecode` (keeping `Analysis` small and unchanged for `forge` and `runahead.rs`). Decoding stays strictly within basic blocks so jumps can never land inside a fused sequence and gas observers always end their block. Immediates <= 64 bits (including zero-padded PUSH9..PUSH32, PC, and CODESIZE) sit inline; wider constants live in a side pool; constant divisors/moduli precompute `u256::Divisor`.
- Block-local fusions: static `PUSH+JUMP` and `PUSH+JUMPI` pack target static gas, stack bounds, and signed relative instruction delta into one 64-bit immediate (fallthrough header sits inline at `ip + 1`); `ISZERO+PUSH+JUMPI`, `DUP+ISZERO+PUSH+JUMPI`, `DUP+PUSH+JUMPI`, and `(LT|GT|SLT|SGT|EQ)+[ISZERO]+PUSH+JUMPI`; immediate arithmetic/bitwise/shifts/comparisons (`PUSH+ADD/SUB/MUL/AND/OR/XOR/SHL/SHR/SAR/EQ/LT/GT`, `PUSH+SWAP1+SUB/DIV/MOD`); `PUSH+MLOAD/MSTORE`, `PUSH+DUP1+MLOAD`, `PUSH+DUP+ADD`, `PUSH+PUSH`; `SWAP+POP`, consecutive `POP`s, `DUP+op`, and safe within-block cancellations (`PUSH+POP`, `DUP1+POP`, `SWAP1+SWAP1`, `SWAP1` before commutative ops or flipped compares).
- Two execution backends share the same decoded `Program`:
  - `exec.rs` (Rattle-proved, portable): `match` loop over `RawInst` with pre-decoded immediates and fused ops.
  - `threaded.rs` (optimised builds on x86-64 AVX-512VL/VBMI/VBMI2; `lib.rs` picks one of the two as `engine`): direct-threaded `extern "C"` tail-call handlers (`16`-byte `{ handler, imm }` entries) with live state in registers (`ctx`, `ip`, `sp`, `gas`, `stack_base`, and top-of-stack cached in `ymm0`). `Machine` aligns the operand stack to 32 bytes with a 1-slot guard before each frame so `PUSH`/`POP` never branch on empty stack and 32-byte aligned vector loads/stores forward cleanly. 256-bit `ADD`/`SUB` use branchless 4-lane carry-lookahead in AVX-512VL; 256-bit comparisons use `vpcmpuq`; `MLOAD`/`MSTORE` inline a single unsigned bounds check against the current memory length; host operations call a single monomorphized trampoline. Handlers chain by sibling calls, which the compiler makes but does not promise: debug builds use `exec.rs`, and `every_handler_hands_over_without_growing_the_stack` loops each handler on a 256 KB stack.
- Soundness: `Analysis` computes static gas, required depth, and max growth from the original unfused bytecode before decoding, so early OutOfGas, StackUnderflow, and StackOverflow inside any fused or cancelled sequence are caught identically at block entry. Every exceptional halt consumes all gas and reverts the frame, so the observable result is identical. Dynamic gas inside a block sees gas lowered by the rest of the block's static gas; a charge that fails only because of that would be followed by OutOfGas later in the same block. Invalid-target `PUSH+JUMPI` checks the condition before halting. Checked by unit/differential tests, EEST (both suites), weave, and the mainnet window.
- CLZ is the only spec-dependent opcode; its handler checks `spec.eip7939_clz`, and both analysis and program caches are keyed by fork/CLZ.

### Measured limits (window stride 4)

- Mainnet window (472 blocks, 15,325 txs, 2.34 Ggas, rustc release, 1 thread): warm `txsum` rises from 2.58 Ggas/s (`0.387 ns/gas`) to 2.78 Ggas/s (+7.7%, Rattle-proved `exec.rs`) and 3.06 Ggas/s (+18.6%, `0.327 ns/gas`, `threaded.rs`); `blocks` rises from 2.52 to 2.94 Ggas/s (+16.7%); cold single-pass holds at 2.39 vs 2.38 Ggas/s (+0.3%) including decode cost; instructions drop 23.6% and store-forwarding stalls (`stli_other`) drop 15.4%.
- Warmth gating (32 calls or 512 backward jumps) decodes 823 of 2,723 executed contracts on a single pass (30.2%, 69.8% skipped), using 78.8 MB total (7.76x bytecode per decoded contract, 2.50x across all 2,963 window contracts; median 88.4 KB, max 416.5 KB) at 81.7 us median decode time (p95 189.4 us, max 247.0 us, 73.4 ms total).
- Merging per-depth handlers (`DUP`/`SWAP`/`DUP+op`/`host`) into shared parameterized handlers reduced code size but hurt indirect-branch prediction (+2.6% branch misses on mainnet) and cost ~8% on loop benchmarks, so specialized handlers are kept.

## JIT

`--jit N` in the node: a block is compiled once it has been visited N times (0, the default, is off). The node keeps one `forge::Forge`, which holds the current `forge::Engine`; a block takes the engine once and keeps it to its end, so all threads of a block share it. `--jit-mb` bounds the code memory of one engine.

### Pieces
| crate | what | proved |
|---|---|---|
| `jit` | a function from bytecode and its analysis to machine code: `compile(plan, joints, start, scratch)` leaves the bytes in `scratch`. Never runs anything. | memory safety, like any crate; not that the emitted code is right |
| `forge` | the runtime: code memory, counters, the jump into compiled code, host functions called from it | no (UNPROVED.md) |
| `evm::Desk` | what a host function may do with the running frame (storage, memory growth, hashing, logs), in safe code | yes |

`NativeSet::{COMPILES, ready, fly}` is the interface the interpreter sees. `forge::Compiled { inner, engine }` wraps any set of native contracts and adds the JIT to it. `ready` returns the contract's handle and `fly` is given that same handle. The slot in the shared code image can be written by another thread between the two calls, so it is read once. If `fly` still declines, the interpreter charges for the block itself.

The emitted code uses AVX (with the operating system saving its registers), BMI2, POPCNT and MOVBE and nothing wider. `forge::cpu` asks the processor itself with CPUID and XGETBV, through a 69-byte routine generated by `crates/forge/vectors/probe.py` (`src/probe.rs`); when any of the four is missing `Engine::new` returns nothing and `--jit` has no effect. The rest of the node picks its paths at compile time from `-C target-cpu`: every wide path has a portable one beside it, so a build for `x86-64-v3` contains no AVX-512.

### Unit of compilation: a trace
- A trace starts at a cell, follows fallthroughs and inlines static JUMP targets. At a JUMPI it prefers a branch back to its own start at the original stack height, then uses dead ends and visit counts to choose a side. It ends at a jump whose target is not known, at an operation left to the interpreter, at a block it already contains, at a block that already starts a compiled trace, or at a size limit. Running on into code that other traces hold would keep constants and registers across the seam, but it compiled every block 3.8 times on mainnet contracts. Ending there gives a quarter of the code at the same speed.
- Cells: one 64-bit code address per block start, plus one per joint (the operation after one that left compiled code). A cell first points to a stub that reports a miss. Traces jump to each other through cells, so nothing is ever patched in code. A dynamic jump looks up the 24-byte entry for its 64 bytes of code (a bit map of block starts, one of JUMPDESTs, and where that window's cells begin), tests the JUMPDEST bit, and counts block starts up to the pc to find the cell.
- A contract gets its cells and jump table in code memory when its first block is compiled; until then it has only visit counters. Most contracts never get that far. Joint cells are capped at one per 32 bytes of code plus 8 (512 at most); without a free one, the interpreter goes on to the next block start.
- In the node a helper thread compiles (`Forge::work`, `Engine::help`): the thread that crosses the threshold leaves an order and keeps interpreting, and enters the trace at the next visit after it is ready. If the block has 255 more visits before that, the thread stops waiting and compiles the block itself. Orders for blocks that a new trace already contains are dropped; such a block is ordered again only if it is still being entered by the interpreter after another full threshold of visits. Without a helper (state tests, replay, fuzzing) the thread that crossed the threshold compiles, so results do not depend on timing. A trace of 28 operations takes about 2 microseconds.
- Traces that a new trace leads to are compiled with it if their block has at least a quarter of the visits needed. The others wait for their own visits.
- A contract is copied into the engine after 32 block visits (half the threshold if that is less). Until then its handle in the code image is only a counter.
- Code memory is one memfd mapped twice, writable and executable, never both in one mapping. Nothing in it is ever freed or moved. Without a helper, a full engine compiles nothing more and turns each block away once.
- With a helper, a full engine is replaced. `Engine::heir` ranks the traces by visits per second times opcodes (at most 40) over bytes, compiles the best into a fresh engine until half of its memory is used, best first, and `Forge` publishes it. Running blocks finish on the old engine; the helper frees it when the last one lets go. A contract table that is full, or whose copies of code exceed half the code memory, ends an engine the same way. Peak memory is two engines for the length of the changeover.
- Visit rates come without counters. From half full on, each 1/32 of memory filled starts a round: a quarter of the traces have their table entry pointed at a 5-byte door in front of the trace, which jumps to the miss exit. The next visit costs one trip through the interpreter, which restores the entry and notes how long that took. The moving average of those waits is the reciprocal of the rate. A trace that has not come back by the time of the ranking counts its wait so far.
- A contract handle carries the number of the engine that gave it, so code cached across blocks never reaches a trace of another engine. An older engine still in use ignores newer handles.

### Values
- The operand stack exists only at compile time inside a trace. PUSH, DUP, SWAP and POP emit nothing, and return addresses pushed by an internal call become static jumps.
- A word is four limb ids. A limb is a constant, or a value with a register, a home in memory (its stack slot, or a spill cell) and a bound on its bits. Constants fold per limb; masks and shifts by whole limbs only rename; an addition skips carries the bounds rule out.
- Comparisons stay in the CPU flags until used. ISZERO flips the condition, JUMPI consumes it.
- Limb records are 16 bytes in a fixed array, ids are 16 bits, and a home is a 16-bit code from which the address follows by table. A bitmap marks the stack positions whose word changed; only those are looked at when the stack is written back. One workspace serves all compilations of an engine. Everything it keeps between two compilations is reset in `Pool::clear`: a verdict left in the shared zero limb once leaked from one contract to the next.
- `x * y / x` (the overflow check compilers emit) becomes a test that the product fits. Division by a known word multiplies by a reciprocal computed at compile time and stored after the trace.
- Registers: rbx context, rbp the stack slot at entry, r12 gas, r13 memory base, r14 memory length minus 31, r15 and rdx scratch, the other eight allocated.

### Loop headers

A trace that returns to its own block at the original stack height can jump directly to a register entry. Only the loop header gets such a trace: of the blocks the trace passed, the one with the lowest stack, and the lowest pc among those. A trace that starts elsewhere in the loop ends at the header, whichever block became hot first. The header is where the exit test sits, and after it the compiler knows the counter is not zero. The ordinary compilation tells `Header` in `crates/jit/src/loops.rs` which slots change and which words look like counters. A second compilation starts from fresh, independent 256-bit inputs. No equality, constant, product or bit bound inferred from one turn carries over by default.

- The stack check covers the whole compiled path. The first entry then loads changed limbs into up to eight general registers. Excess limbs keep their stack slots. A register input has no memory home, even on the first turn, since that slot can be stale on later turns.
- Up to two words updated by small additions or subtractions get a guarded 31-bit representation in r13 and r14. This is why the second pass accepts only stack operations, simple arithmetic, comparisons, bitwise operations, PC, GAS and branches. It restores the memory registers before transferring to another trace. A fallthrough past a branch on ISZERO proves that particular word nonzero, so decrementing it by one needs no borrow into higher limbs.
- The initial entry and the back edge must establish the same bounds. The initial guard checks memory. The back edge checks every bound the emitted arithmetic has not already proved. On failure, execution enters the ordinary full-width trace at the header, writing back current values first if the loop has run. No gas for the next turn has been charged yet.
- The back edge moves limbs to their header locations in parallel. The scheduler writes a destination only after its last reader, breaking cycles with rdx and using r15 for memory copies. Short spill-free loops that rotate registers can inline a second turn to cancel swaps. Both turns retain every block charge and side exit. An ADD followed by SWAP and POP can reuse the overwritten operand directly.
- The second pass must close at the same height and cover the same stack depth. Otherwise the original trace stands. The compiler skips the second pass for traces over 2 KiB of hot code or more than 16 live input words.

### Leaving
- Every exit that resumes execution writes the live stack back in 8-byte moves, in cold code after the trace where possible, so the interpreter continues from ordinary state.
- An exit writes back only what can still be read. `evm::dead_end_reach` follows the straight path from a block to a REVERT or INVALID and says how deep it reads the stack; a branch into such a path writes that many words. Helpers that never refuse (hashing, EXP, copies, TLOAD, own balance) have no exit at all, and those that refuse only an operation bound to halt (logs and TSTORE in a static frame, RETURNDATACOPY out of bounds) write back its operands alone.
- Exit kinds: `Op` (interpreter runs one operation, then returns at a joint), `Block` (stack bounds would fail: the interpreter raises the right halt), `Miss`, `BadJump`, and `Broke` (out of gas: the frame's state no longer matters, nothing is written back).
- Host operations (SLOAD, SSTORE, KECCAK256, logs, copies, balances and so on) are calls into `forge::helpers`. A helper answers done, broke, or refused. Refused means it changed nothing and the interpreter must run the operation, which is how a read that would wait for the disk, a tracing run or a static-call violation keeps one implementation. A first read of a slot that needs no wait is done by the helper. CALL and CREATE always leave.
- Memory growth, calldata past the end and product checks run in side stubs that save every register, so the straight path keeps its values.

### Gas
Block gas is charged at block entry exactly as in the interpreter, and blocks end at operations that observe gas, so gas is exact wherever it can be seen.

### Why it is believed to be right
The interpreter is the reference; results, gas, refunds, logs, storage, read sets and noted block fields must be the same.
- `crates/forge/src/weave.rs` generates programs with loops, branches, jump tables, internal calls, contracts calling each other and themselves, memory at awkward offsets and words at the edges of limbs. Each runs at five gas limits, including one short of enough. Dedicated loops rotate words, cross limb and counter bounds, nest, and expose intermediate gas and side exits. The unit suite also sweeps every gas limit through completion for generated loops. The unit tests run a few thousand in the gate, `tools/fuzz` target `compiled` runs them from mutated input.
- The state tests pass with every block compiled at its first visit (`tools/eest/run.py --jit 1`) and on both decoded engines with every contract warm from its first call (`--cfg eager`, `tools/fixtures/eest.sh`), and mainnet blocks replay identically, serial and speculative (`SW_REPLAY_JIT=1 tools/replay/replay.py`).
- In the node, every block is still checked against its header.

### Not done
- Loops through memory operations, helpers, or a different trace still pass their live values through the stack.
- Jumps through a return address the trace did not push are always indirect.
- Nothing is saved between runs: counters start at zero.

## Bench

- `python3 -I tools/bench/bench.py [--stride N] [--reps R] [--build rustc|rattle|both]` writes a corpus from `fixtures/large` (window blocks, prestate, senders), builds `crates/evmbench` with cargo release and as a Rattle `o3` whole-program binary, and runs both. Set `SW_BENCH_DIR`.
- The driver executes every block `R` times, sums the per-transaction minimum time, and checks gas used and receipts root of every block against the header (`bad_gas`, `bad_root` must be 0). `contract` lines attribute gas and time to the transaction target: the hot-contract microbench set.
- Under machine load use `perf stat -e instructions:u,cycles:u` deltas between two rep counts; instructions per gas is deterministic.
