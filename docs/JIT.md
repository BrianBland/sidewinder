# EVM interpreter and JIT

Machine-oriented. Two tiers: a block-analysed interpreter (`crates/evm`), and a compiler of hot paths to x86-64 (`crates/jit`, `crates/forge`). The interpreter runs everything the first few times, every operation that needs the host in a way compiled code does not cover, and everything when the JIT is off.

## Interpreter

Files: `crates/evm/src/analysis.rs`, `interpreter.rs`, `types.rs` (`Bytecode::analysis`).

- `analyze(padded, len, table) -> Analysis { blocks: Vec<u64> }`, one entry per pc (`len + 1`), non-zero only at block starts. Cached in the code image behind `Bytecode` (two `OnceLock`s: opcode table with and without CLZ). `Bytecode` and `FrozenCode` share one image, so every worker thread sees the same analysis and the same JIT handle.
- Entry layout: bits 0..40 static gas of the block, 40..51 stack items required on entry, 51..62 max stack growth, bit 63 "starts with JUMPDEST". Heights clamp at 1025, which always fails the check.
- Block starts: pc 0, every JUMPDEST, the op after a terminator. Terminators: STOP, JUMP, JUMPI, RETURN, REVERT, SELFDESTRUCT, undefined ops, and every op that observes exact gas: GAS, SSTORE (sentry), CALL, CALLCODE, DELEGATECALL, STATICCALL, CREATE, CREATE2. Because gas observers end their block, no per-instruction gas correction table exists.
- Runtime: block entry charges static gas and checks both stack bounds once. Entry points: `run()` entry (frame start or resume after CALL/CREATE), JUMP/JUMPI taken (the table lookup is also the jumpdest check; the JUMPDEST op is skipped), JUMPI fallthrough, after GAS, after SSTORE, fallthrough into a JUMPDEST.
- Per op: fetch, one `match`, handler. No validity, gas or stack checks. `pc`, `sp`, `gas` are locals, written back to `Frame` only on exit. Stack is `&mut [U256; 1024]` indexed `sp.wrapping_sub(n) & 1023`, so there is no bounds check and no checked arithmetic.
- Soundness: within a block an early OutOfGas, StackUnderflow or StackOverflow replaces a later exceptional halt of the same frame. Every exceptional halt consumes all gas and reverts the frame, so the observable result is identical. Dynamic gas inside a block sees gas lowered by the rest of the block's static gas; a charge that fails only because of that would be followed by OutOfGas later in the same block. Checked by EEST (both suites) and the mainnet window.
- CLZ is the only spec-dependent opcode; its handler checks `spec.eip7939_clz`, and the analysis is keyed by that flag.

### Measured limits (Zen 5, rattle o3, window stride 4)

- 2.88 Ggas/s; `interpreter::run` 58.6% self, keccak-f 8.8%.
- Dispatch: the opcode `match` becomes a jump table over 0xf0..0x60 and a 4-compare chain for the PUSH/DUP/SWAP/LOG range arms. Spelling the ranges as literal alternatives gives one 256-entry table: instructions -1.7%, branch misses +18%, L1i misses +13%, 13% slower. One shared indirect jump predicts worse than the split dispatch. Threaded dispatch (a jump per handler) cannot be written in source.
- Store forwarding: about 100M `ls_bad_status2.stli_other` per window pass (4.6G cycles); at 10-15 cycles each that is up to a quarter of the cycles. Samples sit after the 32-byte SWAP load of the stack top, the 32-byte `vandps`/`vorps` memory operands of AND/OR, and the second 16-byte half of DUP. Results computed in GPRs (arithmetic, comparisons, pushes) are stored as four 8-byte moves; `U256` copies are 16- or 32-byte loads, which cannot forward from them. Limb-wise loads behind `black_box` cut the stalls 30% but add 19% instructions (net 9% slower); a `Simd<u64, 4>` store in `poke` compiles to the same code. Source cannot pick access widths here.

## JIT

`--jit N` in the node: a block is compiled once it has been visited N times (0, the default, is off). The node keeps one `forge::Forge`, which holds the current `forge::Engine`; a block takes the engine once and keeps it to its end, so all threads of a block share it. `--jit-mb` bounds the code memory of one engine.

### Pieces
| crate | what | proved |
|---|---|---|
| `jit` | a pure function from bytecode and its analysis to machine code: `compile(plan, joints, start) -> Trace`. Never runs anything. | memory safety, like any crate; not that the emitted code is right |
| `forge` | the runtime: code memory, counters, the jump into compiled code, host functions called from it | no (UNPROVED.md) |
| `evm::Desk` | what a host function may do with the running frame (storage, memory growth, hashing, logs), in safe code | yes |

`NativeSet::{COMPILES, ready, fly}` is the interface the interpreter sees. `forge::Compiled { inner, engine }` wraps any set of native contracts and adds the JIT to it. `ready` returns the contract's handle and `fly` is given that same handle. The slot in the shared code image can be written by another thread between the two calls, so it is read once. If `fly` still declines, the interpreter charges for the block itself.

### Unit of compilation: a trace
- A trace starts at a cell, follows fallthroughs and inlines static JUMP targets. At a JUMPI it prefers a branch back to its own start at the original stack height, then uses dead ends and visit counts to choose a side. It ends at a jump whose target is not known, at an operation left to the interpreter, at a block it already contains, or at a size limit.
- Cells: one 64-bit code address per block start, plus one per joint (the operation after one that left compiled code). A cell first points to a stub that reports a miss. Traces jump to each other through cells, so nothing is ever patched in code. A dynamic jump looks up the 24-byte entry for its 64 bytes of code (a bit map of block starts, one of JUMPDESTs, and where that window's cells begin), tests the JUMPDEST bit, and counts block starts up to the pc to find the cell.
- A contract gets its cells and jump table in code memory when its first block is compiled; until then it has only visit counters. Most contracts never get that far. Joint cells are capped at one per 32 bytes of code plus 8 (512 at most); without a free one, the interpreter goes on to the next block start.
- In the node a helper thread compiles (`Forge::work`, `Engine::help`): the thread that crosses the threshold leaves an order and keeps interpreting, and enters the trace at the next visit after it is ready. If the block has 255 more visits before that, the thread stops waiting and compiles the block itself. Without a helper (state tests, replay, fuzzing) the thread that crossed the threshold compiles, so results do not depend on timing. A trace takes about 30 microseconds and saves about 0.1 per visit.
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
- Exit kinds: `Op` (interpreter runs one operation, then returns at a joint), `Block` (stack bounds would fail: the interpreter raises the right halt), `Miss`, `BadJump`, and `Broke` (out of gas: the frame's state no longer matters, nothing is written back).
- Host operations (SLOAD, SSTORE, KECCAK256, logs, copies, balances and so on) are calls into `forge::helpers`. A helper answers done, broke, or refused. Refused means it changed nothing and the interpreter must run the operation, which is how a cold read, a tracing run or a static-call violation keeps one implementation. CALL and CREATE always leave.
- Memory growth, calldata past the end and product checks run in side stubs that save every register, so the straight path keeps its values.

### Gas
Block gas is charged at block entry exactly as in the interpreter, and blocks end at operations that observe gas, so gas is exact wherever it can be seen.

### Why it is believed to be right
The interpreter is the reference; results, gas, refunds, logs, storage, read sets and noted block fields must be the same.
- `crates/forge/src/weave.rs` generates programs with loops, branches, jump tables, internal calls, contracts calling each other and themselves, memory at awkward offsets and words at the edges of limbs. Each runs at five gas limits, including one short of enough. Dedicated loops rotate words, cross limb and counter bounds, nest, and expose intermediate gas and side exits. The unit suite also sweeps every gas limit through completion for generated loops. The unit tests run a few thousand in the gate, `tools/fuzz` target `compiled` runs them from mutated input.
- The state tests pass with every block compiled at its first visit (`tools/eest/run.py --jit 1`), and mainnet blocks replay identically, serial and speculative (`SW_REPLAY_JIT=1 tools/replay/replay.py`).
- In the node, every block is still checked against its header.

### Not done
- Loops through memory operations, helpers, or a different trace still pass their live values through the stack.
- Jumps through a return address the trace did not push are always indirect.
- Nothing is saved between runs: counters start at zero.

## Bench

- `python3 -I tools/bench/bench.py [--stride N] [--reps R] [--build rustc|rattle|both]` writes a corpus from `fixtures/large` (window blocks, prestate, senders), builds `crates/evmbench` with cargo release and as a Rattle `o3` whole-program binary, and runs both. Set `SW_BENCH_DIR`.
- The driver executes every block `R` times, sums the per-transaction minimum time, and checks gas used and receipts root of every block against the header (`bad_gas`, `bad_root` must be 0). `contract` lines attribute gas and time to the transaction target: the hot-contract microbench set.
- Under machine load use `perf stat -e instructions:u,cycles:u` deltas between two rep counts; instructions per gas is deterministic.
