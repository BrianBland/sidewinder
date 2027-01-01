# EVM interpreter and JIT

Machine-oriented. Two tiers: an interpreter of the raw bytecode (`crates/evm`), and a compiler of hot paths to x86-64 (`crates/jit`, `crates/forge`). The interpreter runs everything the first few times, every operation that needs the host in a way compiled code does not cover, and everything when the JIT is off.

## Interpreter

Files in `crates/evm/src`: `analysis.rt`, `walk.rt`, `raw.rt`, `raw/dispatch/{plain.rt,fast.rs}`, `bare/{safe.rt,fast.rs}`, `interpreter.rt`, `machine.rt`, `types.rt` (`Bytecode`).

- `analyze(padded, len, table) -> Analysis { starts, ranks, blocks }`, a rank-indexed bitvector of block starts and packed block headers. Cached in the code image behind `Bytecode` (two `OnceLock`s: opcode table with and without CLZ, plus separate elder caches for Merge/Shanghai). `Bytecode` and `FrozenCode` share one image, so every worker thread sees the same analysis and JIT handle.
- Entry layout: bits 0..40 static gas of the block, 40..51 stack items required on entry, 51..62 max stack growth, bit 63 "starts with JUMPDEST". Heights clamp at 1025, which always fails the check.
- Block starts: pc 0, every JUMPDEST, the op after a terminator. Terminators: STOP, JUMP, JUMPI, RETURN, REVERT, SELFDESTRUCT, undefined ops, and every op that observes exact gas: GAS, SSTORE (sentry), CALL, CALLCODE, DELEGATECALL, STATICCALL, CREATE, CREATE2. Because gas observers end their block, no per-instruction gas correction table exists.
- Nothing is decoded, folded or fused ahead of time: that is the compiler's work. Both loops below read the bytes of the contract, charge static gas and check the stack once per block, and stop at the same places with the same results.
  - `walk.rt`: a `match` loop, portable and proved. Rattle builds, debug builds and processors without AVX-512 run it, and tests take it as the reference. It has two proved arms for the shared bodies below, with one contract: Rattle and debug builds go through the bodies (`turn` in `raw/dispatch/plain.rt`), optimised builds through its own arms (`act`), which scalar code runs faster.
  - `raw/dispatch/fast.rs`: optimised builds for x86-64 with AVX-512 VL, VBMI and VBMI2 run this one, with the JIT and without. One `extern "C"` handler per opcode, chained by sibling calls through a table indexed by the next byte. Context, instruction pointer, stack pointer, gas, stack base and table stay in registers, and the top of the stack in `ymm0`. 102 opcodes have their body in `raw.rt`, in safe code that is proved: 93 of them against the paper's machine; 9 that read the frame's words against those words. A body names places by the types of `bare`: a pointer in this loop, a checked index in the plain one. The way from handler to handler, the entry into a block and into compiled code, KECCAK256 and what hands an operation on are `unsafe` code without a proof. The compiler makes the sibling calls but does not promise them, so `every_handler_hands_over_without_growing_the_stack` loops each handler on a 256 KB stack.
- The table is a constant per database, rules (before CLZ, with CLZ, Amsterdam) and whether there is a JIT, so no handler asks for any of them. An opcode that needs only the machine and has no handler of its own runs the proved `step`. One that needs the host goes through `Around::reach`, the code the plain loop uses.
- A frame's context is `evm::Context`, the structure compiled code works on, with the loop's own fields behind it. It is filled once per run of a frame, however often execution changes between the loop and compiled code.
- Soundness: every exceptional halt consumes all gas and reverts the frame, so an OutOfGas, StackUnderflow or StackOverflow found at the entry of a block gives the same result as one found at the instruction. Dynamic gas inside a block sees gas lowered by the rest of the block's static gas; a charge that fails only because of that would be followed by OutOfGas later in the same block. A loop that ended without saying why reports `Step::Astray`, the engine's error, and never a stop. Checked by comparing both loops on generated programs, by the state tests, by weave and by mainnet blocks.

## JIT

In the node a block is compiled once it has been visited 16 times. The node keeps one `forge::Forge`, which holds the current `forge::Engine`; a block takes the engine once and keeps it to its end, so all threads of a block share it. The plan of the memory bounds the code memory of one engine.

### Pieces
| crate | what | proved |
|---|---|---|
| `jit` | a function from bytecode and its analysis to machine code: `compile(plan, joints, start, scratch)` leaves the bytes in `scratch`. Never runs anything. | memory safety, like any crate; not that the emitted code is right |
| `forge` | the runtime: code memory, counters, the jump into compiled code, host functions called from it | no (UNPROVED.md) |
| `evm::Desk` | what a host function may do with the running frame (storage, memory growth, hashing, logs), in safe code | yes |

`NativeSet::{COMPILES, board, settle, ready, fly}` is the interface the interpreter sees. The plain loop uses `ready` and `fly`, the threaded one the other two (see Handover). `forge::Compiled { inner, engine }` wraps any set of native contracts and adds the JIT to it. `ready` returns the contract's handle and `fly` is given that same handle. The slot in the shared code image can be written by another thread between the two calls, so it is read once. If `fly` still declines, the interpreter charges for the block itself.

The emitted code uses AVX (with the operating system saving its registers), BMI2, POPCNT and MOVBE and nothing wider. `forge::cpu` asks the processor itself with CPUID and XGETBV, through a 69-byte routine generated by `crates/forge/vectors/probe.py` (`src/probe.rs`); when any of the four is missing `Engine::new` returns nothing and all code is interpreted. The rest of the node picks its paths at compile time from `-C target-cpu`: every wide path has a portable one beside it, so a build for `x86-64-v3` contains no AVX-512.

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

### Handover
- `board` writes into the context what the loop needs to count and to enter without asking: the cells, the visit counters, the threshold, the address of the miss stub and the entry stubs. A visit to a block is then a load of its cell and a compare; a cell that holds a trace is entered at once, otherwise the counter goes up. `settle` is the slow path: the first visits of a contract, a counter at the threshold, a trace behind its door.
- `run` saves the callee-saved registers once per run of a frame and calls the loop's first handler. `hop` goes from a handler into a trace, and an exit goes back by a jump to one of five handlers in `Context::landings`: an operation for the interpreter, a block, a miss, a bad jump, out of gas. Stack pointer and gas stay in registers and the word stack is in memory at every exit, so either way costs a few moves. A handler hands over in the middle of a run and never returns to the one before it.
- The exit for an operation carries its opcode and its joint. The loop runs that one operation, then looks at the joint's cell. An operation that ends its block has no joint, since the block after it has a cell of its own.
- `Engine::fly` serves the plain loop with the same traces: it fills a context, enters through `enter`, and its landings (`backs`) return to the caller.
- A set of natives that wraps another has to forward `board` and `settle`. The defaults say that there is no compiler, and then everything is interpreted.

### Values
- The operand stack exists only at compile time inside a trace. PUSH, DUP, SWAP and POP emit nothing, and return addresses pushed by an internal call become static jumps.
- A word is four limb ids. A limb is a constant, or a value with a register, a home in memory (its stack slot, or a spill cell) and a bound on its bits. Constants fold per limb; masks and shifts by whole limbs only rename; an addition skips carries the bounds rule out.
- Comparisons stay in the CPU flags until used. ISZERO flips the condition, JUMPI consumes it.
- Limb records are 16 bytes in a fixed array, ids are 16 bits, and a home is a 16-bit code from which the address follows by table. A bitmap marks the stack positions whose word changed; only those are looked at when the stack is written back. One workspace serves all compilations of an engine. Everything it keeps between two compilations is reset in `Pool::clear`: a verdict left in the shared zero limb once leaked from one contract to the next.
- `x * y / x` (the overflow check compilers emit) becomes a test that the product fits. Division by a known word multiplies by a reciprocal computed at compile time and stored after the trace.
- Registers: rbx context, rbp the stack slot at entry, r12 gas, r13 memory base, r14 memory length minus 31, r15 and rdx scratch, the other eight allocated.

### Loop headers

A trace that returns to its own block at the original stack height can jump directly to a register entry. Only the loop header gets such a trace: of the blocks the trace passed, the one with the lowest stack, and the lowest pc among those. A trace that starts elsewhere in the loop ends at the header, whichever block became hot first. The header is where the exit test sits, and after it the compiler knows the counter is not zero. The ordinary compilation tells `Header` in `crates/jit/src/loops.rt` which slots change and which words look like counters. A second compilation starts from fresh, independent 256-bit inputs. No equality, constant, product or bit bound inferred from one turn carries over by default.

- The stack check covers the whole compiled path. The first entry then loads changed limbs into up to eight general registers. Excess limbs keep their stack slots. A register input has no memory home, even on the first turn, since that slot can be stale on later turns.
- Up to two words updated by small additions or subtractions get a guarded 31-bit representation in r13 and r14. This is why the second pass accepts only stack operations, simple arithmetic, comparisons, bitwise operations, PC, GAS and branches. It restores the memory registers before transferring to another trace. A fallthrough past a branch on ISZERO proves that particular word nonzero, so decrementing it by one needs no borrow into higher limbs.
- The initial entry and the back edge must establish the same bounds. The initial guard checks memory. The back edge checks every bound the emitted arithmetic has not already proved. On failure, execution enters the ordinary full-width trace at the header, writing back current values first if the loop has run. No gas for the next turn has been charged yet.
- The back edge moves limbs to their header locations in parallel. The scheduler writes a destination only after its last reader, breaking cycles with rdx and using r15 for memory copies. Short spill-free loops that rotate registers can inline a second turn to cancel swaps. Both turns retain every block charge and side exit. An ADD followed by SWAP and POP can reuse the overwritten operand directly.
- The second pass must close at the same height and cover the same stack depth. Otherwise the original trace stands. The compiler skips the second pass for traces over 2 KiB of hot code or more than 16 live input words.

### Leaving
- Every exit that resumes execution writes the live stack back in 8-byte moves, in cold code after the trace where possible, so the interpreter continues from ordinary state.
- An exit writes back only what can still be read. `evm::dead_end_reach` follows the straight path from a block to a REVERT or INVALID and says how deep it reads the stack; a branch into such a path writes that many words. Helpers that never refuse (hashing, EXP, copies, TLOAD, own balance) have no exit at all, and those that refuse only an operation bound to halt (logs and TSTORE in a static frame, RETURNDATACOPY out of bounds) write back its operands alone.
- Exit kinds: `Op` (interpreter runs one operation, then returns at a joint), `Block` (stack bounds would fail: the interpreter raises the right halt), `Miss`, `BadJump`, and `Broke` (out of gas: the frame's state no longer matters, nothing is written back).
- Host operations (SLOAD, SSTORE, KECCAK256, logs, copies, balances and so on) are calls into `forge::helpers`. A helper answers done, broke, or refused. Refused means it changed nothing and the interpreter must run the operation, which is how a read that would wait for the disk, a tracing run or a static-call violation keeps one implementation. A first read of a slot that needs no wait is done by the helper. CALL and CREATE always leave. Under Amsterdam a trace reads the contract through the reading that marks changed opcodes (`docs/EVM.md`): SLOAD, SSTORE, BALANCE, EXTCODESIZE and EXTCODEHASH call helpers of their own, which charge the new costs and the state gas, and every other marked opcode leaves. DUPN, SWAPN and EXCHANGE emit nothing, like DUP and SWAP.
- Memory growth, calldata past the end and product checks run in side stubs that save every register, so the straight path keeps its values.

### Gas
Block gas is charged at block entry exactly as in the interpreter, and blocks end at operations that observe gas, so gas is exact wherever it can be seen.

### Why it is believed to be right
The interpreter is the reference; results, gas, refunds, logs, storage, read sets and noted block fields must be the same.
- `crates/forge/src/tests/weave.rs` generates programs with loops, branches, jump tables, internal calls, contracts calling each other and themselves, memory at awkward offsets and words at the edges of limbs. Each runs at five gas limits, including one short of enough. Dedicated loops rotate words, cross limb and counter bounds, nest, and expose intermediate gas and side exits. The unit suite also sweeps every gas limit through completion for generated loops. The unit tests run a few thousand in the gate, `tools/fuzz` target `compiled` runs them from mutated input.
- The state tests pass with every block compiled at its first visit (`tools/eest/run.py --jit 1`) on a portable and a native build (`tools/fixtures/eest.sh`), and mainnet blocks replay identically, serial and speculative (`SW_REPLAY_JIT=1 tools/replay/replay.py`).
- In the node, every block is still checked against its header.

### Not done
- Loops through memory operations, helpers, or a different trace still pass their live values through the stack.
- Jumps through a return address the trace did not push are always indirect.
- Nothing is saved between runs: counters start at zero.

## Bench

- The driver executes every block `R` times, sums the per-transaction minimum time, and checks gas used and receipts root of every block against the header (`bad_gas`, `bad_root` must be 0). `contract` lines attribute gas and time to the transaction target: the hot-contract microbench set.
- Under machine load use `perf stat -e instructions:u,cycles:u` deltas between two rep counts; instructions per gas is deterministic.
