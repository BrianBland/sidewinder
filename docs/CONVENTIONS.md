# Conventions (read before writing any crate)

## Simplicity

The smallest program that does the job wins. Before a crate, layer, thread, cache, file format, mode, option or trait is added, say what a user would lose without it; if the answer is a few percent or a test's comfort, leave it out. What has lost its reason is deleted with everything that served it, not switched off.

- **One way to do a thing.** One path for each job, one place for each format. An experiment that lost, and the switch that compared it, go in the commit that decides.
- **State is an enum whose variants carry their data.** No pair of booleans, no `Option` that is only set in some mode, no string or number that stands for a kind. A state that must not exist cannot be written down. Text is parsed once, at the edge, into such a type.
- **A `match` names every variant.** No `_` arm over our own enums, so that a new variant is an error wherever it matters.
- **No quiet defaults.** What is missing or wrong is an `Err` or a refusal, never `0`, an empty list or "go on".
- **No boolean parameters.** Two functions, or an enum.
- **Small functions:** at most 60 lines, 5 parameters, 4 levels of nesting. Leave early (`let … else`), put guards into the `match`.
- **No layer with one user, no trait with one implementation,** unless a proof or a test needs the seam.

`tools/simple.py` holds the line, and the gate runs it: lines, branches, Python lines, options and the findings of some thirty strict lints, counted for each crate and compared with `tools/simple.json`. No count may rise; `--write` takes over the lower ones. `python3 -I tools/simple.py NAME` lists the places of one crate.

## Crate layout

```
crates/NAME/
  BUILD.bazel
  src/lib.rs            wave A: Rust dialect, safety proved automatically by Rattle
  src/*.rs
  src/fast/*.rt         wave B: plain Rattle fast paths with contracts (later)
  specs/*.antt          wave B
  proofs/*.antt         wave B
```

`BUILD.bazel`:

```
load("@rattle//bazel:rules.bzl", "rattle_library", "rattle_test")

rattle_library(
    name = "NAME",
    deps = ["@rattle//library/std", "//crates/OTHER"],
)

rattle_test(
    name = "NAME_test",
    size = "small",
    crate = ":NAME",
)
```

The crate name equals the directory name (snake_case). Other crates refer to it as `NAME::`.

## Waves

- **Wave A (now):** Rust dialect (`.rs` files). In this dialect Rattle proves memory safety automatically. Overflow, bad indices and bad shifts panic, and casts truncate. No contracts are allowed in `.rs` files. Write ordinary, simple, idiomatic Rust: a subset that is obviously supported.
- **Wave B (once the compiler runs):** profile, then re-implement hot paths as plain Rattle `.rt` modules with `requires`/`ensures` and AnTT proofs. The wave A code is the oracle.

## The Rust dialect is not Rust: rules for blind authoring (no compiler yet)

Read `.claude/skills/rattle/SKILL.md`, `toolchain/rattle/rattle/docs/GUIDE.md` (sections "Starting without proofs", "What is missing") and `toolchain/rattle/rattle/tests/dialect/README.md` (at least "Settings", "What has no size" and "Gotchas in lookup").

- **Missing:** `static mut`, `union`, `repr(packed)`, `asm!`, `core::arch`, `include_bytes!`, `include_str!`, proc macros, `build.rs`, unwinding. There are no crates.io crates at all.
- `str`, `[T]` and `dyn Trait` are not types. Write `&str`, `&[T]`, `Box<dyn Trait>`. Don't write `impl Trait for [T]` or `impl Trait for str`. Avoid `?Sized` generics.
- Before calling any library method, grep for it in `toolchain/rattle/rattle/library/{core,alloc,std}/src`. The library lacks many rarer methods, and lookup can silently pick a different method with the same name. Prefer explicit loops and indices over iterator-adapter chains. Prefer free functions and inherent methods over traits. Avoid trait objects.
- Prefer fixed arrays `[u64; 4]`, `[u8; 32]`, slices and `Vec`. Hash maps and sets come from `crates/keyed` (`keyed::HashMap::default()`); the gate rejects the std ones. std's hasher is SipHash under rustc and a fixed-seed fold under Rattle; `keyed` is a folded multiply with one random seed per process, so callers who pick addresses or slots can't precompute collisions. Never let a result, a wire format or a file depend on its values or on iteration order.
- The node program (`tools/node`) and the store's unproved crates are outside the proofs. For them `tools/simple.py` also counts the places that can panic (indexing, `unwrap`, `expect`, methods like `Vec::remove`). Prefer `get`, `first_chunk`, `let … else`; logic that reads what others send belongs in a crate.
- In a crate with `#![never_panics]` (listed in `tools/never_panics.txt`) the maps and sets come from `keyed::lawful` (`HashMap`, `HashSet`): the dialect's own are proved only safe, and a lookup or an insert in them counts as "may panic". There is no ordered map that is proved: `BTreeMap` and `BTreeSet` may panic by their contract, so keep a sorted `Vec`. A struct or enum used as a key derives `PartialEq`, `Eq`, `Hash` (and `PartialOrd`, `Ord`) with those names imported from `std::lang::rust::native` behind `#[cfg(feature = "rattle")]`, in a `.rs` file of its own with `crate_features = ["rattle"]` in BUILD.bazel (`crates/gossipsub/src/id.rs`): the import holds for every derive in the file. Such a crate cannot read the clock either (`SystemTime::now`, `Instant::now` may panic): take the time as an argument.
- Integer ops: use `wrapping_*`, `overflowing_*`, `carrying_add`, `borrowing_sub`, `carrying_mul`, `rotate_left`, `from_be_bytes`/`to_be_bytes`, `leading_zeros` and `u128` where the semantics need them. Plain `+`/`-`/`*` abort on overflow.
- Consts: `const` arrays are fine. Large tables can be `const` arrays or `static` (immutable) arrays. Generating tables at startup is fine too.
- Panics abort the process (SIGILL). Return `Option`/`Result` for input-dependent failure; never panic on untrusted input.
- No comments anywhere: no `//`, no `///`, no `//!`. Names must carry the meaning.
- `#[cfg(test)] mod tests;` in `lib.rs`, with tests in `src/tests.rs` as `#[test] fn name() { assert!(..); }`.

## Stand-in check with rustc (mandatory until Rattle builds)

Wave A code must also be valid Rust. Before reporting, copy the crate (and the crates it depends on, as path dependencies) into a throwaway cargo workspace in your scratchpad or under `/tmp/sw-rustc-NAME`. Never put it in the repo. Run `cargo test` (debug, so overflow checks are on) and `cargo test --release`. Code that passes rustc still has to respect the Rattle library surface: grep for every method. Code that fails rustc is certainly broken. Don't add Cargo files to the repo.

## Tests and vectors

- Never write an expected value from memory. Every expected value comes from a deterministic oracle script committed as `crates/NAME/vectors/gen.py` (stdlib only, run with `python3 -I`) or from a tool invocation recorded in that script, using `cast` (foundry) or the local node's RPC (`web3_sha3`, block data). The script emits Rust source: `src/vectors.rs` with `pub const CASES: &[(...)]` (`#[cfg(test)]` gated). Commit both the script and its output.
- Tests must be able to fail for a real bug: official vectors, edge cases at limb and word boundaries, round trips through independent code, and cross-checks against mainnet data. No tautologies.
- Cover adversarial inputs for decoders: truncation, non-canonical encodings, oversized lengths.
- Vector tables: emit bytes as `b"..."` hex in `&[u8]` fields (never `&str`), each literal or static at most 65,536 bytes (chunk larger ones as `&[&[u8]]`); large `&str` tables fail to prove.
- `tools/rattle_green.txt` lists crates that build, prove and pass tests under Rattle; the gate builds and tests them. A green crate must stay green.
- No absolute home paths in tracked files (the gate rejects `/home/<user>`), and no default that fits only one machine. Local sources go behind the environment variables below, with no default; a script that needs one says which and stops. Cite sources by project and path, or by crate name and version.

| Variable | What it points to |
|---|---|
| `SW_BASE_RPC` | JSON-RPC URL of a Base mainnet node, read as an oracle |
| `SW_L1_RPC`, `SW_L1_BEACON` | an Ethereum mainnet execution node and beacon node |
| `BASE_REPO` | a checkout of base/base, read by the generators |
| `SW_BASE_CHAINS` | `crates/common/chains/src/config.rs` of that checkout, read by the tools for execution-layer bootnodes |
| `SW_BASE_COMPOSE` | optional: any file that lists `enode://` URLs of peers to dial first |
| `SW_EXECUTION_APIS` | the `tests` directory of ethereum/execution-apis |
| `EEST_FIXTURES` | the `state_tests` directory of an execution-spec-tests release |
| `EEST_BLOCKS` | the `blockchain_tests` directory of an execution-specs release that has Amsterdam |
| `SW_ETHBLOCKS_DIR` | where `tools/ethblocks` builds (default under `/tmp`) |
| `EEST_ENGINE` | the `blockchain_tests_engine` directory of the same release |
| `SW_RETH_DATA`, `SW_RETH_MDBX` | the data directory of a synced Base reth node, and its `db/mdbx.dat` |
| `SW_COIL_DIR` | where `tools/import` writes snapshots |
| `MDBX_SRC` | the libmdbx source that reth vendors, for the `mdbx` generator |
| `RATTLE_DIR` | the Rattle checkout that `toolchain/setup.sh` creates or updates |

Build and scratch directories default to `/tmp/sw-*` and have their own variables (`SW_RUSTC_DIR`, `SW_NODE_DIR`, `SW_EEST_DIR`, `SW_FUZZ_DIR` and so on).

## Performance-shaped APIs (even in wave A)

- Hot functions take `&[u8]`, `&mut [u8; N]` or `&[u64; 4]`, and don't allocate. Return fixed arrays.
- Provide batch entry points where SIMD will later apply: `keccak256_batch`, `recover_batch`.
- Zero-copy decoding: decoders return views (offsets and lengths into the input) and never copy payloads.

## Ownership when several agents work in parallel

Each agent owns exactly the directories its task names. It touches nothing else, never commits and never pushes. The lead reviews and lands the changes.
- Rattle runs each test in its own process with a 60 s cap (`run_tests.sh` arg 4); long randomized tests set `args = ["300"]` on `rattle_test`, not `slow`.
- `sys` is proved over `std::os::linux` (stand-in impl in `sys/src/kernel/standin.rs` behind `cfg(not(feature = "rattle"))`, chosen in `sys/src/kernel.rs`); anything needing raw memory, io_uring, O_DIRECT or futex goes in unproved `sysraw`, never back into `sys`.
- Statics with `Option` fields or referencing other consts need `const_eval = True`; write shifted consts as literals (`1_048_576`, not `1 << 20`).

## Performance bar
- Hot paths (EVM interp/JIT, u256, keccak, secp256k1, pairings, AEAD, codecs, trie hashing, MV-memory, coil lookups) must beat the best human-written implementations. Measured, not argued.
- Use the processor's full instruction set (AVX-512 F/DQ/BW/VL/IFMA/VBMI/VBMI2/VPOPCNTDQ/BITALG, GFNI, VAES, VPCLMULQDQ, SHA-NI, ADX, BMI2), always beside a proved portable version. Today the fast path is chosen when the crate is compiled, by `cfg(target_feature)`, and only rustc builds it (docs/PROOFS.md). Proved `asm fn` kernels chosen at run time are the goal, not the state: the tree has none.
- Generate kernels from deterministic generator scripts (schedule + proof), autotune variants by measurement; never hand-maintain long asm.
- Missing instructions/codegen go into the Rattle fork (`toolchain/` patch), validated byte-exact vs GNU as and differentially vs the CPU.
- Every perf change records before/after (Rattle O3 proved, rustc release, best-known external) in the owning doc.
