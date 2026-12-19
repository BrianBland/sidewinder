# Rattle codegen and performance probes

Machine-oriented record of what the Rattle compiler (commit in `toolchain/RATTLE_COMMIT`, `3237c149`) generates, measured 2026-12-18. Complements `docs/RATTLE_NOTES.md`. Probe sources lived in a throwaway Bazel workspace outside the repo; the pieces needed to rebuild them are in "Reproduce" and the appendix.

## Method

- Host: Zen 5, 16C/32T, Linux 7.2. The host was under heavy unrelated load for the whole session (load average 30 to 190), so every number is a minimum: each harness takes 201 or 301 samples of 1 to 4 ms, each binary ran 8 times interleaved with the others, pinned to one core, and the table reports the least sample (ns per operation). Minima were stable to about 1% across Rattle build modes; medians were not and are omitted. Treat differences under 3% as noise.
- Timer: `std::time::Instant` (Rattle and rustc), `clock_gettime(CLOCK_MONOTONIC)` (C).
- Rattle modes: `o3+wp` = `rattle_binary(proved = False, o3 = True, whole_program = True)`; `proved` = `rattle_binary(o3 = True, whole_program = True)` (verdict build); `dev` = `proved = False` with no level.
- rustc 1.99.1 stand-in: same sources as path crates, `opt-level=3, lto="fat", codegen-units=1, panic="abort"`; `native` adds `-C target-cpu=native`; `checked` adds `overflow-checks = true`.
- Benchmarks are the unmodified `crates/keccak`, `crates/u256`, `crates/secp256k1` (field made `pub` in the copy). One `main.rs` in the Rust dialect serves both compilers. Result checksums were equal across all five Rattle modes and all three rustc modes. No miscompilation was seen.

## Numbers

ns per operation, least sample. `plain` is the same source renamed `.rs` to `.rt` and built unproved, so it has no automatic checks at all. That needed one edit: `#[derive(Drop)]` on `Keccak256`.

| Benchmark | Rattle o3+wp | Rattle proved | Rattle plain (no checks) | Rattle dev | rustc native | rustc generic | rustc native checked |
|---|---|---|---|---|---|---|---|
| keccak_f1600 (1 permutation) | 164.9 | 165.8 | 166.1 | 462 | 172.0 | 251.6 | 171.4 |
| keccak256, 32 B, chained | 171.1 | 171.0 | 241.9 (see B1) | 521 | 182.1 | 283.9 | 258.9 |
| keccak256, 1088 B | 1530 | 1529 | 1534 | 4692 | 2400 | 2665 | 1889 |
| u256 add | 0.39 | 0.39 | 0.39 | 1.20 | 0.40 | 0.39 | 0.40 |
| u256 mul (low 256) | 1.85 | 1.83 | 1.87 | 15.9 | 1.70 | 1.98 | 1.71 |
| u256 mul_full | 4.90 | 4.89 | 4.88 | 13.6 | 4.34 | 4.47 | 4.36 |
| u256 div_rem 256/128 | 29.0 | 29.1 | 28.7 | 46.1 | 33.2 | 27.8 | 33.0 |
| u256 div_rem 256/247 | 16.9 | 16.9 | 18.3 | 36.8 | 25.5 | 16.9 | 25.3 |
| u256 mulmod | 63.8 | 62.4 | 60.9 | 111 | 56.6 | 49.8 | 55.6 |
| secp256k1 Fe mul | 14.5 | 14.5 | 14.5 | 27.2 | 11.5 | 11.6 | 11.6 |
| secp256k1 Fe sqr | 14.5 | 14.5 | 14.5 | 28.2 | 11.5 | 11.6 | 11.6 |
| secp256k1 Fe add | 3.83 | 3.83 | 3.83 | 5.53 | 3.58 | 3.54 | 3.56 |
| secp256k1 Fe inv_var | 754 | 750 | 752 | 1255 | 710 | 716 | 828 |
| secp256k1 recover_address | 47993 | 48081 | 48119 | 84058 | 35549 | 36088 | 37052 |

Derived: scalar keccak-f1600 is 6.06 M permutations/s under Rattle against 5.81 M/s under rustc native (Rattle 4% faster). u256 mul_full is 13% slower than rustc, Fe mul 26% slower, recover 35% slower.

| Probe | ns |
|---|---|
| FFI `labs` through the adapter | 2.15 |
| C indirect call to `labs` | 0.98 |
| Rattle non-inlined native call (abs) | 0.79 |
| FFI libc `syscall(SYS_getpid)` | 34.1 |
| C libc `syscall(SYS_getpid)` | 32.5 |
| C inline `syscall` instruction, getpid | 31.4 |
| FFI libc `syscall(SYS_lseek, -1, 0, 0)` | 32.8 |
| C inline `syscall` instruction, lseek | 29.5 |
| keccak-f1600 scalar (probe copy) | 161.0 |
| keccak-f1600 x8 with `Simd<u64, 8>`, per call | 1141.7 (142.7 per state, 1.13x scalar throughput) |
| `chi8` as AVX-512 `asm fn` (proved, processor v4), per call | 2.45 |
| `chi8` reference body (unproved build of the same `asm fn`) | 2.12 |
| `chi8` scalar loop, non-inlined | 2.08 |
| `chi8` with `Simd<u64, 8>`, non-inlined | 2.07 to 2.14 |

The `chi8` loop is a store-to-load chain through one 64-byte buffer, so it measures latency plus call overhead and not SIMD throughput. It shows that a seven-instruction `asm fn` cannot pay for itself.

Compile and proof times (seconds, one action each, 12 proof threads, least of two measurements; the second, at load 160, was 2x to 3x higher):

| Crate | lines (src) | bodies/interface/object | contracts | theorem | theorem of `.tests` |
|---|---|---|---|---|---|
| keccak | 2285 | 0.02 each | 0.74 | 3.25 | 3.82 |
| u256 | 5714 | 0.02 to 0.03 | 0.89 | 3.05 | 3.96 |
| rlp | 4514 | 0.02 | 0.90 | 3.27 | 6.35 |
| secp256k1 | 3237 | 0.01 to 0.03 | 1.69 | 1.85 | 9.31 |

Other build facts: a fresh Bazel output base proved core and std in 108 s wall (their theorems about 60 s each). A proved binary's verdict over keccak+u256+secp256k1 took about 1.3 s for its own theorem; all four bench variants built in 7.4 s wall. Three variants of a binary holding one 15,000-instruction function (8-lane keccak) built in 25 s. Proving the two-function `asm fn` crate takes a few seconds per iteration.

## Asm observations

### Scalar integer code (O3)

- Baseline ISA is x86-64-v3. The backend emits `mulx`, `rorx`, `andn`, `shlx`/`shrx`, `lzcnt`, `bswap`. It never emits `adcx`/`adox`. No `zmm` anywhere in compiler output.
- `r14` and `r15` are reserved (`r15` is the stack limit, compared in prologues of non-leaf and large-frame functions; `r14` is runtime state). `r11` carries the address of a by-memory result. That leaves 13 allocatable GPRs against LLVM's 15. keccak_f1600 is 4355 instructions, 1211 of them `mov`; it still beats rustc native by 4%.
- `rotate_left` by a constant is `rorx`; by a variable is `rol %cl`.
- `u128` widening multiply and `carrying_mul_add` both give `mulx` + `add` + `adc $0` (8 instructions for a full mac). Carries between mac steps are not fused: each step ends in `adc $0`. Fully unrolled `mul_full` is 114 instructions with no branches and no checks.
- `carrying_add` chains and the `(a as u128) + (b as u128) + carry` idiom both give a clean `add`/`adc`/`adc`/`adc` (19 instructions for 4 limbs).
- `borrowing_sub` chains give `sub`/`sbb`/`sbb` with one stray `bt` (26 instructions for 4 limbs). The `(a as u128).wrapping_sub(b as u128).wrapping_sub(borrow)` idiom is not recognised: 40 instructions of `sub`/`setb`/`cmp`/`sbb`/`and`. `crates/secp256k1/src/limbs.rs::sbb` uses that idiom, and `reduce_wide`'s final conditional subtract pays for it.
- `u128 / u64` lowers to hardware `div` (two steps, with a 32-bit fast path). No library call.
- `u64::from_le_bytes`/`from_be_bytes` over eight indexed bytes merge into one `mov` (+ `bswap`).
- Fixed-size results (`[u64; 8]`, `U512`) are built on the stack, then copied to the caller's buffer through `r11`.
- The inliner leaves 111-instruction leaf helpers (`mul_wide`, `reduce_wide`) as calls even in whole-program mode. `#[inline(always)]` is honoured: adding it to the limb helpers and `reduce_wide` took recover_address from 48.0 to 41.7 us (13%) and Fe mul from 14.5 to 14.2 ns.
- There is a loop auto-vectoriser (AVX2, 4 x u64). It guards with run-time overlap tests even between a `&mut [u64; N]` and a `&[u64; N]`, which cannot overlap. It emits `vzeroupper` on the scalar exit path too.
- Whole-program mode showed no consistent difference from per-crate O3 for these benchmarks.

### Automatic checks in the Rust dialect

- Cost is near zero in these kernels. keccak_f1600, `mul_full`, `mul_wide`, `reduce_wide` contain no check at all (constant indices into fixed arrays, wrapping and widening arithmetic).
- Loop checks are hoisted: a variable shift inside a loop becomes two compares before it; index checks against fixed arrays disappear; slice absorb in `keccak256` folds its bounds tests into the loop conditions it needs anyway.
- Where checks survive: `div_rem_limbs` has 87 conditional jumps and 595 instructions against 64 and 554 with no checks; `U256::div_rem` 20 against 21. Timing difference 0 to 8%, inside noise for 256/128 and favouring the checked build for 256/247.
- A proved plain `.rt` function with `requires { (0 < shift) × (shift < 64) }` compiles to the same loop as the dialect version minus the two hoisted shift compares and the panic tail. The default tactic proved it and a slice dot product with no invariant written.
- Conclusion: rewriting wave A code as plain Rattle for speed alone is not worth it. Do it where a contract is wanted anyway.

### Proved against unproved

- Hot leaf code is byte-identical between `proved = False` and a verdict build (keccak_f1600, `mul_full`, `mul_wide`); timings match within 1%.
- The differences are: an `asm fn` runs its machine code only in a proved build whose crate and program both set `processor`; an unproved build runs the reference body. A verdict with foreign code keeps atomics atomic (upstream note).
- A proved program may call C. `rattle_binary(cc_deps = [], axioms = ["CRATE"])` gives a conditional verdict and writes `NAME.verdict.axioms`. Without `axioms`, analysis fails: "calls foreign code, so it needs either foreign `axioms` or `proved = False`".
- A proved Rust-dialect crate may not call an `unsafe` import: "a proved function uses `X`, which is foreign and unsafe". Mark the import `safe fn`, or declare it in a `.rt` file with a `requires`. With `safe fn syscall...` the FFI probe proved and ran at the same speed.

### FFI adapter

Call path: caller, `CRATE::NAME::adapter`, a trampoline named after the C symbol (`lea`/`mov`/`sub`, `mov $8,%eax`, `jmp *%r11`), a stub in `.rattle.imports` (`jmp *GOT`), libc.

```
adapter:  lea 0x8(%rsp),%r10
          mov %rdi,-0x20(%r10)          spill each argument below the red zone (first one twice)
          mov %rbp,-0x8(%rsp) ; lea -0x8(%rsp),%rbp
          mov $-0x90,%rax ; add %rsp,%rax ; and $-16,%rax
          cmp %r15,%rax ; jl _overflow  stack-limit test
          mov %rax,%rsp
          mov -0x20(%r10),%rdi          reload arguments
          call SYMBOL
          lea 0x10(%rbp),%r10 ; mov %rax,-0x20(%r10) ; mov -0x20(%r10),%rax
          lea 0x8(%rbp),%rsp ; mov 0x0(%rbp),%rbp ; ret
```

Overhead is about 1.2 ns per call over a direct C call (2.15 against 0.98), which is about 1.6 ns on top of libc `syscall()` and 2.7 ns (8%) on top of a raw `syscall` instruction. Proved and unproved adapters are identical.

### `Simd<u64, 8>`

- Always two `ymm` halves. Never `zmm`, also in a proved build with `processor = "x86-64-v4+vbmi2+vnni+vpopcntdq"`. No `vprolq`, no `vpternlogq`.
- Per operation on 8 lanes: add 2 x `vpaddq`; xor/and 2 x `vxorps`/`vandps` (float-domain forms); `!a & b` 2 x `vandnps`; `a ^ (!b & c)` 4 instructions; shift by a literal 2 x `vpsllq`/`vpsrlq` imm; shift by a vector or a run-time scalar 2 x `vpsllvq` plus a mask of the count; manual rotate `(x << k) | (x >> (64 - k))` 6 instructions, except k = 8 and 56 which become 2 x `vpshufb`; `mul` 16 instructions (three `vpmuludq` per half); `(a & 0xffffffff) * (b & 0xffffffff)` 2 x `vpmuludq`.
- 8-lane keccak-f1600 written this way is 15,063 instructions, 6008 of them `vmovups` (5886 touch the stack: 50 live half-vectors against 16 registers). 142.7 ns per state against 161 scalar.
- A `&u64x4` argument is loaded as two `xmm` halves and joined with `vinserti128`. A `u64x4` returned by value comes back in four GPRs; an 8-lane result goes through memory. Keep vectors behind references or inside one inlined function.

### `asm fn`

- Two functions were written and proved: `xor8` (`vpxorq zmm`) and `chi8` (`vpternlogq zmm0 zmm1 zmm2 0xd2`), each over `&mut [u64; 8]` and `&[u64; 8]`. Appendix has the full text. Changing the table to `0xd6` makes the build fail, as it should.
- In the proved binary the function symbol is `jmp CRATE::NAME::asm-code`, and `asm-code` is the instructions as written (`vmovups (%rdi),%zmm0` ... `vpternlogq $0xd2,%zmm2,%zmm1,%zmm0` ... `vzeroupper; ret`). In the unproved binary the same symbol is the compiled reference loop. Checksums agree.
- Proof effort: 8 build iterations for `xor8`, 4 more for `chi8` (one of them the table lemma, which passed first time). What had to be learned is in "Proof notes" below.
- `vpternlogq`'s meaning (`by_table`) has no library lemma. `chi_table` in the appendix proves the `0xd2` case in 25 lines with `eq_of_test_bit-eq` and `digit_laws`; the same shape will do `0x96` (xor3) and others.

## Recommendations

1. Batch keccak: write keccak-f1600 x8 as one `asm fn` over `&mut [u64; 200]` (or a `#[repr(C)]` struct of `u64x8`), with `vpternlogq 0x96` for theta's three-way xor, `vpternlogq 0xd2` for chi, and rotates as `vpsllq` + `vpsrlq` + `vporq` (no `vprolq` in the model). The 25 lanes and the temporaries fit in the 32 `zmm` registers. Do not write it with `Simd<u64, 8>`: that buys 1.13x over scalar. Make it a loop over rounds with a label and a round-constant table argument, so the proof is one round plus induction and not a 2500-instruction straight line. Granularity must be the whole permutation or more; a per-step `asm fn` loses to scalar. `vprolq` is now in the model (toolchain/rattle-isa.patch). The rustc build already has the x8 kernel via `core::arch` (`crates/keccak/src/wide.rs`, rustc-only module; Rattle builds `narrow.rs`, scalar): Zen 5, 39.6 ns/hash up to 135 B, 197 ns at 532 B, 4.5-6.8x scalar; `keccak256_many` sorts each 64-input chunk by block count before grouping. 2000 mainnet blocks: root+commit 17 s -> 13 s.
2. Scalar keccak needs no work: Rattle already beats rustc native. One state is 165 ns; the absorb path adds about 4%.
3. `crates/secp256k1/src/limbs.rs::sbb`: replace the u128 `wrapping_sub` idiom with `borrowing_sub` (40 to 26 instructions per 4-limb subtract). Same for any borrow chain elsewhere. Keep `carrying_add`, `carrying_mul_add` and the u128 mac as they are.
4. Put `#[inline(always)]` on limb helpers and `reduce_wide`-class functions (13% on recover). Check the symbol table afterwards; a missing symbol means it inlined.
5. Field multiplication is where Rattle trails rustc (26%), from unfused `adc $0` carries, results passed through memory and 13 GPRs. The fix on our side is the planned 5x52 lazy-reduction form, which has fewer carries, or a scalar `asm fn` using `mulx` + `adc` (ADX is not in the model). Measure the 5x52 form before writing assembly.
6. Avoid `[u8; 32]` round trips inside hot loops. Give chained hashing and trie code lane-typed entry points (`[u64; 4]` in and out). See B1.
7. Leave `u128 / u64` and `from_be_bytes` as written; both lower well.
8. FFI: 1.2 ns per call is negligible next to a syscall (4 to 8%). Batch through io_uring where call counts matter; do not restructure code to avoid single calls.
9. `crates/sys` can become proved by marking imports `safe fn` where true, or by moving declarations to `.rt` with `requires`; binaries above it then need `axioms = ["sys"]` and get a conditional verdict. An `asm fn` in the same program still blocks any verdict.
10. Benchmark from proved builds once any `asm fn` is in the path; for everything else unproved O3 timings are representative. Never benchmark dev builds: 2x to 9x slower.
11. On a loaded host use least-of-many short samples; medians were off by 10 to 40%.

## Compiler issues found

No wrong code. Missed optimisations and quirks, with minimal repros (Rust dialect unless noted):

- B1. Byte arrays split into scalars defeat load merging. When `keccak256` (32-byte array in, 32-byte array out) is inlined into a loop `data = keccak256(&data)`, the digest is kept as 32 byte values in 8-byte stack slots and each lane is rebuilt with 8 x `movzbl` + `shl` + `or`. 241.9 ns against 171.1 when the call is not inlined. Seen with the plain-dialect copy in whole-program mode, where the inliner chose to inline. Repro: `fn f(rounds: u64) -> u8 { let mut d = [0u8; 32]; for _ in 0..rounds { d = keccak256(&d); } d[0] }` with `keccak256` inlinable.
- B2. Borrow idiom not recognised: `let t = (a as u128).wrapping_sub(b as u128).wrapping_sub(borrow as u128); (t as u64, ((t >> 64) as u64) & 1)` gives 10 instructions per limb; `a.borrowing_sub(b, borrow)` gives 3 to 6.
- B3. Vectoriser alias guards on references that cannot alias: `fn select4(mask: u64, a: &[u64; 4], b: &[u64; 4], out: &mut [u64; 4]) { let mut i = 0; while i < 4 { out[i] = (a[i] & mask) | (b[i] & !mask); i += 1; } }` emits two overlap tests and both a scalar and a vector body.
- B4. `Simd<u64, 8>` never selects 512-bit instructions, whatever `processor` says. `fn add(a: &u64x8, b: &u64x8) -> u64x8 { *a + *b }` is two `vpaddq ymm`.
- B5. `&u64x4` loads as two 16-byte halves plus `vinserti128`: `fn chi4(a: &u64x4, b: &u64x4, c: &u64x4, out: &mut u64x4) { *out = *a ^ (!*b & *c); }`.
- B6. FFI adapter stores its first argument twice and bounces the result through memory (`mov %rax,-0x20(%r10); mov -0x20(%r10),%rax`).
- B7. No carry fusion across `mulx` steps (`adc $0` after every partial product); no ADX.
- B8. Tooling: an `asm fn` goal whose tactic fails prints the machine state term, several kilobytes per error. Filter with `cut -c1-2000`.

## Proof notes for `asm fn` (straight-line AVX-512)

- Shape of the answer: `pub NAME-asm-by_hand {𝓁} : assembly.NAME {𝓁}` taking `_ ARG.. valid _`, a record with `result`, `left`, `is_valid`, `is_allowed`, `is_only`, `computes`. For a `&mut [u64; 8]` output give `left = (tabulated 8 f, tt)` and use `length-tabulated`, `get_or-tabulated`, `is_tabulated` from `RattleAssembly.Proofs.Filling`.
- `computes = begin omega λ entry known. within AREA 0 (omega known.passes.P.0.0, omega, refl) (...)`, one `within` per memory access in program order. Areas count references from 0. `known.passes` and `valid` are right-nested pairs: third argument is `.1.1.0`, not `.2`.
- The last component is `λ i less. ...` with `less : i < 8`. Put `unfolding stored` under the signature. Give `grind_qf` one `lane-joined size64 (i - 0) 8 F omega` per vector the code forms (write `i - 0`, the term the goal has), the `get_or-tabulated` fact for `i`, the range facts `valid.K.1 i less`, and the per-lane arithmetic lemma. Leaving out `get_or-tabulated` produces a counterexample that looks like a machine-model problem and is not.
- `grind_qf only (...)` hides `less`; list it or drop `only`. A lemma applied with `_` arguments reaches the tactic universally quantified and unused; spell the arguments.
- The reference body's loop proof is the stock one: invariant "done lanes have the new value, the rest are unchanged, `to.new` is fixed", preserved by `grind (get_elem?-eq-get_or {A = ℕ} _ 0, get_or-set-ne, get_or-set_same)`.
- To see what a rewrite left, put a named hole: `simp (lemmas) ?left`.

## Reproduce

Workspace outside the repo: `MODULE.bazel` with `bazel_dep(name = "rattle")`, `local_path_override` to the toolchain's `rattle/` folder, and, for `cc_deps`, the `rules_cc`/`rules_rust`/`rust.toolchain(...)` block copied from the toolchain's own `MODULE.bazel` plus `register_toolchains("@rust_toolchains//:all")`; `.bazelrc` as the repo's plus `build --@rules_rust//rust/toolchain/channel=nightly`.

```starlark
rattle_binary(name = "bench", proved = False, o3 = True, whole_program = True, deps = DEPS)
rattle_binary(name = "bench_proved", o3 = True, whole_program = True, root = "src/main.rs", deps = DEPS)
rattle_binary(name = "ffi", proved = False, o3 = True, whole_program = True, cc_deps = [], deps = STD)
rattle_binary(name = "pffi", o3 = True, cc_deps = [], axioms = ["pffi"], deps = STD)
rattle_library(name = "kern", processor = "x86-64-v4+vbmi2+vnni+vpopcntdq", deps = STD)
rattle_binary(name = "asmb", o3 = True, whole_program = True, processor = "x86-64-v4+vbmi2+vnni+vpopcntdq", deps = STD + ["//kern"])
```

Inspect with `nm -C BIN` and `objdump -d --no-show-raw-insn BIN --start-address=.. --stop-address=..`; symbols are `crate::module::function`, `crate::NAME::adapter` and `crate::NAME::asm-code`. Per-action times come from `bazel build --profile=FILE` (events of category "action processing").

## Appendix: the proved AVX-512 `asm fn` crate

`kern/src/lib.rt`

```rattle
ghost {
  from RattleAssembly.Mnemonics use
    at, machine_code, rdi, rdx, ret, rsi, vmovdqu64, vpternlogq, vpxorq, vzeroupper, zmm0, zmm1,
    zmm2
};
ghost { from native.List use get_or };

#[total]
pub asm fn xor8(to: &mut [u64; 8], from: &[u64; 8])
    ensures { (i : ℕ) → i < 8 → get_or to.new i 0 ≡ bit_xor (get_or to.old i 0) (get_or from.now i 0) }
    for "x86-64-v4+vbmi2+vnni+vpopcntdq" {
        machine_code [
            vmovdqu64 zmm0 (at rdi 0),
            vmovdqu64 zmm1 (at rsi 0),
            vpxorq zmm0 zmm0 zmm1,
            vmovdqu64 (at rdi 0) zmm0,
            vzeroupper,
            ret
        ]
    }
{
    let mut index = 0;
    while index < 8 {
        to[index] = to[index] ^ from[index];
        index += 1;
    }
}

#[total]
pub asm fn chi8(to: &mut [u64; 8], b: &[u64; 8], c: &[u64; 8])
    ensures {
        (i : ℕ)
        → i < 8
        → get_or to.new i 0
          ≡ bit_xor (get_or to.old i 0) (bit_and (2 ^ 64 - 1 - get_or b.now i 0) (get_or c.now i 0))
    }
    for "x86-64-v4+vbmi2+vnni+vpopcntdq" {
        machine_code [
            vmovdqu64 zmm0 (at rdi 0),
            vmovdqu64 zmm1 (at rsi 0),
            vmovdqu64 zmm2 (at rdx 0),
            vpternlogq zmm0 zmm1 zmm2 0xd2,
            vmovdqu64 (at rdi 0) zmm0,
            vzeroupper,
            ret
        ]
    }
{
    let mut index = 0;
    while index < 8 {
        to[index] = to[index] ^ (!b[index] & c[index]);
        index += 1;
    }
}
```

`kern/proofs/Invariants.antt`

```antt
from RattleGenerated.Prelude use ThisTarget
mod invariants ⦃this_target : ThisTarget⦄ where
from Prim.Native.Nat use ℕ, ◌-◌, ◌<◌, ◌≤◌
from RattleGenerated.Prelude use bit_and, bit_xor
from Prim.Native.Nat use ◌^◌
from Rattle.kern.crate.given use chi8-given, xor8-given
from native.List use get_or, length
from std.Path use ◌≡◌

abbrev pub xor8 {𝓁} : xor8-given {𝓁, _}
xor8 = record {
  loop-index = λ now.
      let to = now.args.to.old in
      (now.to.new ≡ now.args.to.new)
      × (now.index ≤ 8)
      × ((i : ℕ)
          → i < now.index
          → get_or now.to.old i 0 ≡ bit_xor (get_or to i 0) (get_or now.args.from.now i 0))
      × ((i : ℕ) → now.index ≤ i → get_or now.to.old i 0 ≡ get_or to i 0);
  loop-index-measure = λ now. 8 - now.index;
}

abbrev pub chi8 {𝓁} : chi8-given {𝓁, _}
chi8 = record {
  loop-index = λ now.
      let to = now.args.to.old in
      (now.to.new ≡ now.args.to.new)
      × (now.index ≤ 8)
      × ((i : ℕ)
          → i < now.index
          → get_or now.to.old i 0
            ≡ bit_xor (get_or to i 0)
              (bit_and (2 ^ 64 - 1 - get_or now.args.b.now i 0) (get_or now.args.c.now i 0)))
      × ((i : ℕ) → now.index ≤ i → get_or now.to.old i 0 ≡ get_or to i 0);
  loop-index-measure = λ now. 8 - now.index;
}
```

`kern/proofs/Lib.antt`

```antt
from RattleGenerated.Prelude use ThisTarget
mod proofs ⦃this_target : ThisTarget⦄ where
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic

from Prim.Native.Nat use ℕ, ◌+◌, ◌-◌, ◌<◌, ◌≤◌, ◌^◌, ◌%◌
from native.Bits use bit_not, bit_not_of_lt, bit_xor-lt-two-pow, digit_laws, eq_of_test_bit-eq, test_bit_of_lt-two-pow, bit_and-le_left, bit_and_comm
from RattleAssembly.Wide use by_table
from RattleGenerated.Prelude use bit_and, bit_or, bit_xor, inl, inr, ◌⊎◌
use Rattle.kern.crate.assembly as assembly
use Rattle.kern.crate.needs as needs
from RattleAssembly.Proofs.Filling use get_or-tabulated, is_tabulated, length-tabulated, tabulated
from RattleAssembly.Proofs.Lanes use lane-joined
from RattleAssembly.Proofs.Running use begin, stored, within
from RattleAssembly.State use joined, lane, size64
from native.List use get_elem?-eq-get_or, get_or, get_or-eq_default, get_or-set-ne, get_or-set_same, length
from std.List use List
from std.Path use refl, sym, ◌∙◌, ◌≡◌

abbrev wanted : (to from : List ℕ) → ℕ → ℕ
wanted to from i = bit_xor (get_or to i 0) (get_or from i 0)

xor_fits : (a b : ℕ) → a < 2 ^ 64 → b < 2 ^ 64 → bit_xor a b < 2 ^ 64
xor_fits a b x y = bit_xor-lt-two-pow 64 a b x y

pub xor8-loop-index-preserved {𝓁} : needs.xor8-loop-index-preserved-goal {𝓁}
xor8-loop-index-preserved known =
    let (same_end, bound, done, left) = known.loop-index.invariant in
    (same_end,
      omega,
      λ i is_done. grind (get_elem?-eq-get_or {A = ℕ} _ 0, get_or-set-ne, get_or-set_same),
      λ i is_left. grind get_or-set-ne)

pub xor8-asm-by_hand {𝓁} : assembly.xor8 {𝓁}
unfolding stored
xor8-asm-by_hand _ to from valid _ = record {
  result = tt;
  left = (tabulated 8 (wanted to.old from.now), tt);
  is_valid = (tt, ((length-tabulated _ _, λ i is_in. rw (get_or-tabulated 8 (wanted to.old from.now) i is_in) (xor_fits _ _ (valid.0.1 i is_in) (valid.1.0.1 i is_in))), tt));
  is_allowed = get_or-tabulated 8 (wanted to.old from.now);
  is_only = λ _ others fit each.
      let same = is_tabulated 8 (wanted to.old from.now) others.0 fit.1.0.0 each in (refl, λ i. (same i, tt));
  computes = begin omega λ entry known.
      within 0 0 (omega known.passes.0.0, omega, refl)
        (within 1 0 (omega known.passes.1.0.0, omega, refl)
          (within 0 0 (omega known.passes.0.0, omega, refl) (refl, tt,
            (λ i less.
              let old = lane-joined size64 (i - 0) 8 (λ k. get_or to.old (0 + k) 0) omega in
              let other = lane-joined size64 (i - 0) 8 (λ k. get_or from.now (0 + k) 0) omega in
              let mixed = lane-joined size64 (i - 0) 8
                  (λ k. bit_xor (lane size64 k (joined size64 8 λ j. get_or to.old (0 + j) 0))
                    (lane size64 k (joined size64 8 λ j. get_or from.now (0 + j) 0))) omega in
              grind_qf (old, other, mixed, get_or-tabulated 8 (wanted to.old from.now) i less, valid.0.1 i less, valid.1.0.1 i less,
                xor_fits _ _ (valid.0.1 i less) (valid.1.0.1 i less)), tt))));
}

chi_core : (a b c : ℕ) → a < 2 ^ 64 → b < 2 ^ 64 → c < 2 ^ 64
    → bit_or (bit_or (bit_or (bit_or 0 (bit_and (bit_not 64 a) (bit_and (bit_not 64 b) c)))
          (bit_and a (bit_and (bit_not 64 b) (bit_not 64 c))))
        (bit_and a (bit_and b (bit_not 64 c))))
      (bit_and a (bit_and b c))
      ≡ bit_xor a (bit_and (bit_not 64 b) c)
chi_core a b c x y z = eq_of_test_bit-eq _ _ λ i.
    let cases : (i < 64) ⊎ (64 ≤ i) = omega in
    elim cases [
      inl lt ↦ simp digit_laws grind_qf
    | inr ge ↦
        simp digit_laws
          (grind_qf (test_bit_of_lt-two-pow 64 a i x ge, test_bit_of_lt-two-pow 64 b i y ge,
            test_bit_of_lt-two-pow 64 c i z ge)) ]

pub chi_table : (a b c : ℕ) → a < 2 ^ 64 → b < 2 ^ 64 → c < 2 ^ 64
    → by_table size64 0xd2 8 a b c ≡ bit_xor a (bit_and (2 ^ 64 - 1 - b) c)
chi_table a b c x y z =
    let core = chi_core a b c x y z in
    let ea = bit_not_of_lt 64 a x in
    let eb = bit_not_of_lt 64 b y in
    let ec = bit_not_of_lt 64 c z in
    let goal :
        bit_or (bit_or (bit_or (bit_or 0 (bit_and (2 ^ 64 - 1 - a) (bit_and (2 ^ 64 - 1 - b) c)))
              (bit_and a (bit_and (2 ^ 64 - 1 - b) (2 ^ 64 - 1 - c))))
            (bit_and a (bit_and b (2 ^ 64 - 1 - c))))
          (bit_and a (bit_and b c))
          ≡ bit_xor a (bit_and (2 ^ 64 - 1 - b) c) =
        grind_qf only (core, ea, eb, ec) in
    goal

abbrev chi_wanted : (to b c : List ℕ) → ℕ → ℕ
chi_wanted to b c i = bit_xor (get_or to i 0) (bit_and (2 ^ 64 - 1 - get_or b i 0) (get_or c i 0))

chi_fits : (a m c : ℕ) → a < 2 ^ 64 → c < 2 ^ 64 → bit_xor a (bit_and m c) < 2 ^ 64
chi_fits a m c x z =
    let small : bit_and m c < 2 ^ 64 = omega (bit_and-le_left c m, bit_and_comm m c) in
    bit_xor-lt-two-pow 64 a (bit_and m c) x small

pub chi8-loop-index-preserved {𝓁} : needs.chi8-loop-index-preserved-goal {𝓁}
chi8-loop-index-preserved known =
    let (same_end, bound, done, left) = known.loop-index.invariant in
    (same_end,
      omega,
      λ i is_done. grind (get_elem?-eq-get_or {A = ℕ} _ 0, get_or-set-ne, get_or-set_same),
      λ i is_left. grind get_or-set-ne)

pub chi8-asm-by_hand {𝓁} : assembly.chi8 {𝓁}
unfolding stored
chi8-asm-by_hand _ to b c valid _ = record {
  result = tt;
  left = (tabulated 8 (chi_wanted to.old b.now c.now), tt);
  is_valid = (tt, ((length-tabulated _ _,
      λ i is_in. rw (get_or-tabulated 8 (chi_wanted to.old b.now c.now) i is_in)
        (chi_fits _ _ _ (valid.0.1 i is_in) (valid.1.1.0.1 i is_in))), tt));
  is_allowed = get_or-tabulated 8 (chi_wanted to.old b.now c.now);
  is_only = λ _ others fit each.
      let same = is_tabulated 8 (chi_wanted to.old b.now c.now) others.0 fit.1.0.0 each in
      (refl, λ i. (same i, tt));
  computes = begin omega λ entry known.
      within 0 0 (omega known.passes.0.0, omega, refl)
        (within 1 0 (omega known.passes.1.0.0, omega, refl)
          (within 2 0 (omega known.passes.1.1.0.0, omega, refl)
            (within 0 0 (omega known.passes.0.0, omega, refl) (refl, tt,
              (λ i less.
                let old = lane-joined size64 (i - 0) 8 (λ k. get_or to.old (0 + k) 0) omega in
                let second = lane-joined size64 (i - 0) 8 (λ k. get_or b.now (0 + k) 0) omega in
                let third = lane-joined size64 (i - 0) 8 (λ k. get_or c.now (0 + k) 0) omega in
                let mixed = lane-joined size64 (i - 0) 8
                    (λ k. by_table size64 0xd2 8
                      (lane size64 k (joined size64 8 λ j. get_or to.old (0 + j) 0))
                      (lane size64 k (joined size64 8 λ j. get_or b.now (0 + j) 0))
                      (lane size64 k (joined size64 8 λ j. get_or c.now (0 + j) 0))) omega in
                let table = chi_table (get_or to.old i 0) (get_or b.now i 0) (get_or c.now i 0)
                    (valid.0.1 i less) (valid.1.0.1 i less) (valid.1.1.0.1 i less) in
                grind_qf (old, second, third, mixed, table,
                  get_or-tabulated 8 (chi_wanted to.old b.now c.now) i less,
                  valid.0.1 i less, valid.1.0.1 i less, valid.1.1.0.1 i less,
                  chi_fits (get_or to.old i 0) (2 ^ 64 - 1 - get_or b.now i 0) (get_or c.now i 0)
                    (valid.0.1 i less) (valid.1.1.0.1 i less)), tt)))));
}
```
