# 8-lane IFMA ecrecover (design)

Goal: recover_many throughput 3-5 us/sig (stretch 2.5) on a CPU with full-width AVX-512 IFMA, one signature per zmm lane.

## Measured basis (full-width 512-bit)
- zmm vpmadd52luq/huq: 2/cycle, latency 4. ymm same throughput. vpaddq zmm 4/cycle.
- Budget: ~2,300 field ops per recover (uniform GLV ladder ~128 dbl x 7 + ~100 madd x 11 + sqrt ~270), ~5-6 cycles per lane-op.

## Status
- Production path (rustc, `target_feature = "avx512ifma"`, not Rattle): `crates/secp256k1/src/ifma.rs` + generated `ifma_kernels.rs`. `recover_batch` with >= `WIDE_MIN` (4) items runs 16 lanes per call (2 interleaved zmm ways); scalar `recover_address` handles fallback lanes. 4.69 us/sig vs 23.1 scalar (rustc, one core, 4096-sig batches).
- `tools/ifma/gen.py`: schedule IR with interval certificates (upper and lower bounds: no wrap, madd operands < 2^52, bias subtraction never negative, outputs tight), automatic normalisation before madd operands, multiples-of-p bias chosen per subtrahend bounds. Emits fused `point_double` (1009 ops), `point_madd` (1520, also returns H), fe add/sub/neg/mul/sqr, `curve_rhs`, as Rust intrinsics, `_x2` (two independent 8-lane ways interleaved per op). Linear-scan slot reuse keeps <= 40 variables per way (one `let` per function: nested `let` scopes crashed LLVM DWARF emission with debug info). Python self-tests: mul/sqr/small kernels vs bigint, point kernels vs affine EC arithmetic on non-canonical inputs. `tools/fixtures/ifma.sh` (run by the gate) fails if the committed kernels differ from generator output.
- Algorithm per 16 lanes: lift_x by vector sqrt chain; per-lane R table of odd multiples 1..31 on the isomorphic curve where 2R is affine, rescaled to one global Z by madd z-ratios (no table inversion); GLV on u2 (a1 with R, a2 with lambda R = (beta x, y)), u1 split into 128-bit halves on G_ODD / G128_ODD (w=14, shared tables, entries scaled by Zg^2, Zg^3); regular signed odd-digit recoding (w=5 for R parts, 27 digits; w=14 for G parts, 10 digits), even magnitudes recoded as m+1 with one masked correction add at the end; 130 shared doublings; every madd flags lanes whose H is 0 mod p (P = +-Q or infinity) and those lanes fall back to scalar code; one vector inversion for the final Z.
- Remaining cost (perf): madd2 ~1420 cycles, double2 ~870, between the latency bound (~8 serial mul/sqr per formula) and op throughput (58% of ops are carry/mask/shift). Next levers: cheaper mul/sqr reduction (fewer carry ops), 4-doubling fused kernel, scalar-side (split_lambda, batch inverse, keccak) ~10%.
- Bench harness: a cargo crate depending on the generated `<work>/build/secp256k1` from `tools/node/build.py`, signing 4096 messages then timing `recover_many`.
- Asm fn / proof route (Rattle builds): not started; the production binary is rustc-built, so Rattle `asm fn` kernels only matter for proved builds.

## Representation
- Radix 2^52, 5 limbs per lane, limbs strictly tight (< 2^52, top < 2^48 + slack) at every kernel boundary. IFMA ignores operand bits >= 52: no lazy magnitude.
- mul: 25 lo + 25 hi products into 10 columns (< 10*2^52, no wrap); split accumulators against latency 4; normalise high 5 columns to 52 bits; fold with R = 2^260 mod p = 0x1000003D10; ripple low half; fold top carry once more.
- sqr: 15 + 15 products, off-diagonals doubled.
- add/sub: limbwise, signed ripple (vpsraq), top fold, inside the kernel.
- Output < 2^256 + e, never canonical; canonicalise only at serialisation/compare.

## Kernels (asm fn, generated)
mul, sqr, sqr_n, add_norm, sub_norm, mul_small, select/blend, table gather. Point formulas in Rattle calling kernels (call overhead ~10-15%); fuse whole double/add later through the same generator.

## Proof structure
- Layer 1 (generated per kernel): bit-exact refinement, for all lanes j, out[j] = ref(a[j], b[j]) where ref is a pure Rattle function on [u64; 5] mirroring the schedule. One lane-map lemma per zmm op; proof for generic j. Straight-line, no loop invariants. Generator emits per-point interval certificates (no 64-bit wrap; madd operands < 2^52).
- Layer 2 (once, by hand): ref tight-in -> tight-out and eval(out) = eval(a) * eval(b) mod p.
- Lemmas: lo52(ab) + 2^52 hi52(ab) = ab; carry step preserves eval; 2^260 = R mod p.

## Ladder
- Signed fixed windows with gathers (lanes cannot skip wNAF zeros).
- Per-lane masks for infinity and P = +-Q; accept/reject must match scalar recover bit for bit. Prove masked add against the scalar group law; differential-fuzz crafted edge cases.
- Batched inversions mod n and mod p across lanes.

## Order
1. Generator emits machine_code; unproved bench crate measures mul/sqr cycles and a full ladder ceiling.
2. ref functions + Layer 2 proofs.
3. Generated Layer 1 proofs; kernels move into crates/secp256k1 behind cpuid dispatch, scalar path as fallback and CI cross-check.

## Trust
IFMA mnemonics' model agreement rests on differential tests (refinement proof not extended); keep a scalar cross-check mode.

## Single recovery on ADX/BMI2

Single calls and scalar fallback lanes use the same GLV ladder and generator tables as the portable build. Generate the rustc field kernels with `python3 -I tools/ifma/adx.py > crates/secp256k1/src/kernel_adx.rs`. The fixture check regenerates both sets of kernels. Rattle continues to use `kernel_plain.rs`.

Multiplication starts with one operand in four registers. Each row consumes one limb and reuses its register for the growing product. The carry and overflow flags accumulate the low and high halves independently. Squaring starts with three non-overlapping cross products at limb offsets 1, 3 and 5, adds the other three at offsets 2, 3 and 4, then doubles this sum while adding the diagonal. Repeated squaring keeps all four limbs in registers across the loop.

For `B = 2^256` and `k = 2^32 + 977`, the first fold of a product is at most `(B - 1)(1 + k)`. Its high limb is at most `k`, so the second fold adds at most `k^2` into the low 128 bits. Only a carry from that addition needs propagation into the upper 128 bits. If propagation wraps, the final addition of `k` gives a value below `k^2 + k`. Addition and subtraction similarly skip propagation when the low limb absorbs the correction. These kernels are variable-time and used with public inputs.

The native limb test compares weakly reduced outputs with the portable kernels, including carries, borrows, non-canonical inputs and square chains through 88 iterations. A separate differential run compared 10 million public-key recoveries with ADX and IFMA disabled in the reference build. All 5,158,424 keys and 4,841,576 rejections matched.
