# 8-lane IFMA ecrecover (design)

Goal: recover_many throughput 3-5 us/sig on Zen 5 (stretch 2.5), one signature per zmm lane.

## Measured basis (Zen 5, full-width 512-bit)
- zmm vpmadd52luq/huq: 2/cycle, latency 4. ymm same throughput. vpaddq zmm 4/cycle.
- Budget: ~2,300 field ops per recover (uniform GLV ladder ~128 dbl x 7 + ~100 madd x 11 + sqrt ~270), ~5-6 cycles per lane-op.

## Status
- tools/ifma/gen.py: schedule IR, exact simulator vs bigint mod p, interval certificate (no wrap, madd operands < 2^52), GNU as emitter. fe_mul 116 ops / 63 madd; fe_sqr 106 ops / 43 madd.
- Native 8-lane (unproved bench): fe_mul 43 cycles per call with 4 independent chains (5.4 cycles per lane-mul), 76 latency; fe_sqr 74 latency. 48,000 lane results equal bigint.
- Reproduce: `python3 -I tools/ifma/gen.py --gas fe.s && gcc -O2 -march=native tools/ifma/bench.c fe.s -o bench && ./bench && python3 -I tools/ifma/native.py tools/ifma ./bench` (TSC scaled by 0.731 core cycles per tick on the dev host; recalibrate elsewhere).
- Latency is the three serial carry ripples; next lever is fused point double/add kernels so independent ops interleave.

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
