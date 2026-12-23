#[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
mod avx512 {
    #![allow(unsafe_op_in_unsafe_fn)]

    use core::arch::x86_64::{
        __m256i, __m512i, _bzhi_u64, _mm256_setzero_si256, _mm256_storeu_si256, _mm512_add_epi64, _mm512_castsi512_si256,
        _mm512_extracti64x4_epi64, _mm512_i64gather_epi64, _mm512_loadu_si512, _mm512_mask_set1_epi8, _mm512_mask_xor_epi64,
        _mm512_maskz_loadu_epi64, _mm512_maskz_loadu_epi8, _mm512_permutex2var_epi64, _mm512_rol_epi64, _mm512_set1_epi64,
        _mm512_setr_epi64, _mm512_setzero_si512, _mm512_shuffle_i64x2, _mm512_ternarylogic_epi64, _mm512_unpackhi_epi64,
        _mm512_unpacklo_epi64, _mm512_xor_si512,
    };

    use crate::{DOMAIN_BYTE, FINAL_BIT, FINAL_LANE, RATE, RATE_LANES, ROUND_CONSTANTS};

    pub const WAYS: usize = 8;

    macro_rules! xor3 {
        ($a:expr, $b:expr, $c:expr) => {
            _mm512_ternarylogic_epi64::<0x96>($a, $b, $c)
        };
    }

    macro_rules! chi {
        ($a:expr, $b:expr, $c:expr) => {
            _mm512_ternarylogic_epi64::<0xd2>($a, $b, $c)
        };
    }

    macro_rules! rho {
        ($a:expr, $d:expr, $n:literal) => {
            _mm512_rol_epi64::<$n>(_mm512_xor_si512($a, $d))
        };
    }

    #[inline(always)]
    unsafe fn permute(a: &mut [__m512i; 25]) {
        let mut round = 0;
        while round < 24 {
            let c0 = xor3!(xor3!(a[0], a[5], a[10]), a[15], a[20]);
            let c1 = xor3!(xor3!(a[1], a[6], a[11]), a[16], a[21]);
            let c2 = xor3!(xor3!(a[2], a[7], a[12]), a[17], a[22]);
            let c3 = xor3!(xor3!(a[3], a[8], a[13]), a[18], a[23]);
            let c4 = xor3!(xor3!(a[4], a[9], a[14]), a[19], a[24]);
            let d0 = _mm512_xor_si512(c4, _mm512_rol_epi64::<1>(c1));
            let d1 = _mm512_xor_si512(c0, _mm512_rol_epi64::<1>(c2));
            let d2 = _mm512_xor_si512(c1, _mm512_rol_epi64::<1>(c3));
            let d3 = _mm512_xor_si512(c2, _mm512_rol_epi64::<1>(c4));
            let d4 = _mm512_xor_si512(c3, _mm512_rol_epi64::<1>(c0));
            let b0 = _mm512_xor_si512(a[0], d0);
            let b10 = rho!(a[1], d1, 1);
            let b20 = rho!(a[2], d2, 62);
            let b5 = rho!(a[3], d3, 28);
            let b15 = rho!(a[4], d4, 27);
            let b16 = rho!(a[5], d0, 36);
            let b1 = rho!(a[6], d1, 44);
            let b11 = rho!(a[7], d2, 6);
            let b21 = rho!(a[8], d3, 55);
            let b6 = rho!(a[9], d4, 20);
            let b7 = rho!(a[10], d0, 3);
            let b17 = rho!(a[11], d1, 10);
            let b2 = rho!(a[12], d2, 43);
            let b12 = rho!(a[13], d3, 25);
            let b22 = rho!(a[14], d4, 39);
            let b23 = rho!(a[15], d0, 41);
            let b8 = rho!(a[16], d1, 45);
            let b18 = rho!(a[17], d2, 15);
            let b3 = rho!(a[18], d3, 21);
            let b13 = rho!(a[19], d4, 8);
            let b14 = rho!(a[20], d0, 18);
            let b24 = rho!(a[21], d1, 2);
            let b9 = rho!(a[22], d2, 61);
            let b19 = rho!(a[23], d3, 56);
            let b4 = rho!(a[24], d4, 14);
            a[0] = _mm512_xor_si512(chi!(b0, b1, b2), _mm512_set1_epi64(ROUND_CONSTANTS[round] as i64));
            a[1] = chi!(b1, b2, b3);
            a[2] = chi!(b2, b3, b4);
            a[3] = chi!(b3, b4, b0);
            a[4] = chi!(b4, b0, b1);
            a[5] = chi!(b5, b6, b7);
            a[6] = chi!(b6, b7, b8);
            a[7] = chi!(b7, b8, b9);
            a[8] = chi!(b8, b9, b5);
            a[9] = chi!(b9, b5, b6);
            a[10] = chi!(b10, b11, b12);
            a[11] = chi!(b11, b12, b13);
            a[12] = chi!(b12, b13, b14);
            a[13] = chi!(b13, b14, b10);
            a[14] = chi!(b14, b10, b11);
            a[15] = chi!(b15, b16, b17);
            a[16] = chi!(b16, b17, b18);
            a[17] = chi!(b17, b18, b19);
            a[18] = chi!(b18, b19, b15);
            a[19] = chi!(b19, b15, b16);
            a[20] = chi!(b20, b21, b22);
            a[21] = chi!(b21, b22, b23);
            a[22] = chi!(b22, b23, b24);
            a[23] = chi!(b23, b24, b20);
            a[24] = chi!(b24, b20, b21);
            round += 1;
        }
    }

    #[inline(always)]
    unsafe fn whole_block(data: *const u8) -> [__m512i; 3] {
        [_mm512_loadu_si512(data.cast()), _mm512_loadu_si512(data.add(64).cast()), _mm512_maskz_loadu_epi64(1, data.add(128).cast())]
    }

    #[inline(always)]
    unsafe fn final_part(data: *const u8, len: usize, from: usize) -> __m512i {
        let held = _mm512_maskz_loadu_epi8(_bzhi_u64(u64::MAX, len.saturating_sub(from) as u32), data.wrapping_add(from).cast());
        let mark = 1u64.checked_shl(len.wrapping_sub(from) as u32).unwrap_or(0);
        _mm512_mask_set1_epi8(held, mark, DOMAIN_BYTE as i8)
    }

    #[inline(always)]
    unsafe fn final_block(data: *const u8, len: usize) -> [__m512i; 3] {
        [final_part(data, len, 0), final_part(data, len, 64), final_part(data, len, 128)]
    }

    #[inline(always)]
    unsafe fn transposed(rows: &[__m512i; WAYS]) -> [__m512i; WAYS] {
        let even = [
            _mm512_unpacklo_epi64(rows[0], rows[1]),
            _mm512_unpacklo_epi64(rows[2], rows[3]),
            _mm512_unpacklo_epi64(rows[4], rows[5]),
            _mm512_unpacklo_epi64(rows[6], rows[7]),
        ];
        let odd = [
            _mm512_unpackhi_epi64(rows[0], rows[1]),
            _mm512_unpackhi_epi64(rows[2], rows[3]),
            _mm512_unpackhi_epi64(rows[4], rows[5]),
            _mm512_unpackhi_epi64(rows[6], rows[7]),
        ];
        let [c0, c2, c4, c6] = spread(&even);
        let [c1, c3, c5, c7] = spread(&odd);
        [c0, c1, c2, c3, c4, c5, c6, c7]
    }

    #[inline(always)]
    unsafe fn spread(pairs: &[__m512i; 4]) -> [__m512i; 4] {
        let a = _mm512_shuffle_i64x2::<0x88>(pairs[0], pairs[1]);
        let b = _mm512_shuffle_i64x2::<0x88>(pairs[2], pairs[3]);
        let c = _mm512_shuffle_i64x2::<0xdd>(pairs[0], pairs[1]);
        let d = _mm512_shuffle_i64x2::<0xdd>(pairs[2], pairs[3]);
        [
            _mm512_shuffle_i64x2::<0x88>(a, b),
            _mm512_shuffle_i64x2::<0x88>(c, d),
            _mm512_shuffle_i64x2::<0xdd>(a, b),
            _mm512_shuffle_i64x2::<0xdd>(c, d),
        ]
    }

    #[inline(always)]
    unsafe fn digests(state: &[__m512i; 25]) -> [__m256i; WAYS] {
        let near = _mm512_setr_epi64(0, 1, 8, 9, 2, 3, 10, 11);
        let far = _mm512_setr_epi64(4, 5, 12, 13, 6, 7, 14, 15);
        let mut out = [_mm256_setzero_si256(); WAYS];
        let sides = [
            (_mm512_unpacklo_epi64(state[0], state[1]), _mm512_unpacklo_epi64(state[2], state[3])),
            (_mm512_unpackhi_epi64(state[0], state[1]), _mm512_unpackhi_epi64(state[2], state[3])),
        ];
        for (side, (low, high)) in sides.into_iter().enumerate() {
            let first = _mm512_permutex2var_epi64(low, near, high);
            let second = _mm512_permutex2var_epi64(low, far, high);
            out[side] = _mm512_castsi512_si256(first);
            out[side + 2] = _mm512_extracti64x4_epi64::<1>(first);
            out[side + 4] = _mm512_castsi512_si256(second);
            out[side + 6] = _mm512_extracti64x4_epi64::<1>(second);
        }
        out
    }

    pub fn hash(inputs: &[&[u8]; WAYS], out: &mut [[u8; 32]; WAYS]) {
        let mut blocks = [0usize; WAYS];
        let mut most = 0;
        let mut way = 0;
        while way < WAYS {
            blocks[way] = inputs[way].len() / RATE + 1;
            if blocks[way] > most {
                most = blocks[way];
            }
            way += 1;
        }
        let mut fewest = most;
        let mut offsets = [0i64; WAYS];
        let base = inputs[0].as_ptr();
        way = 0;
        while way < WAYS {
            if blocks[way] < fewest {
                fewest = blocks[way];
            }
            offsets[way] = (inputs[way].as_ptr() as usize).wrapping_sub(base as usize) as i64;
            way += 1;
        }
        unsafe {
            let mut state: [__m512i; 25] = core::mem::zeroed();
            let mut cursor = _mm512_loadu_si512(offsets.as_ptr() as *const __m512i);
            let lane_step = _mm512_set1_epi64(8);
            let mut step = 0;
            while step + 1 < fewest {
                let mut lane = 0;
                while lane < RATE_LANES {
                    state[lane] = _mm512_xor_si512(state[lane], _mm512_i64gather_epi64::<1>(cursor, base as *const i64));
                    cursor = _mm512_add_epi64(cursor, lane_step);
                    lane += 1;
                }
                permute(&mut state);
                step += 1;
            }
            while step < most {
                let at = step * RATE;
                let mut parts = [[_mm512_setzero_si512(); WAYS]; 3];
                let mut last = 0u8;
                way = 0;
                while way < WAYS {
                    if step < blocks[way] {
                        let data = inputs[way].as_ptr().add(at);
                        let block = if step + 1 < blocks[way] {
                            whole_block(data)
                        } else {
                            last |= 1 << way;
                            final_block(data, inputs[way].len() - at)
                        };
                        for (part, rows) in block.into_iter().zip(&mut parts) {
                            rows[way] = part;
                        }
                    }
                    way += 1;
                }
                let [low, middle, high] = &parts;
                for (lane, words) in transposed(low).into_iter().chain(transposed(middle)).enumerate() {
                    state[lane] = _mm512_xor_si512(state[lane], words);
                }
                let ends = transposed(high)[0];
                state[FINAL_LANE] = _mm512_xor_si512(state[FINAL_LANE], _mm512_mask_xor_epi64(ends, last, ends, _mm512_set1_epi64(FINAL_BIT as i64)));
                permute(&mut state);
                for (way, digest) in digests(&state).into_iter().enumerate() {
                    if step + 1 == blocks[way] {
                        _mm256_storeu_si256(out[way].as_mut_ptr().cast(), digest);
                    }
                }
                step += 1;
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
pub use avx512::{hash, WAYS};

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2")))]
pub const WAYS: usize = 1;

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2")))]
pub fn hash(inputs: &[&[u8]; WAYS], out: &mut [[u8; 32]; WAYS]) {
    out[0] = crate::keccak256(inputs[0]);
}
