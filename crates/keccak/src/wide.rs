#[cfg(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2"))]
mod avx512 {
    #![allow(unsafe_op_in_unsafe_fn)]

    use core::arch::x86_64::{
        __m256i, __m512i, _bzhi_u64, _mm256_setzero_si256, _mm256_storeu_si256, _mm512_castsi512_si256,
        _mm512_extracti64x4_epi64, _mm512_loadu_si512, _mm512_mask_set1_epi8, _mm512_mask_xor_epi64,
        _mm512_maskz_loadu_epi64, _mm512_maskz_loadu_epi8, _mm512_permutex2var_epi64, _mm512_set1_epi64,
        _mm512_setr_epi64, _mm512_setzero_si512, _mm512_shuffle_i64x2, _mm512_unpackhi_epi64,
        _mm512_unpacklo_epi64, _mm512_xor_si512,
    };

    use crate::{DOMAIN_BYTE, FINAL_BIT, FINAL_LANE, RATE};
    use crate::wide_rounds::permute;

    pub const WAYS: usize = 8;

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

    #[inline(always)]
    unsafe fn absorb(state: &mut [__m512i; 25], from: &[*const u8; WAYS]) {
        for part in 0..2 {
            let words = transposed(&core::array::from_fn(|way| _mm512_loadu_si512(from[way].add(64 * part).cast())));
            for (lane, word) in words.into_iter().enumerate() {
                state[8 * part + lane] = _mm512_xor_si512(state[8 * part + lane], word);
            }
        }
        let [a, b, c, d, e, f, g, h] = from.map(|data| data.add(128).cast::<i64>().read_unaligned());
        state[FINAL_LANE] = _mm512_xor_si512(state[FINAL_LANE], _mm512_setr_epi64(a, b, c, d, e, f, g, h));
    }

    pub fn hash_padded(inputs: &[&[u8]; WAYS], out: &mut [[u8; 32]; WAYS]) {
        let idle = [0u8; RATE];
        let blocks = inputs.map(|input| input.as_chunks::<RATE>().0);
        let most = blocks.iter().map(|input| input.len()).max().unwrap_or(0);
        unsafe {
            let mut state: [__m512i; 25] = core::mem::zeroed();
            for step in 0..most {
                absorb(&mut state, &blocks.map(|input| input.get(step).unwrap_or(&idle).as_ptr()));
                permute(&mut state);
                if blocks.iter().all(|input| input.len() != step + 1) {
                    continue;
                }
                for (way, digest) in digests(&state).into_iter().enumerate() {
                    if blocks[way].len() == step + 1 {
                        _mm256_storeu_si256(out[way].as_mut_ptr().cast(), digest);
                    }
                }
            }
        }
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
        unsafe {
            let mut state: [__m512i; 25] = core::mem::zeroed();
            let mut step = 0;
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
pub use avx512::{hash, hash_padded, WAYS};

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2")))]
pub const WAYS: usize = 1;

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2")))]
pub fn hash(inputs: &[&[u8]; WAYS], out: &mut [[u8; 32]; WAYS]) {
    out[0] = crate::keccak256(inputs[0]);
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f", target_feature = "avx512bw", target_feature = "bmi2")))]
pub fn hash_padded(inputs: &[&[u8]; WAYS], out: &mut [[u8; 32]; WAYS]) {
    out[0] = crate::plain::keccak256_padded(inputs[0]);
}
