#[cfg(all(target_arch = "x86_64", target_feature = "avx512vl"))]
mod vectors {
    use core::arch::x86_64::{
        __m128i, _mm_cvtsi128_si64, _mm_cvtsi64_si128, _mm_loadl_epi64, _mm_storel_epi64, _mm_rol_epi64, _mm_ternarylogic_epi64, _mm_xor_si128,
    };

    use crate::{DOMAIN_BYTE, FINAL_BIT, FINAL_LANE, RATE, RATE_LANES, ROUND_CONSTANTS};

    macro_rules! rolled {
        ($a:expr, $n:literal) => {
            unsafe { _mm_rol_epi64::<$n>($a) }
        };
    }

    #[inline(always)]
    fn xor3(a: __m128i, b: __m128i, c: __m128i) -> __m128i {
        unsafe { _mm_ternarylogic_epi64::<0x96>(a, b, c) }
    }

    #[inline(always)]
    fn xor(a: __m128i, b: __m128i) -> __m128i {
        unsafe { _mm_xor_si128(a, b) }
    }

    #[inline(always)]
    fn chi(a: __m128i, b: __m128i, c: __m128i) -> __m128i {
        unsafe { _mm_ternarylogic_epi64::<0xd2>(a, b, c) }
    }

    #[inline(always)]
    fn lane(value: u64) -> __m128i {
        unsafe { _mm_cvtsi64_si128(value as i64) }
    }

    #[inline(always)]
    fn round(a: [__m128i; 25], constant: u64) -> [__m128i; 25] {
        let c0 = xor3(xor(a[0], a[5]), xor(a[10], a[15]), a[20]);
        let c1 = xor3(xor(a[1], a[6]), xor(a[11], a[16]), a[21]);
        let c2 = xor3(xor(a[2], a[7]), xor(a[12], a[17]), a[22]);
        let c3 = xor3(xor(a[3], a[8]), xor(a[13], a[18]), a[23]);
        let c4 = xor3(xor(a[4], a[9]), xor(a[14], a[19]), a[24]);
        let d0 = xor(c4, rolled!(c1, 1));
        let d1 = xor(c0, rolled!(c2, 1));
        let d2 = xor(c1, rolled!(c3, 1));
        let d3 = xor(c2, rolled!(c4, 1));
        let d4 = xor(c3, rolled!(c0, 1));
        let b0 = xor(a[0], d0);
        let b1 = rolled!(xor(a[6], d1), 44);
        let b2 = rolled!(xor(a[12], d2), 43);
        let b3 = rolled!(xor(a[18], d3), 21);
        let b4 = rolled!(xor(a[24], d4), 14);
        let e0 = xor(chi(b0, b1, b2), lane(constant));
        let e1 = chi(b1, b2, b3);
        let e2 = chi(b2, b3, b4);
        let e3 = chi(b3, b4, b0);
        let e4 = chi(b4, b0, b1);
        let b5 = rolled!(xor(a[3], d3), 28);
        let b6 = rolled!(xor(a[9], d4), 20);
        let b7 = rolled!(xor(a[10], d0), 3);
        let b8 = rolled!(xor(a[16], d1), 45);
        let b9 = rolled!(xor(a[22], d2), 61);
        let e5 = chi(b5, b6, b7);
        let e6 = chi(b6, b7, b8);
        let e7 = chi(b7, b8, b9);
        let e8 = chi(b8, b9, b5);
        let e9 = chi(b9, b5, b6);
        let b10 = rolled!(xor(a[1], d1), 1);
        let b11 = rolled!(xor(a[7], d2), 6);
        let b12 = rolled!(xor(a[13], d3), 25);
        let b13 = rolled!(xor(a[19], d4), 8);
        let b14 = rolled!(xor(a[20], d0), 18);
        let e10 = chi(b10, b11, b12);
        let e11 = chi(b11, b12, b13);
        let e12 = chi(b12, b13, b14);
        let e13 = chi(b13, b14, b10);
        let e14 = chi(b14, b10, b11);
        let b15 = rolled!(xor(a[4], d4), 27);
        let b16 = rolled!(xor(a[5], d0), 36);
        let b17 = rolled!(xor(a[11], d1), 10);
        let b18 = rolled!(xor(a[17], d2), 15);
        let b19 = rolled!(xor(a[23], d3), 56);
        let e15 = chi(b15, b16, b17);
        let e16 = chi(b16, b17, b18);
        let e17 = chi(b17, b18, b19);
        let e18 = chi(b18, b19, b15);
        let e19 = chi(b19, b15, b16);
        let b20 = rolled!(xor(a[2], d2), 62);
        let b21 = rolled!(xor(a[8], d3), 55);
        let b22 = rolled!(xor(a[14], d4), 39);
        let b23 = rolled!(xor(a[15], d0), 41);
        let b24 = rolled!(xor(a[21], d1), 2);
        let e20 = chi(b20, b21, b22);
        let e21 = chi(b21, b22, b23);
        let e22 = chi(b22, b23, b24);
        let e23 = chi(b23, b24, b20);
        let e24 = chi(b24, b20, b21);
        [e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19, e20, e21, e22, e23, e24]
    }

    #[inline(always)]
    fn permute(mut a: [__m128i; 25]) -> [__m128i; 25] {
        for constant in ROUND_CONSTANTS {
            a = round(a, constant);
        }
        a
    }

    pub fn keccak_f1600(state: &mut [u64; 25]) {
        *state = permute(state.map(lane)).map(|lane| unsafe { _mm_cvtsi128_si64(lane) as u64 });
    }

    #[inline(always)]
    fn load(block: &[u8; RATE], index: usize) -> __m128i {
        unsafe { _mm_loadl_epi64(block.as_ptr().add(index * 8).cast()) }
    }

    pub fn keccak256(data: &[u8]) -> [u8; 32] {
        let mut a = [lane(0); 25];
        let (blocks, rest) = data.as_chunks::<RATE>();
        for block in blocks {
            for index in 0..RATE_LANES {
                a[index] = xor(a[index], load(block, index));
            }
            a = permute(a);
        }
        let mut last = [0u8; RATE];
        last[..rest.len()].copy_from_slice(rest);
        last[rest.len()] = DOMAIN_BYTE;
        last[RATE - 1] |= 0x80;
        for index in 0..RATE_LANES {
            a[index] = xor(a[index], load(&last, index));
        }
        finish(a)
    }

    pub fn keccak256_words<const N: usize>(words: &[u64; N], tail: u64) -> [u8; 32] {
        const { assert!(N < RATE_LANES) };
        let mut a = [lane(0); 25];
        for index in 0..N {
            a[index] = lane(words[index]);
        }
        a[N] = lane(tail);
        a[FINAL_LANE] = xor(a[FINAL_LANE], lane(FINAL_BIT));
        finish(a)
    }

    #[inline(always)]
    fn finish(mut a: [__m128i; 25]) -> [u8; 32] {
        for constant in &ROUND_CONSTANTS[..23] {
            a = round(a, *constant);
        }
        a = round(a, ROUND_CONSTANTS[23]);
        let mut digest = [0u8; 32];
        for index in 0..4 {
            unsafe { _mm_storel_epi64(digest.as_mut_ptr().add(index * 8).cast(), a[index]) }
        }
        digest
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx512vl"))]
pub use vectors::{keccak256, keccak256_words, keccak_f1600};

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512vl")))]
pub use crate::permutation::keccak_f1600;
#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512vl")))]
pub use crate::plain::{keccak256, keccak256_words};
