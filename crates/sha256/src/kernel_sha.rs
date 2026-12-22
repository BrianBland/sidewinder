use crate::ROUND_CONSTANTS;
use core::arch::x86_64::*;

#[inline(always)]
unsafe fn constants(group: usize) -> __m128i {
    unsafe { _mm_loadu_si128(ROUND_CONSTANTS.as_ptr().add(group * 4) as *const __m128i) }
}

#[inline(always)]
fn four_rounds(abef: __m128i, cdgh: __m128i, words: __m128i) -> (__m128i, __m128i) {
    unsafe {
        let next = _mm_sha256rnds2_epu32(cdgh, abef, words);
        (_mm_sha256rnds2_epu32(abef, next, _mm_shuffle_epi32::<0x0e>(words)), next)
    }
}

type Halves = (__m128i, __m128i);

#[inline(always)]
fn swapped(words: __m128i) -> __m128i {
    unsafe { _mm_shuffle_epi8(words, _mm_set_epi64x(0x0c0d0e0f08090a0b, 0x0405060700010203)) }
}

#[inline(always)]
fn pack(state: &[u32; 8]) -> Halves {
    unsafe {
        let low = _mm_loadu_si128(state.as_ptr() as *const __m128i);
        let high = _mm_loadu_si128(state.as_ptr().add(4) as *const __m128i);
        let badc = _mm_shuffle_epi32::<0xb1>(low);
        let hgfe = _mm_shuffle_epi32::<0x1b>(high);
        (_mm_alignr_epi8::<8>(badc, hgfe), _mm_blend_epi16::<0xf0>(hgfe, badc))
    }
}

#[inline(always)]
fn unpack((abef, cdgh): Halves) -> Halves {
    unsafe {
        let feba = _mm_shuffle_epi32::<0x1b>(abef);
        let dchg = _mm_shuffle_epi32::<0xb1>(cdgh);
        (_mm_blend_epi16::<0xf0>(feba, dchg), _mm_alignr_epi8::<8>(dchg, feba))
    }
}

#[inline(always)]
fn rounds((abef_in, cdgh_in): Halves, words: [__m128i; 4]) -> Halves {
    unsafe {
        let (mut abef, mut cdgh) = (abef_in, cdgh_in);
        let mut w = [swapped(words[0]), swapped(words[1]), swapped(words[2]), swapped(words[3])];
        for group in 0..4 {
            (abef, cdgh) = four_rounds(abef, cdgh, _mm_add_epi32(w[group], constants(group)));
        }
        for group in 4..16 {
            let carried = _mm_add_epi32(_mm_sha256msg1_epu32(w[0], w[1]), _mm_alignr_epi8::<4>(w[3], w[2]));
            let fresh = _mm_sha256msg2_epu32(carried, w[3]);
            w = [w[1], w[2], w[3], fresh];
            (abef, cdgh) = four_rounds(abef, cdgh, _mm_add_epi32(fresh, constants(group)));
        }
        (_mm_add_epi32(abef, abef_in), _mm_add_epi32(cdgh, cdgh_in))
    }
}

#[inline(always)]
unsafe fn load(block: *const u8) -> [__m128i; 4] {
    let at = block as *const __m128i;
    unsafe { [_mm_loadu_si128(at), _mm_loadu_si128(at.add(1)), _mm_loadu_si128(at.add(2)), _mm_loadu_si128(at.add(3))] }
}

#[inline(always)]
fn absorb_all(mut halves: Halves, data: &[u8]) -> Halves {
    for block in 0..data.len() / 64 {
        halves = rounds(halves, unsafe { load(data.as_ptr().add(block * 64)) });
    }
    halves
}

#[inline(always)]
fn length_words(bits: u64) -> __m128i {
    unsafe { _mm_set_epi64x(bits.swap_bytes() as i64, 0) }
}

#[cfg(all(target_feature = "avx512f", target_feature = "avx512bw"))]
#[inline(always)]
fn padded(tail: &[u8]) -> [__m128i; 4] {
    debug_assert!(tail.len() < 64);
    unsafe {
        let end = 1u64 << (tail.len() & 63);
        let kept = _mm512_maskz_loadu_epi8(end - 1, tail.as_ptr() as *const i8);
        let whole = _mm512_mask_blend_epi8(end, kept, _mm512_set1_epi8(-128));
        [
            _mm512_castsi512_si128(whole),
            _mm512_extracti32x4_epi32::<1>(whole),
            _mm512_extracti32x4_epi32::<2>(whole),
            _mm512_extracti32x4_epi32::<3>(whole),
        ]
    }
}

#[cfg(not(all(target_feature = "avx512f", target_feature = "avx512bw")))]
#[inline(always)]
fn padded(tail: &[u8]) -> [__m128i; 4] {
    let mut block = [0u8; 64];
    block[..tail.len()].copy_from_slice(tail);
    block[tail.len()] = 0x80;
    unsafe { load(block.as_ptr()) }
}

pub fn absorb(state: &mut [u32; 8], data: &[u8]) -> usize {
    let (low, high) = unpack(absorb_all(pack(state), data));
    unsafe {
        _mm_storeu_si128(state.as_mut_ptr() as *mut __m128i, low);
        _mm_storeu_si128(state.as_mut_ptr().add(4) as *mut __m128i, high);
    }
    data.len() / 64 * 64
}

pub fn finish(state: &[u32; 8], data: &[u8], bits: u64) -> [u8; 32] {
    let whole = data.len() / 64 * 64;
    let tail = &data[whole..];
    let mut halves = absorb_all(pack(state), data);
    let mut last = padded(tail);
    unsafe {
        if tail.len() >= 56 {
            halves = rounds(halves, last);
            last = [_mm_setzero_si128(); 4];
        }
        last[3] = _mm_or_si128(last[3], length_words(bits));
        let (low, high) = unpack(rounds(halves, last));
        let mut digest = [0u8; 32];
        _mm_storeu_si128(digest.as_mut_ptr() as *mut __m128i, swapped(low));
        _mm_storeu_si128(digest.as_mut_ptr().add(16) as *mut __m128i, swapped(high));
        digest
    }
}
