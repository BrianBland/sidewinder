use crate::U256;

#[cfg(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
mod kernels {
    use core::arch::asm;
    use core::arch::x86_64::{
        __m128i, __m256i, _bzhi_u32, _mm_storeu_si128, _mm_storeu_si32, _mm256_castsi256_si128, _mm256_extracti128_si256,
        _mm256_loadu_si256, _mm256_maskz_permutexvar_epi8, _mm256_permute4x64_epi64,
        _mm256_permutex2var_epi64, _mm256_permutexvar_epi8, _mm256_set1_epi64x, _mm256_set1_epi8, _mm256_setr_epi64x,
        _mm256_setr_epi8, _mm256_setzero_si256, _mm256_shldv_epi64, _mm256_shrdv_epi64, _mm256_srai_epi64, _mm256_storeu_si256,
        _mm256_sub_epi64, _mm256_add_epi64, _mm256_sub_epi8, _mm256_testz_si256,
    };

    use crate::U256;

    #[inline(always)]
    fn load(slot: &U256) -> __m256i {
        unsafe { _mm256_loadu_si256(slot.0.as_ptr().cast()) }
    }

    #[inline(always)]
    fn store(slot: &mut U256, value: __m256i) {
        unsafe { _mm256_storeu_si256(slot.0.as_mut_ptr().cast(), value) }
    }

    #[inline(always)]
    fn reversed(value: __m256i) -> __m256i {
        unsafe {
            let order = _mm256_setr_epi8(
                31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2,
                1, 0,
            );
            _mm256_permutexvar_epi8(order, value)
        }
    }

    #[inline(always)]
    fn joined(value: U256) -> __m256i {
        let [limb0, limb1, limb2, limb3] = value.0;
        let low: __m256i;
        unsafe {
            let _high: __m128i;
            asm!(
                "vmovq {low:x}, {limb0}",
                "vpinsrq {low:x}, {low:x}, {limb1}, 1",
                "vmovq {high:x}, {limb2}",
                "vpinsrq {high:x}, {high:x}, {limb3}, 1",
                "vinserti128 {low:y}, {low:y}, {high:x}, 1",
                limb0 = in(reg) limb0,
                limb1 = in(reg) limb1,
                limb2 = in(reg) limb2,
                limb3 = in(reg) limb3,
                low = out(ymm_reg) low,
                high = out(xmm_reg) _high,
                options(pure, nomem, nostack, preserves_flags),
            );
        }
        low
    }

    #[inline(always)]
    pub fn put(slot: &mut U256, value: U256) {
        store(slot, joined(value))
    }

    #[inline(always)]
    pub fn put_address(address: &mut [u8; 20], value: &U256) {
        unsafe {
            let order = _mm256_setr_epi8(
                19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            );
            let bytes = _mm256_permutexvar_epi8(order, load(value));
            let at: *mut u8 = address.as_mut_ptr();
            _mm_storeu_si128(at.cast(), _mm256_castsi256_si128(bytes));
            _mm_storeu_si32(at.add(16), _mm256_extracti128_si256::<1>(bytes));
        }
    }

    #[inline(always)]
    pub fn put_low(slot: &mut U256, value: u64) {
        unsafe {
            let _low: __m256i;
            asm!(
                "vmovq {low:x}, {value}",
                "vmovdqu ymmword ptr [{slot}], {low:y}",
                slot = in(reg) slot.0.as_mut_ptr(),
                value = in(reg) value,
                low = out(ymm_reg) _low,
                options(nostack, preserves_flags),
            );
        }
    }

    #[inline(always)]
    pub fn put_be(slot: &mut U256, bytes: &[u8; 32]) {
        store(slot, reversed(unsafe { _mm256_loadu_si256(bytes.as_ptr().cast()) }))
    }

    #[inline(always)]
    pub fn put_be_prefix(slot: &mut U256, window: &[u8; 32], count: usize) {
        unsafe {
            let below = _mm256_setr_epi8(
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
                32,
            );
            let order = _mm256_sub_epi8(_mm256_set1_epi8(count as i8), below);
            let kept = _bzhi_u32(0xffff_ffff, count as u32);
            store(slot, _mm256_maskz_permutexvar_epi8(kept, order, _mm256_loadu_si256(window.as_ptr().cast())))
        }
    }

    #[inline(always)]
    pub fn get_be(slot: &U256, bytes: &mut [u8; 32]) {
        unsafe { _mm256_storeu_si256(bytes.as_mut_ptr().cast(), reversed(load(slot))) }
    }

    #[inline(always)]
    pub fn is_zero(slot: &U256) -> bool {
        unsafe { _mm256_testz_si256(load(slot), load(slot)) == 1 }
    }

    #[inline(always)]
    fn exchange(value: __m256i, fill: __m256i, near: __m256i, far: __m256i) -> (__m256i, __m256i) {
        unsafe { (_mm256_permutex2var_epi64(value, near, fill), _mm256_permutex2var_epi64(value, far, fill)) }
    }

    #[inline(always)]
    pub fn shl(slot: &mut U256, bits: u8) {
        unsafe {
            let limbs = _mm256_set1_epi64x((bits >> 6) as i64);
            let near = _mm256_sub_epi64(_mm256_setr_epi64x(0, 1, 2, 3), limbs);
            let far = _mm256_sub_epi64(_mm256_setr_epi64x(-1, 0, 1, 2), limbs);
            let (high, low) = exchange(load(slot), _mm256_setzero_si256(), near, far);
            store(slot, _mm256_shldv_epi64(high, low, _mm256_set1_epi64x(bits as i64)))
        }
    }

    #[inline(always)]
    fn shift_right(slot: &mut U256, fill: __m256i, bits: u8) {
        unsafe {
            let limbs = _mm256_set1_epi64x((bits >> 6) as i64);
            let near = _mm256_add_epi64(_mm256_setr_epi64x(0, 1, 2, 3), limbs);
            let far = _mm256_add_epi64(_mm256_setr_epi64x(1, 2, 3, 4), limbs);
            let (low, high) = exchange(load(slot), fill, near, far);
            store(slot, _mm256_shrdv_epi64(low, high, _mm256_set1_epi64x(bits as i64)))
        }
    }

    #[inline(always)]
    pub fn shr(slot: &mut U256, bits: u8) {
        shift_right(slot, unsafe { _mm256_setzero_si256() }, bits)
    }

    #[inline(always)]
    pub fn sar(slot: &mut U256, bits: u8) {
        let sign = unsafe { _mm256_permute4x64_epi64::<0xff>(_mm256_srai_epi64::<63>(load(slot))) };
        shift_right(slot, sign, bits)
    }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
mod kernels {
    use crate::U256;

    #[inline]
    pub fn put(slot: &mut U256, value: U256) {
        *slot = value;
    }

    #[inline]
    pub fn put_address(address: &mut [u8; 20], value: &U256) {
        let bytes = value.to_be_bytes();
        let mut index: usize = 0;
        while index < 20 {
            address[index] = bytes[12 + index];
            index += 1;
        }
    }

    #[inline]
    pub fn put_low(slot: &mut U256, value: u64) {
        *slot = U256([value, 0, 0, 0]);
    }

    #[inline]
    pub fn put_be(slot: &mut U256, bytes: &[u8; 32]) {
        *slot = U256::from_be_bytes(bytes);
    }

    #[inline]
    pub fn put_be_prefix(slot: &mut U256, window: &[u8; 32], count: usize) {
        *slot = U256::from_be_window(window, count);
    }

    #[inline]
    pub fn get_be(slot: &U256, bytes: &mut [u8; 32]) {
        *bytes = slot.to_be_bytes();
    }

    #[inline]
    pub fn is_zero(slot: &U256) -> bool {
        slot.is_zero()
    }

    #[inline]
    pub fn shl(slot: &mut U256, bits: u8) {
        *slot = slot.shl_bits(bits as u32);
    }

    #[inline]
    pub fn shr(slot: &mut U256, bits: u8) {
        *slot = slot.shr_bits(bits as u32);
    }

    #[inline]
    pub fn sar(slot: &mut U256, bits: u8) {
        *slot = slot.sar_bits(bits as u32);
    }
}

pub use kernels::{get_be, is_zero, put, put_address, put_be, put_be_prefix, put_low, sar, shl, shr};

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
pub use crate::whole::whole;

#[cfg(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
#[inline(always)]
pub fn whole(value: U256) -> U256 {
    let mut held = U256::ZERO;
    put(&mut held, value);
    held
}
