use crate::W;

macro_rules! intrinsic {
    ($name:ident $(<$imm:ident : $imm_ty:ty>)? ($($arg:ident: $ty:ty),*) -> $ret:ty, $native:ident; $($feature:literal),+) => {
        #[inline(always)]
        pub fn $name$(<const $imm: $imm_ty>)?($($arg: $ty),*) -> $ret {
            $(const { assert!(($imm as u32) <= 255) };)?
            #[cfg(all(target_arch = "x86_64", $(target_feature = $feature),+))]
            unsafe {
                core::arch::x86_64::$native$(::<$imm>)?($($arg),*)
            }
            #[cfg(not(all(target_arch = "x86_64", $(target_feature = $feature),+)))]
            {
                crate::reference::$name$(::<$imm>)?($($arg),*)
            }
        }
    };
}

intrinsic!(add_epi64(a: W, b: W) -> W, _mm256_add_epi64; "avx2");
intrinsic!(sub_epi64(a: W, b: W) -> W, _mm256_sub_epi64; "avx2");
intrinsic!(mask_add_epi64(src: W, k: u8, a: W, b: W) -> W, _mm256_mask_add_epi64; "avx512f", "avx512vl");
intrinsic!(mask_sub_epi64(src: W, k: u8, a: W, b: W) -> W, _mm256_mask_sub_epi64; "avx512f", "avx512vl");
intrinsic!(and_si256(a: W, b: W) -> W, _mm256_and_si256; "avx2");
intrinsic!(or_si256(a: W, b: W) -> W, _mm256_or_si256; "avx2");
intrinsic!(xor_si256(a: W, b: W) -> W, _mm256_xor_si256; "avx2");
intrinsic!(cmpeq_epu64_mask(a: W, b: W) -> u8, _mm256_cmpeq_epu64_mask; "avx512f", "avx512vl");
intrinsic!(cmplt_epu64_mask(a: W, b: W) -> u8, _mm256_cmplt_epu64_mask; "avx512f", "avx512vl");
intrinsic!(cmpgt_epu64_mask(a: W, b: W) -> u8, _mm256_cmpgt_epu64_mask; "avx512f", "avx512vl");
intrinsic!(test_epi64_mask(a: W, b: W) -> u8, _mm256_test_epi64_mask; "avx512f", "avx512vl");
intrinsic!(testz_si256(a: W, b: W) -> i32, _mm256_testz_si256; "avx");
intrinsic!(set1_epi64x(a: i64) -> W, _mm256_set1_epi64x; "avx");
intrinsic!(setr_epi64x(a: i64, b: i64, c: i64, d: i64) -> W, _mm256_setr_epi64x; "avx");
intrinsic!(setzero_si256() -> W, _mm256_setzero_si256; "avx");
intrinsic!(srai_epi64<IMM8: u32>(a: W) -> W, _mm256_srai_epi64; "avx512f", "avx512vl");
intrinsic!(shldv_epi64(a: W, b: W, count: W) -> W, _mm256_shldv_epi64; "avx512vbmi2", "avx512vl");
intrinsic!(shrdv_epi64(a: W, b: W, count: W) -> W, _mm256_shrdv_epi64; "avx512vbmi2", "avx512vl");
intrinsic!(permute4x64_epi64<IMM8: i32>(a: W) -> W, _mm256_permute4x64_epi64; "avx2");
intrinsic!(permutexvar_epi8(idx: W, a: W) -> W, _mm256_permutexvar_epi8; "avx512vbmi", "avx512vl");
intrinsic!(maskz_permutexvar_epi8(k: u32, idx: W, a: W) -> W, _mm256_maskz_permutexvar_epi8; "avx512vbmi", "avx512vl");
intrinsic!(permutex2var_epi64(a: W, idx: W, b: W) -> W, _mm256_permutex2var_epi64; "avx512f", "avx512vl");
