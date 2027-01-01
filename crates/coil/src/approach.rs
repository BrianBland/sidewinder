const LINE: usize = 64;

#[cfg(all(target_arch = "x86_64", target_feature = "avx512f"))]
#[inline(always)]
pub fn touch<T>(at: *const T) {
    unsafe { core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(at.cast()) }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx512f")))]
#[inline(always)]
pub fn touch<T>(_at: *const T) {}

#[inline(always)]
pub fn near(bytes: &[u8]) {
    if let Some(at) = bytes.get(LINE) {
        touch(at);
    }
    if let Some(at) = bytes.get(2 * LINE) {
        touch(at);
    }
}
