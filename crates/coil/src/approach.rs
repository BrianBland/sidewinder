use crate::codec::PAGE_SIZE;
use crate::page;

const LINE: usize = 64;

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
pub fn touch<T>(at: *const T) {
    unsafe { core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(at.cast()) }
}

#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
#[inline(always)]
pub fn touch<T>(_at: *const T) {}

#[inline(always)]
pub fn every_line(bytes: &[u8]) {
    bytes.iter().step_by(LINE).for_each(|at| touch(at));
}

#[inline(always)]
pub fn near(bytes: &[u8]) {
    if let Some(at) = bytes.get(LINE) {
        touch(at);
    }
    if let Some(at) = bytes.get(2 * LINE) {
        touch(at);
    }
}

#[inline(always)]
pub fn ahead(bytes: &[u8], fraction: u64) {
    let sizes = page::sizes_start(bytes);
    let value = PAGE_SIZE.saturating_sub(((page::held(bytes) as u128 * fraction as u128) >> 64) as usize);
    for at in [sizes, sizes + LINE, value.saturating_sub(LINE), value.min(PAGE_SIZE - 1), value + LINE] {
        if let Some(at) = bytes.get(at) {
            touch(at);
        }
    }
}
