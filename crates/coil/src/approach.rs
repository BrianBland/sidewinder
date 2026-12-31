use crate::codec::compare;
use crate::page;
use crate::pool::Pool;
use crate::segment::Segment;

pub const GROUP: usize = 16;
const LINE: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Found(usize, usize),
    Absent,
    Away,
}

#[derive(Clone, Copy)]
struct Walk {
    frame: usize,
    low: usize,
    high: usize,
}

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

fn touch_entry(bytes: &[u8], index: usize) {
    let at = page::entry_start(bytes, index);
    if let Some(first) = bytes.get(at) {
        touch(first);
    }
    if let Some(next) = bytes.get(at + LINE) {
        touch(next);
    }
}

pub fn approach(pool: &Pool, wants: &[(Segment, [u8; 32])], places: &mut [Place; GROUP]) {
    let count = wants.len().min(GROUP);
    for (segment, key) in wants.iter().take(count) {
        if let Some(id) = segment.page_of(key) { pool.call(id); }
    }
    for (segment, key) in wants.iter().take(count) {
        if let Some(id) = segment.page_of(key) { pool.usher(id); }
    }
    let mut walks = [Walk { frame: 0, low: 0, high: 0 }; GROUP];
    let mut open = 0u32;
    for (index, ((segment, key), (place, walk))) in wants.iter().take(count).zip(places.iter_mut().zip(walks.iter_mut())).enumerate() {
        *place = Place::Away;
        let Some((id, size)) = segment.home(key) else {
            pool.trip_fault();
            continue;
        };
        let frame = match pool.standing(id) {
            Some(frame) => frame,
            None => continue,
        };
        let bytes = pool.page(frame);
        if page::kind(bytes) != segment.kind || page::skip(bytes) != crate::segment::skip(size) {
            continue;
        }
        let high = page::count(bytes);
        if high > 0 {
            touch_entry(bytes, high / 2);
        }
        *walk = Walk { frame, low: 0, high };
        open |= 1 << index;
    }
    while open != 0 {
        let mut left = open;
        while left != 0 {
            let index = left.trailing_zeros() as usize;
            left &= left - 1;
            let (Some(walk), Some(place), Some((_, key))) = (walks.get_mut(index), places.get_mut(index), wants.get(index)) else {
                pool.trip_fault();
                open &= !(1 << index);
                continue;
            };
            let bytes = pool.page(walk.frame);
            if walk.low == walk.high {
                let last = walk.low == page::count(bytes) && page::next(bytes) != 0;
                *place = if last { Place::Away } else { Place::Absent };
                open &= !(1 << index);
                continue;
            }
            let middle = (walk.low + walk.high) / 2;
            let Some(suffix) = key.get(page::skip(bytes)..) else {
                pool.trip_fault();
                open &= !(1 << index);
                continue;
            };
            let order = compare(page::key_at(bytes, middle), suffix);
            if order == 0 {
                *place = Place::Found(walk.frame, middle);
                open &= !(1 << index);
                continue;
            }
            if order < 0 {
                walk.low = middle + 1;
            } else {
                walk.high = middle;
            }
            if walk.low < walk.high {
                touch_entry(bytes, (walk.low + walk.high) / 2);
            }
        }
    }
}
