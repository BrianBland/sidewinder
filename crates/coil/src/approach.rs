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
    touch(&bytes[LINE]);
    touch(&bytes[2 * LINE]);
}

fn touch_entry(bytes: &[u8], index: usize) {
    let at = page::entry_start(bytes, index);
    touch(&bytes[at]);
    if at + LINE < bytes.len() {
        touch(&bytes[at + LINE]);
    }
}

pub fn approach(pool: &Pool, wants: &[(Segment, [u8; 32])], places: &mut [Place; GROUP]) {
    let count = wants.len().min(GROUP);
    for (segment, key) in wants[..count].iter() {
        if let Some(id) = segment.page_of(key) { pool.call(id); }
    }
    for (segment, key) in wants[..count].iter() {
        if let Some(id) = segment.page_of(key) { pool.usher(id); }
    }
    let mut walks = [Walk { frame: 0, low: 0, high: 0 }; GROUP];
    let mut open = 0u32;
    for (index, (segment, key)) in wants[..count].iter().enumerate() {
        places[index] = Place::Away;
        let Some((id, size)) = segment.home(key) else { continue };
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
        walks[index] = Walk { frame, low: 0, high };
        open |= 1 << index;
    }
    while open != 0 {
        let mut left = open;
        while left != 0 {
            let index = left.trailing_zeros() as usize;
            left &= left - 1;
            let walk = &mut walks[index];
            let bytes = pool.page(walk.frame);
            if walk.low == walk.high {
                let last = walk.low == page::count(bytes) && page::next(bytes) != 0;
                places[index] = if last { Place::Away } else { Place::Absent };
                open &= !(1 << index);
                continue;
            }
            let middle = (walk.low + walk.high) / 2;
            let (_, key) = &wants[index];
            let order = compare(page::key_at(bytes, middle), &key[page::skip(bytes)..32]);
            if order == 0 {
                places[index] = Place::Found(walk.frame, middle);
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
