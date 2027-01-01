use crate::codec::{get_u64, put_u64};

pub const META_ENTRY: usize = 16;
pub const MAX_DEPTH: usize = 8;
const PLACE_ALIGN: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Place {
    pub depth: usize,
    base: usize,
}

impl Place {
    #[inline]
    pub fn new(depth: usize, base: usize) -> Place {
        Place { depth, base }
    }

    #[inline]
    pub fn base(&self) -> usize {
        self.base
    }

    #[inline]
    pub fn pack(&self) -> u64 {
        (self.base | self.depth) as u64
    }

    #[inline]
    pub fn unpack(packed: u64) -> Option<Place> {
        let depth = packed as usize % PLACE_ALIGN;
        if depth == 0 || depth > MAX_DEPTH {
            return None;
        }
        Some(Place { depth, base: (packed as usize) & !(PLACE_ALIGN - 1) })
    }
}

pub fn shape_line(depth: usize, base: usize) -> [u8; META_ENTRY] {
    let mut line = [0u8; META_ENTRY];
    put_u64(&mut line, 0, depth as u64);
    put_u64(&mut line, 8, base as u64);
    line
}

pub fn metadata(meta: &[u8], capacity: usize) -> Option<(usize, usize)> {
    if meta.len() < 16 {
        return None;
    }
    let used = get_u64(meta, 0);
    let count = get_u64(meta, 8);
    if used > capacity as u64 || count.checked_mul(META_ENTRY as u64)?.checked_add(16)? != meta.len() as u64 {
        return None;
    }
    Some((used as usize, count as usize))
}

pub fn depth_at(bytes: &[u8], start: usize, index: usize, base: usize) -> Option<usize> {
    let at = start.checked_add(index.checked_mul(META_ENTRY)?)?;
    let line = bytes.get(at..)?.first_chunk::<META_ENTRY>()?;
    let depth = get_u64(line, 0);
    if depth > MAX_DEPTH as u64 || get_u64(line, 8) != base as u64 {
        return None;
    }
    Some(depth as usize)
}
