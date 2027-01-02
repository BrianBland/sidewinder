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
