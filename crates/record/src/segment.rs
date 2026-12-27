use crate::alloc::Allocator;
use ::bucket::size as sizes;
use page::bytes::compare;

#[inline(always)]
pub fn head(key: &[u8; 32]) -> u64 {
    u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]])
}

pub fn head_key(head: u64) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[0..8].copy_from_slice(head.to_be_bytes().as_slice());
    key
}

fn last_of(size: u8, end: Option<&[u8; 32]>) -> u64 {
    let end = match end {
        Some(end) => end,
        None => return sizes::pages(size).saturating_sub(1),
    };
    let bucket = sizes::bucket(size, head(end));
    let aligned = head(end) == sizes::first(size, bucket) && end[8..32].iter().all(|byte| *byte == 0);
    if bucket > 0 && aligned { bucket - 1 } else { bucket }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Segment {
    pub base: u64,
    pub front: u64,
    pub from_base: u64,
    pub size: u8,
    pub kind: u8,
    pub room: u8,
    pub from_size: u8,
    pub from_room: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Layout {
    pub base: u64,
    pub size: u8,
    pub kind: u8,
}

impl Layout {
    #[inline]
    pub fn skip(&self) -> usize {
        sizes::skip(self.size)
    }

    #[inline]
    pub fn buckets(&self) -> u64 {
        sizes::pages(self.size)
    }

    #[inline]
    pub fn bucket(&self, key: &[u8; 32]) -> u64 {
        sizes::bucket(self.size, head(key))
    }

    #[inline]
    pub fn last_bucket(&self, end: Option<&[u8; 32]>) -> u64 {
        last_of(self.size, end)
    }
}

pub struct Halves {
    pub old: Option<(Layout, [u8; 32], Option<[u8; 32]>)>,
    pub new: Option<(Layout, [u8; 32], Option<[u8; 32]>)>,
    pub whole: bool,
}

impl Segment {
    #[inline]
    pub fn new(base: u64, size: u8, kind: u8) -> Segment {
        Segment { base, front: 0, from_base: 0, size, kind, room: sizes::order(size), from_size: 0, from_room: 0 }
    }

    #[inline]
    pub fn within(base: u64, size: u8, room: u8, kind: u8) -> Segment {
        Segment { base, front: 0, from_base: 0, size, kind, room, from_size: 0, from_room: 0 }
    }

    #[inline]
    pub fn settled(&self) -> bool {
        self.front == 0
    }

    #[inline]
    pub fn skip(&self) -> usize {
        sizes::skip(self.size)
    }

    #[inline]
    pub fn buckets(&self) -> u64 {
        sizes::pages(self.size)
    }

    #[inline]
    pub fn bucket(&self, key: &[u8; 32]) -> u64 {
        sizes::bucket(self.size, head(key))
    }

    #[inline]
    pub fn layout(&self) -> Layout {
        Layout { base: self.base, size: self.size, kind: self.kind }
    }

    #[inline]
    pub fn coming(&self, steps: u64) -> Option<(u64, u64)> {
        if self.front == 0 || steps == 0 {
            return Some((0, 0));
        }
        if self.front > sizes::pages(self.size) {
            return None;
        }
        let old = self.older();
        let lowest = self.front.saturating_sub(steps);
        let first = sizes::bucket(old.size, sizes::first(self.size, lowest));
        let last = sizes::bucket(old.size, sizes::last(self.size, self.front - 1));
        old.base.checked_add(last)?.checked_add(1)?;
        Some((old.base.checked_add(first)?, last.checked_sub(first)?.checked_add(1)?))
    }

    #[inline]
    pub fn older(&self) -> Layout {
        Layout { base: self.from_base, size: self.from_size, kind: self.kind }
    }

    #[inline(always)]
    pub fn home(&self, key: &[u8; 32]) -> Option<(u64, u8)> {
        let head = head(key);
        let bucket = sizes::bucket(self.size, head);
        if bucket >= self.front { Some((self.base.checked_add(bucket)?, self.size)) } else { Some((self.from_base.checked_add(sizes::bucket(self.from_size, head))?, self.from_size)) }
    }

    #[inline(always)]
    pub fn page_of(&self, key: &[u8; 32]) -> Option<u64> {
        Some(self.home(key)?.0)
    }

    #[inline]
    pub fn edge(&self) -> Option<u64> {
        if self.front == 0 {
            Some(0)
        } else if self.front >= sizes::pages(self.size) {
            None
        } else {
            Some(sizes::first(self.size, self.front))
        }
    }

    #[inline]
    pub fn spans(&self) -> Vec<(Layout, u64, u64)> {
        match self.edge() {
            Some(0) => vec![(self.layout(), 0, self.buckets())],
            Some(edge) => vec![(self.older(), 0, sizes::bucket(self.from_size, edge - 1) + 1), (self.layout(), self.front, self.buckets())],
            None => vec![(self.older(), 0, self.older().buckets())],
        }
    }

    #[inline]
    pub fn lying(&self, size: u8, bucket: u64) -> Option<u64> {
        self.spans().iter().find(|(layout, first, end)| layout.size == size && bucket >= *first && bucket < *end).and_then(|(layout, _, _)| layout.base.checked_add(bucket))
    }

    #[inline]
    pub fn halves(&self, start: &[u8; 32], end: Option<&[u8; 32]>) -> Halves {
        let edge = match self.edge() {
            Some(0) => return Halves { old: None, new: Some((self.layout(), *start, end.copied())), whole: false },
            Some(edge) => head_key(edge),
            None => return Halves { old: Some((self.older(), *start, end.copied())), new: None, whole: false },
        };
        let reaches = end.map_or(true, |end| compare(end.as_slice(), edge.as_slice()) > 0);
        let old = if compare(start.as_slice(), edge.as_slice()) < 0 {
            Some((self.older(), *start, if reaches { Some(edge) } else { end.copied() }))
        } else {
            None
        };
        let new = if reaches {
            Some((self.layout(), if compare(start.as_slice(), edge.as_slice()) < 0 { edge } else { *start }, end.copied()))
        } else {
            None
        };
        Halves { old, new, whole: reaches }
    }
}

pub const LARGEST: u8 = sizes::LARGEST;

const fn starts() -> [[u8; 17]; 16] {
    let mut table = [[0u8; 17]; 16];
    let mut many = 1usize;
    while many < 16 {
        let mut slot = 0usize;
        while slot <= many {
            table[many][slot] = ((slot * 128 + many - 1) / many) as u8;
            slot += 1;
        }
        many += 1;
    }
    table
}

const STARTS: [[u8; 17]; 16] = starts();

const fn inverses() -> [[u64; 16]; 16] {
    let mut table = [[u64::MAX; 16]; 16];
    let mut many = 1usize;
    while many < 16 {
        let mut slot = 0usize;
        while slot < many {
            let width = STARTS[many][slot + 1].wrapping_sub(STARTS[many][slot]);
            table[many][slot] = u64::MAX / (width as u64);
            slot += 1;
        }
        many += 1;
    }
    table
}

const INVERSES: [[u64; 16]; 16] = inverses();

#[inline(always)]
pub fn fraction(size: u8, head: u64) -> u64 {
    let many = sizes::many(size);
    let within = head << sizes::depth(size);
    let slot = (((within >> 57) * many) >> 7) as usize;
    let offset = within.wrapping_sub((STARTS[many as usize & 15][slot & 15] as u64) << 57);
    ((offset as u128 * INVERSES[many as usize & 15][slot & 15] as u128) >> 57) as u64
}

#[inline]
pub fn fitting(pages: u64) -> u8 {
    sizes::fitting(pages)
}

#[inline]
pub fn pages(size: u8) -> u64 {
    sizes::pages(size)
}

#[inline]
pub fn order(size: u8) -> u8 {
    sizes::order(size)
}

#[inline]
pub fn skip(size: u8) -> usize {
    sizes::skip(size)
}

#[inline]
pub fn depth(size: u8) -> u32 {
    sizes::depth(size)
}

#[inline]
pub fn bucket_of(size: u8, key: &[u8; 32]) -> u64 {
    sizes::bucket(size, head(key))
}

#[inline]
pub fn first_head(size: u8, bucket: u64) -> Option<u64> {
    if bucket > sizes::pages(size) {
        return None;
    }
    Some(sizes::first(size, bucket))
}

#[inline]
pub fn grow(segment: &mut Segment, allocator: &mut Allocator, size: u8, room: u8) -> Option<()> {
    if size > LARGEST || segment.room >= 64 { return None; }
    let (base, next_room) = if sizes::pages(size) > 1u64 << segment.room || sizes::pages(size) < sizes::pages(segment.size) {
        (allocator.alloc(room)?, room)
    } else {
        (segment.base, segment.room)
    };
    segment.from_base = segment.base;
    segment.from_size = segment.size;
    segment.from_room = segment.room;
    segment.base = base;
    segment.room = next_room;
    segment.size = size;
    segment.front = sizes::pages(size);
    Some(())
}

#[inline]
pub fn full_key(size: u8, bucket: u64, suffix: &[u8]) -> Option<[u8; 32]> {
    let mut key = [0u8; 32];
    let skip = sizes::skip(size);
    if skip > 32 || suffix.len() != 32 - skip { return None; }
    if skip > 0 {
        let head = first_head(size, bucket)?.to_be_bytes();
        key[0..skip].copy_from_slice(&head[0..skip]);
    }
    key[skip..32].copy_from_slice(suffix);
    Some(key)
}
