use crate::codec::{checksum, get_u64, put_u64};
use crate::io::{CORRUPT_FRONTIER, Error, io, read_full, write_all};
use sys::numbers::{AT_FDCWD, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};
use sysraw::{HugeArena, PageBacking};

pub const MAX_DEPTH: usize = 8;
pub const REF_SIZE: usize = 32;
pub const TAG_EMPTY: u8 = 0;
pub const TAG_HASH: u8 = 32;
const SNAPSHOT_MAGIC: u64 = 0x3154_4e4f_5246_4f43;
const SNAPSHOT_HEADER: usize = 48;
const CHUNK: usize = 1 << 20;

#[derive(Clone, Copy)]
struct Layout {
    depth: usize,
    base: usize,
    refs: [usize; MAX_DEPTH + 1],
    tags: [usize; MAX_DEPTH + 1],
    dirty: [usize; MAX_DEPTH + 1],
    end: usize,
}

pub struct Frontier {
    arena: HugeArena,
    used: usize,
    tries: Vec<Layout>,
}

fn align(value: usize, to: usize) -> usize {
    (value + to - 1) & !(to - 1)
}

fn layout(depth: usize, base: usize) -> Layout {
    let mut out = Layout { depth, base, refs: [0; MAX_DEPTH + 1], tags: [0; MAX_DEPTH + 1], dirty: [0; MAX_DEPTH + 1], end: 0 };
    let mut at = base;
    let mut level = 0usize;
    while level <= depth {
        out.refs[level] = at;
        at = align(at + (REF_SIZE << (4 * level)), 64);
        level += 1;
    }
    level = 0;
    while level <= depth {
        out.tags[level] = at;
        at = align(at + (1usize << (4 * level)), 64);
        level += 1;
    }
    level = 0;
    while level <= depth {
        out.dirty[level] = at;
        at = align(at + (((1usize << (4 * level)) + 63) / 64) * 8, 64);
        level += 1;
    }
    out.end = at;
    out
}

impl Frontier {
    pub fn new(capacity: usize, backing: PageBacking) -> Result<Frontier, Error> {
        let arena = io(HugeArena::starting_at(capacity, backing))?;
        Ok(Frontier { arena, used: 0, tries: Vec::new() })
    }

    pub fn populate(&self) -> Result<(), Error> {
        io(self.arena.populate())
    }

    pub fn capacity(&self) -> usize {
        self.arena.len()
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn tries(&self) -> usize {
        self.tries.len()
    }

    pub fn bytes_for(depth: usize) -> usize {
        layout(depth, 0).end
    }

    pub fn create(&mut self, depth: usize) -> Result<u32, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        let shape = layout(depth, self.used);
        if shape.end > self.arena.len() {
            return Err(Error::ArenaFull);
        }
        self.used = shape.end;
        self.tries.push(shape);
        Ok((self.tries.len() - 1) as u32)
    }

    pub fn depth(&self, trie: u32) -> usize {
        self.tries[trie as usize].depth
    }

    fn bytes(&self) -> &[u8] {
        unsafe { self.arena.as_slice() }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        unsafe { self.arena.as_mut_slice() }
    }

    pub fn tag(&self, trie: u32, depth: usize, index: usize) -> u8 {
        let shape = &self.tries[trie as usize];
        self.bytes()[shape.tags[depth] + index]
    }

    pub fn get(&self, trie: u32, depth: usize, index: usize) -> (u8, &[u8]) {
        let shape = &self.tries[trie as usize];
        let at = shape.refs[depth] + index * REF_SIZE;
        let bytes = self.bytes();
        (bytes[shape.tags[depth] + index], &bytes[at..at + REF_SIZE])
    }

    pub fn children(&self, trie: u32, depth: usize, index: usize) -> (&[u8], &[u8]) {
        let shape = &self.tries[trie as usize];
        let refs = shape.refs[depth + 1] + index * 16 * REF_SIZE;
        let tags = shape.tags[depth + 1] + index * 16;
        let bytes = self.bytes();
        (&bytes[tags..tags + 16], &bytes[refs..refs + 16 * REF_SIZE])
    }

    pub fn set(&mut self, trie: u32, depth: usize, index: usize, tag: u8, reference: &[u8]) {
        let shape = self.tries[trie as usize];
        let len = if tag as usize > REF_SIZE { REF_SIZE } else { tag as usize };
        let at = shape.refs[depth] + index * REF_SIZE;
        let bytes = self.bytes_mut();
        bytes[at..at + len].copy_from_slice(&reference[0..len]);
        bytes[at + len..at + REF_SIZE].fill(0);
        bytes[shape.tags[depth] + index] = tag;
        if depth > 0 {
            self.mark_dirty(trie, depth - 1, index >> 4);
        }
    }

    pub fn mark_dirty(&mut self, trie: u32, depth: usize, index: usize) {
        let shape = self.tries[trie as usize];
        let bytes = self.bytes_mut();
        let mut level = depth;
        let mut node = index;
        loop {
            let at = shape.dirty[level] + (node / 64) * 8;
            let word = get_u64(bytes, at);
            let bit = 1u64 << (node % 64) as u32;
            if word & bit != 0 {
                return;
            }
            put_u64(bytes, at, word | bit);
            if level == 0 {
                return;
            }
            level -= 1;
            node >>= 4;
        }
    }

    pub fn is_dirty(&self, trie: u32, depth: usize, index: usize) -> bool {
        let shape = &self.tries[trie as usize];
        let word = get_u64(self.bytes(), shape.dirty[depth] + (index / 64) * 8);
        word & (1u64 << (index % 64) as u32) != 0
    }

    pub fn next_dirty(&self, trie: u32, depth: usize, from: usize) -> Option<usize> {
        let shape = &self.tries[trie as usize];
        let nodes = 1usize << (4 * depth);
        if from >= nodes {
            return None;
        }
        let bytes = self.bytes();
        let words = (nodes + 63) / 64;
        let mut word_index = from / 64;
        let mut word = get_u64(bytes, shape.dirty[depth] + word_index * 8) & (0xffff_ffff_ffff_ffffu64 << (from % 64) as u32);
        loop {
            if word != 0 {
                let node = word_index * 64 + word.trailing_zeros() as usize;
                return if node < nodes { Some(node) } else { None };
            }
            word_index += 1;
            if word_index >= words {
                return None;
            }
            word = get_u64(bytes, shape.dirty[depth] + word_index * 8);
        }
    }

    pub fn clear_dirty(&mut self, trie: u32, depth: usize) {
        let shape = self.tries[trie as usize];
        let words = ((1usize << (4 * depth)) + 63) / 64;
        let at = shape.dirty[depth];
        self.bytes_mut()[at..at + words * 8].fill(0);
    }

    pub fn save(&self, path_with_nul: &[u8], stamp: u64) -> Result<(), Error> {
        let fd = io(sys::file::openat(AT_FDCWD, path_with_nul, O_RDWR | O_CREAT | O_CLOEXEC, 0o644))?;
        let result = self.save_to(fd, stamp);
        let _ = sys::file::close(fd);
        result
    }

    fn save_to(&self, fd: i32, stamp: u64) -> Result<(), Error> {
        let mut head = Vec::new();
        head.resize(SNAPSHOT_HEADER + self.tries.len() * 16, 0u8);
        let mut index = 0usize;
        while index < self.tries.len() {
            put_u64(head.as_mut_slice(), SNAPSHOT_HEADER + index * 16, self.tries[index].depth as u64);
            put_u64(head.as_mut_slice(), SNAPSHOT_HEADER + index * 16 + 8, self.tries[index].base as u64);
            index += 1;
        }
        io(sys::file::ftruncate(fd, 0))?;
        let payload_at = head.len() as u64;
        let bytes = self.bytes();
        let mut sum = 0u64;
        let mut at = 0usize;
        while at < self.used {
            let len = if self.used - at < CHUNK { self.used - at } else { CHUNK };
            sum = sum.rotate_left(7) ^ checksum(&bytes[at..at + len]);
            write_all(fd, &bytes[at..at + len], payload_at + at as u64)?;
            at += len;
        }
        io(sys::file::fsync(fd))?;
        put_u64(head.as_mut_slice(), 0, SNAPSHOT_MAGIC);
        put_u64(head.as_mut_slice(), 8, stamp);
        put_u64(head.as_mut_slice(), 16, self.used as u64);
        put_u64(head.as_mut_slice(), 24, self.tries.len() as u64);
        put_u64(head.as_mut_slice(), 32, sum);
        let head_sum = checksum(&head[0..40]) ^ checksum(&head[SNAPSHOT_HEADER..head.len()]).rotate_left(1);
        put_u64(head.as_mut_slice(), 40, head_sum);
        write_all(fd, head.as_slice(), 0)?;
        io(sys::file::fsync(fd))
    }

    pub fn load(path_with_nul: &[u8], capacity: usize, backing: PageBacking) -> Result<(Frontier, u64), Error> {
        let fd = io(sys::file::openat(AT_FDCWD, path_with_nul, O_RDONLY | O_CLOEXEC, 0))?;
        let result = Frontier::load_from(fd, capacity, backing);
        let _ = sys::file::close(fd);
        result
    }

    fn load_from(fd: i32, capacity: usize, backing: PageBacking) -> Result<(Frontier, u64), Error> {
        let corrupt = Error::Corrupt(CORRUPT_FRONTIER);
        let mut fixed = [0u8; SNAPSHOT_HEADER];
        if read_full(fd, fixed.as_mut_slice(), 0)? != SNAPSHOT_HEADER || get_u64(fixed.as_slice(), 0) != SNAPSHOT_MAGIC {
            return Err(corrupt);
        }
        let stamp = get_u64(fixed.as_slice(), 8);
        let used = get_u64(fixed.as_slice(), 16) as usize;
        let count = get_u64(fixed.as_slice(), 24) as usize;
        if used > capacity || count > used / 64 + 1 {
            return Err(corrupt);
        }
        let mut head = Vec::new();
        head.resize(SNAPSHOT_HEADER + count * 16, 0u8);
        if read_full(fd, head.as_mut_slice(), 0)? != head.len() {
            return Err(corrupt);
        }
        let head_sum = checksum(&head[0..40]) ^ checksum(&head[SNAPSHOT_HEADER..head.len()]).rotate_left(1);
        if head_sum != get_u64(head.as_slice(), 40) {
            return Err(corrupt);
        }
        let mut frontier = Frontier::new(if capacity == 0 { 64 } else { capacity }, backing)?;
        let mut index = 0usize;
        while index < count {
            let depth = get_u64(head.as_slice(), SNAPSHOT_HEADER + index * 16) as usize;
            let base = get_u64(head.as_slice(), SNAPSHOT_HEADER + index * 16 + 8) as usize;
            if depth > MAX_DEPTH || base != frontier.used {
                return Err(corrupt);
            }
            let shape = layout(depth, base);
            if shape.end > used {
                return Err(corrupt);
            }
            frontier.used = shape.end;
            frontier.tries.push(shape);
            index += 1;
        }
        if frontier.used != used {
            return Err(corrupt);
        }
        let payload_at = head.len() as u64;
        let mut sum = 0u64;
        let mut at = 0usize;
        while at < used {
            let len = if used - at < CHUNK { used - at } else { CHUNK };
            let bytes = frontier.bytes_mut();
            if read_full(fd, &mut bytes[at..at + len], payload_at + at as u64)? != len {
                return Err(corrupt);
            }
            sum = sum.rotate_left(7) ^ checksum(&bytes[at..at + len]);
            at += len;
        }
        if sum != get_u64(head.as_slice(), 32) {
            return Err(corrupt);
        }
        Ok((frontier, stamp))
    }
}
