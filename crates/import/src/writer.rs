use crate::arena::{Arena, Chunk, Pages};
use crate::finish::LSN;
use crate::{Error, from_coil};
use coil::PAGE_SIZE;
use coil::codec::compare;
use coil::io::io;
use coil::map::FILL_UNIT;
use coil::page;
use coil::roster::{ACCOUNTS, Group, MOST_LEAVES, end_of};
use coil::shape::{Batch, PACKED, Part, Site};
use coil::view::head;
use groups::words::{DEEPEST, Leaf};
use sysraw::{HugeArena, PageBacking};

#[derive(Clone, Copy)]
pub struct Sizes {
    pub window_pages: usize,
    pub chunk_pages: u64,
    pub group_pages: usize,
    pub filter_pages: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Range {
    start: u64,
    depth: u32,
}

impl Range {
    pub const WHOLE: Range = Range { start: 0, depth: 0 };

    pub fn of(part: u64, bits: u8) -> Option<Range> {
        let depth = bits as u32;
        (depth <= 32 && part >> depth == 0).then(|| Range { start: part.rotate_right(depth), depth })
    }

    fn end(&self) -> Option<u64> {
        end_of(self.start, self.depth)
    }

    fn has(&self, head: u64) -> bool {
        head >= self.start && self.end().is_none_or(|end| head < end)
    }
}

pub struct Out<'a> {
    pub arena: &'a Arena,
    pages: &'a Pages,
    chunk: Chunk,
    window: HugeArena,
    numbers: Vec<u32>,
    sizes: Sizes,
    pub groups: Vec<(u32, Group)>,
    pub written: u64,
}

impl<'a> Out<'a> {
    pub fn new(arena: &'a Arena, pages: &'a Pages, sizes: Sizes) -> Result<Out<'a>, Error> {
        if sizes.window_pages == 0 || sizes.group_pages == 0 {
            return Err(Error::State);
        }
        let window = from_coil(io(HugeArena::starting_at(sizes.window_pages * PAGE_SIZE, PageBacking::Base)))?;
        Ok(Out { arena, pages, chunk: Chunk::new(sizes.chunk_pages), window, numbers: Vec::new(), sizes, groups: Vec::new(), written: 0 })
    }

    fn page(&mut self, storage: u32, border: u64, upper: Option<u64>, part: Part<'_>) -> Result<Leaf, Error> {
        let page = self.lay(|bytes, page| part.fill(bytes, &Site { storage, leaf: Leaf { border, page }, upper, lsn: LSN }))?;
        Ok(Leaf { border, page })
    }

    fn filter(&mut self, storage: u32, depth: u32, part: Part<'_>, leaves: usize) -> Result<u32, Error> {
        if storage == ACCOUNTS || leaves < self.sizes.filter_pages {
            return Ok(0);
        }
        self.lay(|bytes, page| {
            part.sift(bytes, depth, page, LSN);
            Ok(())
        })
    }

    fn lay(&mut self, write: impl FnOnce(&mut [u8], u32) -> Result<(), coil::Error>) -> Result<u32, Error> {
        let number = self.chunk.take(self.arena)?;
        let window = unsafe { self.window.as_mut_slice() };
        let bytes = window.chunks_exact_mut(PAGE_SIZE).nth(self.numbers.len()).ok_or(Error::State)?;
        from_coil(write(bytes, number))?;
        page::seal(bytes);
        self.pages.live().set_fill(number as u64, page::used_bytes(bytes).div_ceil(FILL_UNIT) as u8);
        self.numbers.push(number);
        if self.numbers.len() == self.sizes.window_pages {
            self.flush()?;
        }
        Ok(number)
    }

    pub fn flush(&mut self) -> Result<(), Error> {
        if self.numbers.is_empty() {
            return Ok(());
        }
        self.pages.write(self.numbers.as_slice(), unsafe { self.window.as_mut_slice() })?;
        self.written += self.numbers.len() as u64;
        self.numbers.clear();
        Ok(())
    }
}

pub struct Filler {
    kind: u8,
    pub storage: u32,
    range: Range,
    next: Option<u64>,
    held: Batch,
    last: Option<[u8; 32]>,
    pub entries: u64,
}

impl Filler {
    pub fn new(kind: u8) -> Filler {
        Filler { kind, storage: 0, range: Range::WHOLE, next: None, held: Batch::default(), last: None, entries: 0 }
    }

    pub fn start(&mut self, storage: u32, range: Range) {
        (self.storage, self.range, self.next) = (storage, range, Some(range.start));
        (self.last, self.entries) = (None, 0);
        self.held.clear();
    }

    pub fn ends_beside(&self, key: &[u8; 32]) -> bool {
        self.last.is_some_and(|last| head(&last) == head(key))
    }

    pub fn push(&mut self, out: &mut Out<'_>, key: &[u8; 32], value: &[u8]) -> Result<(), Error> {
        if !self.range.has(head(key)) {
            return Err(Error::Range);
        }
        if self.last.is_some_and(|last| compare(last.as_slice(), key.as_slice()) >= 0) {
            return Err(Error::Order);
        }
        self.held.push(self.kind, key, value).ok_or(Error::Coil(coil::Error::TooLarge))?;
        self.last = Some(*key);
        self.entries += 1;
        if self.held.whole().weight() > out.sizes.group_pages * PACKED { self.spill(out, Some(head(key))) } else { Ok(()) }
    }

    pub fn finish(&mut self, out: &mut Out<'_>) -> Result<(), Error> {
        self.spill(out, None)
    }

    fn spill(&mut self, out: &mut Out<'_>, seen: Option<u64>) -> Result<(), Error> {
        while let Some(start) = self.next {
            if seen.is_some() && self.held.whole().weight() <= out.sizes.group_pages * PACKED {
                return Ok(());
            }
            let Some((depth, ends)) = self.widest(start, seen, out.sizes.group_pages) else {
                return if seen.is_some() { Ok(()) } else { Err(Error::Coil(coil::Error::Full)) };
            };
            let (end, count) = (end_of(start, depth), *ends.last().ok_or(Error::State)?);
            let part = from_coil(self.held.whole().of(0..count))?;
            let borders = from_coil(part.borders(start, ends.as_slice()))?;
            let (mut leaves, mut from) = (Vec::with_capacity(ends.len()), 0usize);
            for (at, (border, to)) in borders.iter().zip(ends).enumerate() {
                let upper = borders.get(at + 1).copied().or(end);
                leaves.push(out.page(self.storage, *border, upper, from_coil(part.of(from..to))?)?);
                from = to;
            }
            let filter = out.filter(self.storage, depth, part, leaves.len())?;
            out.groups.push((self.storage, Group::new(depth, filter, leaves.as_slice()).ok_or(Error::State)?));
            from_coil(self.held.drop_first(count))?;
            self.next = end.filter(|end| Some(*end) != self.range.end());
        }
        Ok(())
    }

    fn widest(&self, start: u64, seen: Option<u64>, pages: usize) -> Option<(u32, Vec<usize>)> {
        let least = if start == 0 { 0 } else { DEEPEST - start.trailing_zeros() };
        (least.max(self.range.depth)..=DEEPEST).find_map(|depth| {
            let end = end_of(start, depth);
            if seen.is_some_and(|seen| end.is_none_or(|end| end > seen)) {
                return None;
            }
            let whole = self.held.whole();
            let part = match end {
                Some(end) => whole.split(end)?.0,
                None => whole,
            };
            if part.weight() > pages * PACKED && depth < DEEPEST {
                return None;
            }
            part.packed(start, end).filter(|ends| ends.len() <= MOST_LEAVES.min(pages * 2)).map(|ends| (depth, ends))
        })
    }
}
