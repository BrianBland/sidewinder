use crate::arena::{Arena, Chunk, Pages};
use crate::Error;
use coil::PAGE_SIZE;
use coil::codec::compare;
use coil::page;
use coil::segment::Segment;

pub struct RangeWriter {
    segment: Segment,
    first: u64,
    end: u64,
    lsn: u64,
    opened: u64,
    window_first: u64,
    window_pages: u64,
    overflow_id: u64,
    last: [u8; 32],
    pub entries: u64,
    pub written_pages: u64,
    pub entry_bytes: u64,
}

fn page_in(scratch: &mut [u8], slot: usize) -> Result<&mut [u8], Error> {
    let start = slot.checked_mul(PAGE_SIZE).ok_or(Error::State)?;
    scratch.get_mut(start..).and_then(|rest| rest.get_mut(..PAGE_SIZE)).ok_or(Error::State)
}

impl RangeWriter {
    pub fn begin(segment: Segment, first: u64, end: u64, lsn: u64, scratch_len: usize) -> RangeWriter {
        RangeWriter {
            segment,
            first,
            end,
            lsn,
            opened: first,
            window_first: first,
            window_pages: (scratch_len / PAGE_SIZE) as u64 - 1,
            overflow_id: 0,
            last: [0u8; 32],
            entries: 0,
            written_pages: 0,
            entry_bytes: 0,
        }
    }

    pub fn segment(&self) -> Segment {
        self.segment
    }

    fn start<'a>(&self, scratch: &'a mut [u8], slot: usize, id: u64) -> Result<&'a mut [u8], Error> {
        let bytes = page_in(scratch, slot)?;
        page::init(bytes, self.segment.kind, self.segment.skip(), id);
        page::set_lsn(bytes, self.lsn);
        Ok(bytes)
    }

    fn close_overflow(&mut self, pages: &Pages, scratch: &mut [u8]) -> Result<(), Error> {
        if self.overflow_id != 0 {
            let bytes = page_in(scratch, 0)?;
            page::seal(bytes);
            pages.write(self.overflow_id, bytes)?;
            self.written_pages += 1;
            self.overflow_id = 0;
        }
        Ok(())
    }

    fn flush_window(&mut self, pages: &Pages, scratch: &mut [u8]) -> Result<(), Error> {
        let count = self.opened - self.window_first;
        if count == 0 {
            return Ok(());
        }
        let len = (count as usize).checked_mul(PAGE_SIZE).ok_or(Error::State)?;
        let body = scratch.get_mut(PAGE_SIZE..).and_then(|rest| rest.get_mut(..len)).ok_or(Error::State)?;
        for bytes in body.chunks_exact_mut(PAGE_SIZE) {
            page::seal(bytes);
        }
        pages.write(self.segment.base + self.window_first, body)?;
        self.written_pages += count;
        self.window_first = self.opened;
        Ok(())
    }

    fn open_bucket(&mut self, pages: &Pages, scratch: &mut [u8]) -> Result<(), Error> {
        self.close_overflow(pages, scratch)?;
        if self.opened - self.window_first == self.window_pages {
            self.flush_window(pages, scratch)?;
        }
        self.start(scratch, (self.opened - self.window_first) as usize + 1, self.segment.base + self.opened)?;
        self.opened += 1;
        Ok(())
    }

    pub fn push(
        &mut self,
        pages: &Pages,
        scratch: &mut [u8],
        chunk: &mut Chunk,
        arena: &Arena,
        key: &[u8; 32],
        value: &[u8],
    ) -> Result<(), Error> {
        let bucket = self.segment.bucket(key);
        if bucket < self.first || bucket >= self.end {
            return Err(Error::Range);
        }
        if self.entries > 0 && compare(self.last.as_slice(), key.as_slice()) >= 0 {
            return Err(Error::Order);
        }
        let suffix = key.get(self.segment.skip()..32).ok_or(Error::State)?;
        if suffix.len() + value.len() + 4 > page::CAPACITY {
            return Err(Error::Coil(coil::Error::TooLarge));
        }
        while self.opened <= bucket {
            self.open_bucket(pages, scratch)?;
        }
        self.last = *key;
        self.entries += 1;
        self.entry_bytes += (suffix.len() + 4 + value.len()) as u64;
        let slot = if self.overflow_id != 0 { 0 } else { (self.opened - self.window_first) as usize };
        let bytes = page_in(scratch, slot)?;
        if page::insert(bytes, page::count(bytes), suffix, value) {
            return Ok(());
        }
        let fresh = chunk.take(arena, 1);
        page::set_next(bytes, fresh);
        self.close_overflow(pages, scratch)?;
        self.overflow_id = fresh;
        if !page::insert(self.start(scratch, 0, fresh)?, 0, suffix, value) {
            return Err(Error::Coil(coil::Error::TooLarge));
        }
        Ok(())
    }

    pub fn finish(&mut self, pages: &Pages, scratch: &mut [u8]) -> Result<(), Error> {
        while self.opened < self.end {
            self.open_bucket(pages, scratch)?;
        }
        self.close_overflow(pages, scratch)?;
        self.flush_window(pages, scratch)
    }
}
