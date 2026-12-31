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
    pub overflow_pages: u64,
    pub entry_bytes: u64,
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
            overflow_pages: 0,
            entry_bytes: 0,
        }
    }

    pub fn segment(&self) -> Segment {
        self.segment
    }

    fn close_overflow(&mut self, pages: &Pages, scratch: &mut [u8]) -> Result<(), Error> {
        if self.overflow_id != 0 {
            let bytes = scratch.get_mut(0..PAGE_SIZE).ok_or(Error::State)?;
            page::seal(bytes);
            pages.write(self.overflow_id, bytes)?;
            self.written_pages += 1;
            self.overflow_id = 0;
        }
        Ok(())
    }

    fn flush_window(&mut self, pages: &Pages, scratch: &mut [u8]) -> Result<(), Error> {
        let count = (self.opened - self.window_first) as usize;
        if count == 0 {
            return Ok(());
        }
        let mut index = 0usize;
        while index < count {
            let start = (index + 1).checked_mul(PAGE_SIZE).ok_or(Error::State)?;
            let end = start.checked_add(PAGE_SIZE).ok_or(Error::State)?;
            page::seal(scratch.get_mut(start..end).ok_or(Error::State)?);
            index += 1;
        }
        let end = (count + 1).checked_mul(PAGE_SIZE).ok_or(Error::State)?;
        let body = scratch.get(PAGE_SIZE..end).ok_or(Error::State)?;
        pages.write(self.segment.base + self.window_first, body)?;
        self.written_pages += count as u64;
        self.window_first = self.opened;
        Ok(())
    }

    fn open_bucket(&mut self, pages: &Pages, scratch: &mut [u8]) -> Result<(), Error> {
        self.close_overflow(pages, scratch)?;
        if self.opened - self.window_first == self.window_pages {
            self.flush_window(pages, scratch)?;
        }
        let slot = (self.opened - self.window_first) as usize + 1;
        let start = slot.checked_mul(PAGE_SIZE).ok_or(Error::State)?;
        let end = start.checked_add(PAGE_SIZE).ok_or(Error::State)?;
        let bytes = scratch.get_mut(start..end).ok_or(Error::State)?;
        page::init(bytes, self.segment.kind, self.segment.skip(), self.segment.base + self.opened);
        page::set_lsn(bytes, self.lsn);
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
        {
            let start = slot.checked_mul(PAGE_SIZE).ok_or(Error::State)?;
            let end = start.checked_add(PAGE_SIZE).ok_or(Error::State)?;
            let bytes = scratch.get_mut(start..end).ok_or(Error::State)?;
            let position = page::count(bytes);
            if page::insert(bytes, position, suffix, value) {
                return Ok(());
            }
            let fresh = chunk.take(arena, 1);
            page::set_next(bytes, fresh);
            self.close_overflow(pages, scratch)?;
            self.overflow_id = fresh;
            self.overflow_pages += 1;
        }
        let bytes = scratch.get_mut(0..PAGE_SIZE).ok_or(Error::State)?;
        page::init(bytes, self.segment.kind, self.segment.skip(), self.overflow_id);
        page::set_lsn(bytes, self.lsn);
        if !page::insert(bytes, 0, suffix, value) {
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
