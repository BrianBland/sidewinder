use crate::{Error, from_coil};
use coil::PAGE_SIZE;
use coil::io::{read_full, write_all};
use coil::io::locked;
use coil::map::{Live, PAGE_NUMBERS};
use pagemap::number::MOST_SLOTS;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct Arena {
    next: AtomicU64,
}

impl Arena {
    pub fn new(first_page: u64) -> Arena {
        Arena { next: AtomicU64::new(first_page) }
    }

    pub fn start(&self, first_page: u64) {
        self.next.store(first_page, Ordering::SeqCst);
    }

    pub fn grant(&self, pages: u64) -> u64 {
        self.next.fetch_add(pages, Ordering::SeqCst)
    }

    pub fn end(&self) -> u64 {
        self.next.load(Ordering::SeqCst)
    }
}

pub struct Chunk {
    next: u64,
    end: u64,
    chunk_pages: u64,
    pub spare: Vec<(u64, u64)>,
}

impl Chunk {
    pub fn new(chunk_pages: u64) -> Chunk {
        Chunk { next: 0, end: 0, chunk_pages: if chunk_pages == 0 { 1 } else { chunk_pages }, spare: Vec::new() }
    }

    pub fn take(&mut self, arena: &Arena, pages: u64) -> u64 {
        if self.end - self.next >= pages {
            let base = self.next;
            self.next += pages;
            return base;
        }
        if pages > self.chunk_pages / 4 {
            return arena.grant(pages);
        }
        self.close();
        let base = arena.grant(self.chunk_pages);
        self.next = base + pages;
        self.end = base + self.chunk_pages;
        base
    }

    pub fn close(&mut self) {
        if self.end > self.next {
            self.spare.push((self.next, self.end - self.next));
        }
        self.next = 0;
        self.end = 0;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Run {
    pub first: u64,
    pub slot: u64,
    pub count: u64,
}

pub struct Pages {
    pub fd: i32,
    live: Live,
    slots: AtomicU64,
    keep: bool,
    runs: Mutex<Vec<Run>>,
}

impl Pages {
    pub fn new(fd: i32) -> Result<Pages, Error> {
        Ok(Pages { fd, live: from_coil(Live::new())?, slots: AtomicU64::new(1), keep: false, runs: Mutex::new(Vec::new()) })
    }

    pub fn keep_runs(&mut self) {
        self.keep = true;
    }

    pub fn write(&self, first: u64, bytes: &[u8]) -> Result<(), Error> {
        let count = (bytes.len() / PAGE_SIZE) as u64;
        let slot = self.slots.fetch_add(count, Ordering::SeqCst);
        if first + count > PAGE_NUMBERS || slot + count > MOST_SLOTS {
            return Err(Error::Coil(coil::Error::TooLarge));
        }
        from_coil(write_all(self.fd, bytes, slot * PAGE_SIZE as u64))?;
        let mut step = 0u64;
        while step < count {
            self.live.store(first + step, (slot + step) as u32);
            step += 1;
        }
        if self.keep && count > 0 {
            let mut runs = locked(self.runs.lock());
            let joined = match runs.last_mut() {
                Some(last) => {
                    if last.first + last.count == first && last.slot + last.count == slot {
                        last.count += count;
                        true
                    } else {
                        false
                    }
                }
                None => false,
            };
            if !joined {
                runs.push(Run { first, slot, count });
            }
        }
        Ok(())
    }

    pub fn take_runs(&self) -> Vec<Run> {
        std::mem::take(&mut *locked(self.runs.lock()))
    }

    pub fn lay(&self, run: &Run) -> Result<(), Error> {
        if run.slot == 0 || run.first.saturating_add(run.count) > PAGE_NUMBERS || run.slot.saturating_add(run.count) > MOST_SLOTS {
            return Err(Error::Manifest);
        }
        let mut step = 0u64;
        while step < run.count {
            if (self.live.load(run.first + step) as u64) < run.slot + step {
                self.live.store(run.first + step, (run.slot + step) as u32);
            }
            step += 1;
        }
        self.slots.fetch_max(run.slot + run.count, Ordering::SeqCst);
        Ok(())
    }

    pub fn read(&self, page: u64, buffer: &mut [u8]) -> Result<bool, Error> {
        let slot = self.live.load(page) as u64;
        if slot == 0 || slot >= MOST_SLOTS || buffer.len() != PAGE_SIZE {
            return Ok(false);
        }
        Ok(from_coil(read_full(self.fd, buffer, slot * PAGE_SIZE as u64))? == PAGE_SIZE)
    }

    pub fn slots(&self) -> u64 {
        self.slots.load(Ordering::SeqCst)
    }

    pub fn live(&self) -> &Live {
        &self.live
    }
}
