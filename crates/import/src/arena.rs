use crate::{Error, from_coil};
use coil::PAGE_SIZE;
use coil::io::write_all;
use coil::io::locked;
use coil::map::{Live, PAGE_NUMBERS};
use pagemap::number::MOST_SLOTS;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub struct Arena {
    pages: AtomicU64,
    storages: AtomicU32,
}

impl Arena {
    pub fn new(pages: u64, storages: u32) -> Arena {
        Arena { pages: AtomicU64::new(pages.max(1)), storages: AtomicU32::new(storages.max(1)) }
    }

    fn grant(&self, pages: u64) -> u64 {
        self.pages.fetch_add(pages, Ordering::SeqCst)
    }

    pub fn storage(&self) -> u32 {
        self.storages.fetch_add(1, Ordering::SeqCst)
    }

    pub fn ends(&self) -> (u64, u32) {
        (self.pages.load(Ordering::SeqCst), self.storages.load(Ordering::SeqCst))
    }
}

pub struct Chunk {
    next: u64,
    end: u64,
    pages: u64,
}

impl Chunk {
    pub fn new(pages: u64) -> Chunk {
        Chunk { next: 0, end: 0, pages: pages.max(1) }
    }

    pub fn take(&mut self, arena: &Arena) -> Result<u32, Error> {
        if self.next == self.end {
            self.next = arena.grant(self.pages);
            self.end = self.next + self.pages;
        }
        self.next += 1;
        u32::try_from(self.next - 1).ok().ok_or(Error::Coil(coil::Error::Full))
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

    pub fn write(&self, numbers: &[u32], bytes: &[u8]) -> Result<(), Error> {
        let count = numbers.len() as u64;
        let slot = self.slots.fetch_add(count, Ordering::SeqCst);
        if slot + count > MOST_SLOTS {
            return Err(Error::Coil(coil::Error::TooLarge));
        }
        from_coil(write_all(self.fd, bytes.get(..numbers.len() * PAGE_SIZE).ok_or(Error::State)?, slot * PAGE_SIZE as u64))?;
        let laid = (slot..).zip(numbers);
        laid.clone().for_each(|(slot, page)| self.live.store(*page as u64, slot as u32));
        if self.keep {
            let mut runs = locked(self.runs.lock());
            for (slot, page) in laid {
                let first = *page as u64;
                match runs.last_mut() {
                    Some(last) if last.first + last.count == first && last.slot + last.count == slot => last.count += 1,
                    _ => runs.push(Run { first, slot, count: 1 }),
                }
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

    pub fn slots(&self) -> u64 {
        self.slots.load(Ordering::SeqCst)
    }

    pub fn live(&self) -> &Live {
        &self.live
    }
}
