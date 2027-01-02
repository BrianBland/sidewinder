use std::collections::VecDeque;

use sysraw::{HugeArena, PageBacking};
use uring::{Ring, Sqe};

use crate::codec::PAGE_SIZE;
use crate::io::{CORRUPT_PAGE, Error, io, read_full};
use crate::page::{self, Entries, Entry};
use crate::roster::Place;
use crate::view::{StoreRead, kind_of};

const MOST_TOGETHER: usize = 64;
const FEWEST_FRAMES: usize = 8 * MOST_TOGETHER;
const HOLE: u64 = PAGE_SIZE as u64;
const READS: u32 = 128;
const DAMAGED: Error = Error::Corrupt(CORRUPT_PAGE);

pub struct Bulk {
    ring: Ring,
    room: HugeArena,
    frames: usize,
    flying: u32,
}

#[derive(Clone, Copy)]
struct Run {
    fd: i32,
    offset: u64,
    frame: usize,
    pages: usize,
    landed: bool,
}

impl Run {
    fn end(&self) -> u64 {
        self.offset + (self.pages * PAGE_SIZE) as u64
    }
}

#[derive(Clone, Copy)]
enum Held {
    Pool,
    Frame { at: usize, run: u64 },
}

pub struct Stream<'b, 'r> {
    bulk: &'b mut Bulk,
    reads: StoreRead<'r>,
    wanted: VecDeque<Box<dyn Iterator<Item = Place<'r>> + 'r>>,
    asked: VecDeque<(u64, Held)>,
    newest: Option<u64>,
    last: Option<(u64, Held)>,
    runs: VecDeque<Run>,
    first: u64,
    sent: u64,
    next: usize,
    free: usize,
    alone: u64,
}

impl Bulk {
    pub fn new(frames: usize) -> Result<Bulk, Error> {
        let frames = frames.max(FEWEST_FRAMES);
        Ok(Bulk { ring: io(Ring::new(READS))?, room: io(HugeArena::starting_at((frames + 1) * PAGE_SIZE, PageBacking::Transparent))?, frames, flying: 0 })
    }

    pub fn stream<'b, 'r>(&'b mut self, reads: &StoreRead<'r>) -> Stream<'b, 'r> {
        let free = self.frames;
        Stream { bulk: self, reads: *reads, wanted: VecDeque::new(), asked: VecDeque::new(), newest: None, last: None, runs: VecDeque::new(), first: 0, sent: 0, next: 0, free, alone: 0 }
    }

    fn frame(&self, frame: usize) -> Result<&[u8], Error> {
        unsafe { self.room.as_slice() }.get(frame * PAGE_SIZE..(frame + 1) * PAGE_SIZE).ok_or(DAMAGED)
    }

    fn frames(&mut self, frame: usize, pages: usize) -> Result<&mut [u8], Error> {
        unsafe { self.room.as_mut_slice() }.get_mut(frame * PAGE_SIZE..(frame + pages) * PAGE_SIZE).ok_or(DAMAGED)
    }

    fn fill(&mut self, fd: i32, offset: u64, frame: usize, pages: usize) -> Result<(), Error> {
        if read_full(fd, self.frames(frame, pages)?, offset)? == pages * PAGE_SIZE { Ok(()) } else { Err(DAMAGED) }
    }
}

impl Drop for Stream<'_, '_> {
    fn drop(&mut self) {
        while self.bulk.flying > 0 && self.bulk.ring.submit_and_wait(1).is_ok() {
            while self.bulk.ring.pop().is_some() {
                self.bulk.flying -= 1;
            }
        }
        assert!(self.bulk.flying == 0, "reads are still writing into the buffers");
    }
}

impl<'r> Stream<'_, 'r> {
    pub fn reads(&self) -> StoreRead<'r> {
        self.reads
    }

    pub fn expect(&mut self, storage: u32, start: &[u8; 32], end: Option<&[u8; 32]>) -> Result<(), Error> {
        self.wanted.push_back(Box::new(self.reads.places(storage, start, end)));
        self.ask_ahead()
    }

    pub fn read_alone(&self) -> u64 {
        self.alone
    }

    pub fn is_hungry(&self) -> bool {
        self.wanted.is_empty() && self.room() >= MOST_TOGETHER
    }

    fn room(&self) -> usize {
        self.free.saturating_sub(MOST_TOGETHER) / 2
    }

    fn ask_ahead(&mut self) -> Result<(), Error> {
        if self.room() < MOST_TOGETHER || self.wanted.is_empty() {
            return Ok(());
        }
        while let (true, Some(range)) = (self.room() > 0, self.wanted.front_mut()) {
            match range.next() {
                Some(place) => self.ask(place.page())?,
                None => drop(self.wanted.pop_front()),
            }
        }
        self.send()
    }

    fn ask(&mut self, page: u64) -> Result<(), Error> {
        if self.newest.replace(page) == Some(page) {
            return Ok(());
        }
        if self.reads.holds(page) {
            self.asked.push_back((page, Held::Pool));
            return Ok(());
        }
        let (fd, offset) = self.reads.place(page).ok_or(DAMAGED)?;
        let open = self.first + self.runs.len() as u64;
        let joined = self.runs.back_mut().filter(|run| open > self.sent && run.fd == fd && (run.end()..=run.end() + HOLE).contains(&offset));
        let more = joined.as_ref().map_or(1, |run| ((offset - run.end()) / HOLE) as usize + 1);
        let whole = self.next + more <= self.bulk.frames;
        let pages = if let Some(run) = joined.filter(|run| whole && run.pages + more <= MOST_TOGETHER) {
            run.pages += more;
            more
        } else {
            self.send()?;
            self.next = if self.next == self.bulk.frames { 0 } else { self.next };
            self.runs.push_back(Run { fd, offset, frame: self.next, pages: 1, landed: false });
            1
        };
        (self.next, self.free) = (self.next + pages, self.free.checked_sub(pages).ok_or(Error::PoolFull)?);
        let run = self.first + self.runs.len() as u64 - 1;
        self.asked.push_back((page, Held::Frame { at: self.next - 1, run }));
        Ok(())
    }

    fn send(&mut self) -> Result<(), Error> {
        while let Some(&run) = self.runs.get((self.sent - self.first) as usize) {
            while self.bulk.flying == READS {
                self.collect(1)?;
            }
            let into = self.bulk.frames(run.frame, run.pages)?.as_mut_ptr();
            if !unsafe { self.bulk.ring.push(&Sqe::read(run.fd, into, (run.pages * PAGE_SIZE) as u32, run.offset, self.sent)) } {
                return Err(Error::PoolFull);
            }
            self.sent += 1;
            self.bulk.flying += 1;
        }
        self.collect(0)
    }

    fn collect(&mut self, wait_for: u32) -> Result<(), Error> {
        io(self.bulk.ring.submit_and_wait(wait_for))?;
        while let Some(done) = self.bulk.ring.pop() {
            self.bulk.flying -= 1;
            let run = self.runs.get_mut(done.user_data.wrapping_sub(self.first) as usize).ok_or(DAMAGED)?;
            run.landed = true;
            if usize::try_from(done.result) != Ok(run.pages * PAGE_SIZE) {
                self.bulk.fill(run.fd, run.offset, run.frame, run.pages)?;
            }
        }
        Ok(())
    }

    fn land(&mut self, number: u64) -> Result<(), Error> {
        while number >= self.first && !self.runs.get((number - self.first) as usize).ok_or(DAMAGED)?.landed {
            self.collect(1)?;
        }
        Ok(())
    }

    fn held(&self, page: u64, held: Held) -> Result<&[u8], Error> {
        match held {
            Held::Pool => self.reads.page(page).ok_or(DAMAGED),
            Held::Frame { at, .. } => self.bulk.frame(at),
        }
    }

    fn fetch_alone(&mut self, page: u64) -> Result<&[u8], Error> {
        self.alone += 1;
        let held = if self.reads.holds(page) {
            Held::Pool
        } else {
            let (fd, offset) = self.reads.place(page).ok_or(DAMAGED)?;
            self.bulk.fill(fd, offset, self.bulk.frames, 1)?;
            Held::Frame { at: self.bulk.frames, run: 0 }
        };
        self.sound(page, held)
    }

    fn sound(&self, page: u64, held: Held) -> Result<&[u8], Error> {
        let bytes = self.held(page, held)?;
        let whole = match held {
            Held::Pool => true,
            Held::Frame { .. } => page::verify(bytes, page),
        };
        if whole { Ok(bytes) } else { Err(DAMAGED) }
    }

    fn page(&mut self, page: u64) -> Result<&[u8], Error> {
        if let Some((_, held)) = self.last.filter(|(last, _)| *last == page) {
            return self.held(page, held);
        }
        self.ask_ahead()?;
        let Some((_, held)) = self.asked.pop_front_if(|(asked, _)| *asked == page) else { return self.fetch_alone(page) };
        if let Held::Frame { run, .. } = held {
            self.land(run)?;
            while self.first < run {
                self.free += self.runs.pop_front().ok_or(DAMAGED)?.pages;
                self.first += 1;
            }
        }
        self.last = Some((page, held));
        self.sound(page, held)
    }

    pub fn count(&mut self, storage: u32, start: &[u8; 32], end: Option<&[u8; 32]>) -> Result<u64, Error> {
        let (mut entries, mut at) = (0u64, 0);
        for place in self.reads.places(storage, start, end) {
            self.ask_ahead()?;
            let known = self.last.into_iter().chain(self.asked.get(at).copied()).find(|(page, _)| *page == place.page());
            let Some((page, held)) = known else {
                entries += page::count(self.fetch_alone(place.page())?) as u64;
                continue;
            };
            at += self.asked.get(at).is_some_and(|(asked, _)| *asked == page) as usize;
            if let Held::Frame { run, .. } = held {
                self.land(run)?;
            }
            entries += page::count(self.held(page, held)?) as u64;
        }
        Ok(entries)
    }

    pub fn scan<E: From<Error>>(&mut self, storage: u32, start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: impl FnMut(&[u8; 32], &Entry<'_>) -> Result<(), E>) -> Result<(), E> {
        for place in self.reads.places(storage, start, end) {
            let bytes = self.page(place.page())?;
            if page::kind(bytes) != kind_of(storage) {
                return Err(E::from(DAMAGED));
            }
            for entry in Entries::of(bytes, place.lower()) {
                let (key, entry) = entry.ok_or(DAMAGED)?;
                let asked = key >= *start && end.is_none_or(|end| key < *end);
                asked.then(|| visit(&key, &entry)).transpose()?;
            }
        }
        Ok(())
    }
}
