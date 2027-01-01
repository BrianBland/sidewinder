use std::sync::Arc;

use crate::dense::{self, Head, HEAD};
use crate::error::{Error, Flaw};
use crate::file::{remove, sync_directory, File};
use crate::lock::Lock;
use crate::log::{Body, Limits, Log, Part, Row, State};
use crate::press::Presser;
use crate::scan::{inspect, Found};

const CHUNK: usize = 1_048_576;
const MOST_UNPRESSED: usize = 3;

pub trait Gate {
    fn goes_on(&self) -> bool {
        true
    }
    fn wait(&self);
    fn written(&self, fd: i32, offset: u64, len: u64);
}

pub struct Settings {
    pub prefix: Vec<u8>,
    pub chain: u64,
    pub limits: Limits,
}

pub struct Opened<R: Row> {
    pub log: Arc<Log<R>>,
    pub writer: Writer<R>,
    pub refused: Vec<(u64, Flaw)>,
    pub torn: Vec<u64>,
    pub scanned: Vec<u64>,
}

pub struct Writer<R: Row> {
    presser: Presser<R>,
    log: Arc<Log<R>>,
    budget: u64,
    pub(crate) file: Option<(u64, File)>,
}

struct Chunk {
    seq: u64,
    at: u64,
    bytes: Vec<u8>,
}

fn erase<R: Row>(prefix: &[u8], seq: u64) {
    remove(prefix, seq, R::LOOSE);
    remove(prefix, seq, R::DENSE);
}

fn find<R: Row>(prefix: &[u8], chain: u64, seq: u64) -> Option<Found<R>> {
    let dense = File::to_read(prefix, seq, R::DENSE).ok().map(|file| (dense::load::<R>(&file, chain, seq), file));
    let loose = File::to_read(prefix, seq, R::LOOSE);
    match (dense, loose) {
        (Some((Ok(dense), file)), loose) => {
            if loose.is_ok() && file.sync().and_then(|()| sync_directory(prefix)).is_ok() {
                remove(prefix, seq, R::LOOSE);
            }
            Some(Found::Dense(dense))
        }
        (Some((Err(_), _)), Ok(file)) => {
            remove(prefix, seq, R::DENSE);
            Some(inspect(&file, chain, seq))
        }
        (None, Ok(file)) => Some(inspect(&file, chain, seq)),
        (Some((Err(flaw), _)), Err(_)) => Some(Found::Refused(flaw)),
        (None, Err(Error::Io(errno))) => Some(Found::Refused(Flaw::Io(errno))),
        (None, Err(Error::Gone | Error::Damaged)) => None,
    }
}

pub fn open<R: Row>(settings: Settings, present: &[u64]) -> Opened<R> {
    let Settings { prefix, chain, limits } = settings;
    let mut order = present.to_vec();
    order.sort_unstable();
    order.dedup();
    let mut state: State<R> = State { parts: Vec::new(), cuts: 0, presses: 0, doomed: Vec::new(), pressing: false };
    let (mut refused, mut torn_ones, mut scanned) = (Vec::new(), Vec::new(), Vec::new());
    for seq in order.iter() {
        let Some(found) = find::<R>(prefix.as_slice(), chain, *seq) else { continue };
        let part = match found {
            Found::Stub => {
                state.doomed.push(*seq);
                continue;
            }
            Found::Refused(flaw) => {
                refused.push((*seq, flaw));
                continue;
            }
            Found::Dense(dense) => Part { seq: *seq, first: dense.first, end: dense.first.saturating_add(dense.rows), body: Body::Dense(Arc::new(dense)) },
            Found::Open { part, torn } => {
                scanned.push(*seq);
                if torn {
                    torn_ones.push(*seq);
                }
                part
            }
        };
        state.cut_to(part.lowest());
        state.parts.push(part);
    }
    let newest = order.last().copied().unwrap_or(0);
    if !state.parts.last().is_some_and(|part| part.seq == newest && matches!(part.body, Body::Open(_))) {
        state.parts.push(Part::open(newest.saturating_add(1)));
    }
    state.settle();
    let log = Arc::new(Log { prefix, chain, limits, state: Lock::new(state), pressing: Lock::new(()) });
    let writer = Writer { log: Arc::clone(&log), presser: Presser::new(Arc::clone(&log)), budget: limits.budget, file: None };
    writer.trim();
    Opened { log, writer, refused, torn: torn_ones, scanned }
}

impl<R: Row> Writer<R> {
    pub fn set_budget(&mut self, budget: u64) {
        self.budget = budget;
        self.trim();
    }

    fn oldest_too_many(&self) -> Option<u64> {
        let mut state = self.log.hold();
        if state.parts.len() > 1 && state.size() > self.budget { Some(state.parts.remove(0).seq) } else { None }
    }

    fn trim(&self) {
        while let Some(seq) = self.oldest_too_many() {
            erase::<R>(self.log.prefix.as_slice(), seq);
        }
    }

    fn sweep(&self) {
        let doomed = std::mem::take(&mut self.log.hold().doomed);
        for seq in doomed {
            erase::<R>(self.log.prefix.as_slice(), seq);
        }
    }

    fn next(&self) -> Option<Chunk> {
        let state = self.log.hold();
        let part = state.parts.iter().find(|part| !part.is_flushed())?;
        match &part.body {
            Body::Open(open) => Some(Chunk { seq: part.seq, at: open.flushed, bytes: open.pending.get(..CHUNK).unwrap_or(open.pending.as_slice()).to_vec() }),
            Body::Dense(_) => None,
        }
    }

    fn create(&self, seq: u64) -> Result<File, Error> {
        let prefix = self.log.prefix.as_slice();
        erase::<R>(prefix, seq);
        let file = File::create(prefix, seq, R::LOOSE)?;
        file.write_all(Head::LOOSE.write(self.log.chain, seq).as_slice(), 0)?;
        file.sync()?;
        sync_directory(prefix)?;
        Ok(file)
    }

    fn file(&mut self, seq: u64) -> Result<&File, Error> {
        if self.file.as_ref().is_none_or(|(held, _)| *held != seq) {
            let file = if self.with_open(seq, |part| matches!(&part.body, Body::Open(open) if open.flushed > HEAD as u64)) == Some(true) {
                File::to_write(self.log.prefix.as_slice(), seq, R::LOOSE)?
            } else {
                self.create(seq)?
            };
            self.file = Some((seq, file));
        }
        match &self.file {
            Some((_, file)) => Ok(file),
            None => Err(Error::Gone),
        }
    }

    fn with_open<T, F: FnOnce(&mut Part<R>) -> T>(&self, seq: u64, change: F) -> Option<T> {
        let mut state = self.log.hold();
        state.parts.iter_mut().find(|part| part.seq == seq).map(change)
    }

    fn write<G: Gate>(&mut self, seq: u64, at: u64, bytes: &[u8], gate: &G) -> Result<(), Error> {
        gate.wait();
        let file = self.file(seq)?;
        file.write_all(bytes, at)?;
        gate.written(file.fd(), at, bytes.len() as u64);
        self.with_open(seq, |part| {
            if let Body::Open(open) = &mut part.body {
                open.pending.drain(..bytes.len().min(open.pending.len()));
                open.flushed = at.saturating_add(bytes.len() as u64);
            }
        });
        Ok(())
    }

    fn is_left_to_press(&self) -> bool {
        let state = self.log.hold();
        !state.pressing && state.due(self.log.limits.loose).count() > MOST_UNPRESSED
    }

    pub fn flush<G: Gate>(&mut self, gate: &G) -> Result<(), Error> {
        self.trim();
        while let Some(Chunk { seq, at, bytes }) = self.next() {
            self.write(seq, at, bytes.as_slice(), gate)?;
        }
        self.sweep();
        while self.is_left_to_press() && self.presser.press(gate)? {}
        self.trim();
        Ok(())
    }
}
