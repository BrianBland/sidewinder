use std::sync::Arc;

use ledger::file::{named, open, sync_directory};
use sys::numbers::{AT_FDCWD, O_CREAT, O_EXCL, O_RDWR};

use crate::chart::{Annals, Chart, Held};
use crate::error::Error;
use crate::merge::{in_memory, on_disk, Part};
use crate::press::Gate;
use crate::run::{Run, SUFFIX};

const FILES: u64 = 32;
const LEAST_FILE: u64 = 16_777_216;
const MOST_FILE: u64 = 2_147_483_648;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub budget: u64,
    pub memory: u64,
    pub flush_bytes: u64,
    pub flush_steps: u64,
    pub file: u64,
    pub fan: usize,
    pub chunk: usize,
}

impl Limits {
    pub fn of(budget: u64) -> Limits {
        Limits { budget, memory: 134_217_728, flush_bytes: 4_194_304, flush_steps: 512, file: (budget / FILES).clamp(LEAST_FILE, MOST_FILE), fan: 8, chunk: crate::press::FAR }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    Budget,
    Memory,
    Damage(Option<u64>),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Did {
    Nothing,
    Work,
    Shortened(Why, u64),
}

pub struct Writer {
    pub(crate) annals: Arc<Annals>,
    pub(crate) prefix: Vec<u8>,
    pub(crate) chain: u64,
    pub(crate) limits: Limits,
    pub(crate) next: u64,
}

pub(crate) fn remove(prefix: &[u8], seq: u64) {
    let _ = sys::file::unlinkat(AT_FDCWD, named(prefix, seq, SUFFIX).as_slice(), 0);
}

fn parts(held: &[Held]) -> Vec<Part> {
    held.iter().map(|held| Part { run: Arc::clone(&held.run), last: held.last }).collect()
}

fn runs(held: &[Held]) -> Vec<Arc<Run>> {
    held.iter().map(|held| Arc::clone(&held.run)).collect()
}

fn files_of(chart: &Chart) -> usize {
    chart.held.iter().take_while(|held| held.run.seq().is_some()).count()
}

impl Writer {
    pub fn set_budget(&mut self, budget: u64) {
        self.limits.budget = budget;
    }

    fn level(&self, size: u64) -> u32 {
        let mut edge = self.limits.flush_bytes.saturating_mul(4);
        let mut level = 0;
        while size >= edge {
            edge = edge.saturating_mul(self.limits.fan as u64);
            level += 1;
        }
        level
    }

    fn small_files(&self, files: &[Held]) -> Option<(usize, usize)> {
        let whole = self.limits.file / 2;
        let most = files.iter().map(|held| self.level(held.run.size)).max()?;
        for level in 0..most + 1 {
            let mut end = files.len();
            while end > 0 {
                let mut from = end;
                while from > 0 && files[from - 1].run.size < whole && self.level(files[from - 1].run.size) <= level {
                    from -= 1;
                }
                let reach = from;
                let mut size: u64 = files[from..end].iter().map(|held| held.run.size).sum();
                while from < end && files[from].run.size > size / 2 {
                    size -= files[from].run.size;
                    from += 1;
                }
                let (mut to, mut size) = (from, 0);
                while to < end && size + files[to].run.size <= self.limits.file {
                    size += files[to].run.size;
                    to += 1;
                }
                if to - from >= self.limits.fan || (to < end && to - from >= 2) {
                    return Some((from, to));
                }
                end = if reach == end { end - 1 } else { reach };
            }
        }
        None
    }

    fn small_memory(&self, young: &[Held]) -> Option<usize> {
        let mut from = young.len().checked_sub(1)?;
        let mut size = young[from].run.size;
        let mut found = None;
        while from > 0 && young[from - 1].run.size <= size * 2 {
            from -= 1;
            size += young[from].run.size;
            found = Some(from);
        }
        found
    }

    fn write<G: Gate>(&mut self, held: &[Held], gate: &G) -> Result<(), Error> {
        let seq = self.next;
        self.next += 1;
        let path = named(self.prefix.as_slice(), seq, SUFFIX);
        let file = open(path.as_slice(), O_RDWR | O_CREAT | O_EXCL)?;
        let written = match on_disk(parts(held).as_slice(), file, self.chain, seq, self.limits.chunk, gate) {
            Ok(run) => sync_directory(self.prefix.as_slice()).map_err(Error::from).map(|_| run),
            Err(error) => Err(error),
        };
        match written {
            Ok(run) => {
                if !self.annals.replace(runs(held).as_slice(), &Arc::new(run)) {
                    remove(self.prefix.as_slice(), seq);
                }
                Ok(())
            }
            Err(error) => {
                remove(self.prefix.as_slice(), seq);
                Err(error)
            }
        }
    }

    fn sweep(&self) {
        for seq in self.annals.take_doomed() {
            remove(self.prefix.as_slice(), seq);
        }
    }

    fn shorten(&self, chart: &Chart, count: usize, why: Why) -> Did {
        self.annals.drop_oldest(runs(&chart.held[..count]).as_slice());
        Did::Shortened(why, chart.held[count - 1].last)
    }

    fn overdue(&self, chart: &Chart) -> Option<Did> {
        if let Some(at) = chart.held.iter().rposition(|held| held.run.is_broken()) {
            return Some(self.shorten(chart, at + 1, Why::Damage(chart.held[at].run.seq())));
        }
        let files = files_of(chart);
        let (mut size, mut count) = (chart.memory_bytes(), files);
        while count < chart.held.len() && size > self.limits.memory {
            size -= chart.held[count].run.size;
            count += 1;
        }
        if count > files {
            return Some(self.shorten(chart, count, Why::Memory));
        }
        let (mut size, mut count) = (chart.disk_bytes(), 0);
        while count < files && size > self.limits.budget {
            size -= chart.held[count].run.size;
            count += 1;
        }
        if count > 0 { Some(self.shorten(chart, count, Why::Budget)) } else { None }
    }

    pub fn turn<G: Gate>(&mut self, disk: bool, gate: &G) -> Result<Did, Error> {
        self.sweep();
        let chart = self.annals.chart();
        if let Some(did) = self.overdue(&chart) {
            return Ok(did);
        }
        let files = files_of(&chart);
        let young = &chart.held[files..];
        let steps: u64 = young.iter().map(|held| held.run.index.steps).sum();
        if disk && (chart.memory_bytes() >= self.limits.flush_bytes || steps >= self.limits.flush_steps) {
            self.write(young, gate)?;
            return Ok(Did::Work);
        }
        if let Some(from) = self.small_memory(young) {
            let run = in_memory(parts(&young[from..]).as_slice())?;
            self.annals.replace(runs(&young[from..]).as_slice(), &Arc::new(run));
            return Ok(Did::Work);
        }
        if disk {
            if let Some((from, to)) = self.small_files(&chart.held[..files]) {
                self.write(&chart.held[from..to], gate)?;
                return Ok(Did::Work);
            }
        }
        Ok(Did::Nothing)
    }

    pub fn finish<G: Gate>(&mut self, gate: &G) -> Result<(), Error> {
        self.sweep();
        let chart = self.annals.chart();
        let files = files_of(&chart);
        if files < chart.held.len() {
            self.write(&chart.held[files..], gate)?;
        }
        self.sweep();
        Ok(())
    }
}
