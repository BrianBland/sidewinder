use std::cmp::Ordering;
use std::sync::Arc;

use ledger::bytes::word32;
use ledger::file::File;

use crate::chunk::{Spot, Walk};
use crate::error::Error;
use crate::key::Key;
use crate::press::{Free, Gate, Press, NEAR};
use crate::run::{seed_of, Place, Run, Step, HASHES};

pub struct Part {
    pub run: Arc<Run>,
    pub last: u64,
}

struct Reel<'a> {
    part: &'a Part,
    bytes: Vec<u8>,
    next: usize,
    walk: Walk,
    spot: Option<Spot>,
}

impl Reel<'_> {
    fn turn(&mut self) -> Result<(), Error> {
        loop {
            match self.walk.next(self.bytes.as_slice()) {
                Ok(Some(spot)) => {
                    if self.part.run.index.base + spot.block <= self.part.last {
                        self.spot = Some(spot);
                        return Ok(());
                    }
                }
                Ok(None) => {
                    if self.next == self.part.run.index.fences.len() {
                        self.spot = None;
                        return Ok(());
                    }
                    let mut scratch = std::mem::take(&mut self.bytes);
                    let held = self.part.run.chunk(self.next, &mut scratch)?.to_vec();
                    self.bytes = held;
                    self.next += 1;
                    self.walk = Walk::new();
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn key(&self) -> &Key {
        match &self.spot {
            Some(spot) => &spot.key,
            None => panic!("a finished reel"),
        }
    }
}

fn before(reels: &[Reel], left: usize, right: usize) -> bool {
    match reels[left].key().order(reels[right].key()) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => left < right,
    }
}

fn sink(heap: &mut Vec<usize>, reels: &[Reel], from: usize) {
    let mut at = from;
    loop {
        let mut least = at;
        let mut child = 2 * at + 1;
        while child <= 2 * at + 2 && child < heap.len() {
            if before(reels, heap[child], heap[least]) {
                least = child;
            }
            child += 1;
        }
        if least == at {
            return;
        }
        heap.swap(at, least);
        at = least;
    }
}

fn press_parts<G: Gate>(parts: &[Part], press: &mut Press<G>) -> Result<(), Error> {
    let mut reels: Vec<Reel> = Vec::with_capacity(parts.len());
    let mut heap: Vec<usize> = Vec::with_capacity(parts.len());
    for part in parts.iter() {
        let mut reel = Reel { part, bytes: Vec::new(), next: 0, walk: Walk::new(), spot: None };
        reel.turn()?;
        if reel.spot.is_some() {
            heap.push(reels.len());
        }
        reels.push(reel);
    }
    let mut from = heap.len() / 2;
    while from > 0 {
        from -= 1;
        sink(&mut heap, reels.as_slice(), from);
    }
    while !heap.is_empty() {
        let first = heap[0];
        if let Some(spot) = reels[first].spot {
            let reel = &reels[first];
            press.put(&spot.key, reel.part.run.index.base + spot.block, &reel.bytes[spot.from..spot.to])?;
        }
        reels[first].turn()?;
        if reels[first].spot.is_none() {
            heap.swap_remove(0);
        }
        sink(&mut heap, reels.as_slice(), 0);
    }
    let mut scratch = Vec::new();
    for part in parts.iter() {
        let index = &part.run.index;
        let mut number = index.base;
        let mut gap = 0;
        let mut row = 0;
        while number < part.last {
            let hashes = part.run.hashes(row, &mut scratch)?;
            let mut at = 0;
            while at < hashes.len() && number < part.last {
                number += 1;
                if gap < index.gaps.len() && index.gaps[gap].0 == number {
                    number = index.gaps[gap].1;
                    gap += 1;
                }
                press.step(number, &word32(&hashes[at..at + 32]));
                at += 32;
            }
            if hashes.len() < HASHES as usize * 32 && number < part.last {
                return Err(Error::Damaged);
            }
            row += 1;
        }
    }
    Ok(())
}

pub fn in_memory(parts: &[Part]) -> Result<Run, Error> {
    let index = &parts[0].run.index;
    let mut press = Press::new(&Free, None, 0, 0, 0, NEAR, index.base, index.parent);
    press_parts(parts, &mut press)?;
    let done = press.finish()?;
    Ok(Run::new(Place::Memory(done.image), done.index, done.size, 0))
}

pub fn on_disk<G: Gate>(parts: &[Part], file: File, chain: u64, seq: u64, chunk: usize, gate: &G) -> Result<Run, Error> {
    let index = &parts[0].run.index;
    let seed = seed_of(chain, seq);
    let mut press = Press::new(gate, Some(&file), chain, seq, seed, chunk, index.base, index.parent);
    press_parts(parts, &mut press)?;
    let done = press.finish()?;
    Ok(Run::new(Place::Disk(file, seq), done.index, done.size, seed))
}

pub fn of_step(step: &mut Step) -> Run {
    let ordered = step.list.windows(2).all(|pair| pair[0].0.order(&pair[1].0) == Ordering::Less);
    if !ordered {
        step.list.sort_by(|left, right| left.0.order(&right.0));
        step.list.dedup_by(|later, earlier| later.0 == earlier.0);
    }
    let mut press = Press::new(&Free, None, 0, 0, 0, NEAR, step.base(), step.parent);
    for (key, at, len) in step.list.iter() {
        let from = *at as usize;
        let _ = press.put(key, step.number, &step.values[from..from + *len as usize]);
    }
    press.step(step.number, &step.hash);
    match press.finish() {
        Ok(done) => Run::new(Place::Memory(done.image), done.index, done.size, 0),
        Err(_) => panic!("a run in memory cannot fail"),
    }
}

pub fn image(mut step: Step) -> (Vec<u8>, Vec<u8>) {
    let run = of_step(&mut step);
    let mut index = Vec::new();
    run.index.write(&mut index);
    if run.index.fences.is_empty() {
        return (Vec::new(), index);
    }
    let mut scratch = Vec::new();
    let chunk = run.chunk(0, &mut scratch).map_or(Vec::new(), |chunk| chunk.to_vec());
    (chunk, index)
}
