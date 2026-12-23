use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::error::Error;
use crate::key::{Key, Word};
use crate::merge::of_step;
use crate::run::{Run, Step};

#[derive(Clone)]
pub struct Held {
    pub run: Arc<Run>,
    pub last: u64,
}

#[derive(Clone)]
pub struct Chart {
    pub(crate) held: Vec<Held>,
    pub(crate) number: u64,
    pub(crate) hash: Word,
}

impl Chart {
    pub fn number(&self) -> u64 {
        self.number
    }

    pub fn hash(&self) -> Word {
        self.hash
    }

    pub fn runs(&self) -> usize {
        self.held.len()
    }

    pub fn oldest(&self) -> u64 {
        match self.held.first() {
            Some(held) => held.run.index.base,
            None => self.number,
        }
    }

    pub fn disk_bytes(&self) -> u64 {
        self.held.iter().filter(|held| held.run.seq().is_some()).map(|held| held.run.size).sum()
    }

    pub fn memory_bytes(&self) -> u64 {
        self.held.iter().filter(|held| held.run.seq().is_none()).map(|held| held.run.size).sum()
    }

    fn first_past(&self, number: u64) -> usize {
        let (mut low, mut high) = (0, self.held.len());
        while low < high {
            let middle = low + (high - low) / 2;
            if self.held[middle].last <= number {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }

    pub fn has(&self, number: u64) -> bool {
        if number == self.number {
            return true;
        }
        let at = self.first_past(number);
        at < self.held.len() && self.held[at].run.index.has(number)
    }

    pub fn hash_of(&self, number: u64) -> Result<Option<Word>, Error> {
        if number == self.number {
            return Ok(Some(self.hash));
        }
        let at = self.first_past(number);
        if at < self.held.len() { self.held[at].run.hash_of(number) } else { Ok(None) }
    }

    pub fn find(&self, trie: &Word, path: &Word, number: u64, scratch: &mut Vec<u8>) -> Result<Option<Vec<u8>>, Error> {
        let key = Key { trie: *trie, path: *path };
        let tag = key.tag();
        let mut at = self.first_past(number);
        while at < self.held.len() {
            let held = &self.held[at];
            if let Some(value) = held.run.find(&key, tag, number, held.last, scratch)? {
                return Ok(Some(value));
            }
            at += 1;
        }
        Ok(None)
    }

    pub fn range(&self, trie: &Word, from: &Word, to: &Word, number: u64, enough: usize) -> Result<BTreeMap<Word, Vec<u8>>, Error> {
        let (low, high) = (Key { trie: *trie, path: *from }, Key { trie: *trie, path: *to });
        let mut found = BTreeMap::new();
        for held in self.held[self.first_past(number)..].iter() {
            if found.len() >= enough {
                break;
            }
            held.run.range(&low, &high, number, held.last, enough, &mut found)?;
        }
        Ok(found)
    }
}

pub(crate) struct State {
    pub chart: Arc<Chart>,
    pub doomed: Vec<u64>,
}

pub struct Annals {
    state: Mutex<State>,
}

impl State {
    fn lose(&mut self, run: &Run) {
        if let Some(seq) = run.seq() {
            self.doomed.push(seq);
        }
    }

    fn clear(&mut self, number: u64, hash: &Word) {
        let old = Arc::clone(&self.chart);
        for held in old.held.iter() {
            self.lose(&held.run);
        }
        self.chart = Arc::new(Chart { held: Vec::new(), number, hash: *hash });
    }
}

impl Annals {
    pub(crate) fn new(chart: Chart, doomed: Vec<u64>) -> Annals {
        Annals { state: Mutex::new(State { chart: Arc::new(chart), doomed }) }
    }

    pub(crate) fn hold(&self) -> MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn chart(&self) -> Arc<Chart> {
        Arc::clone(&self.hold().chart)
    }

    pub fn follows(&self, step: &Step) -> bool {
        let state = self.hold();
        state.chart.number == step.base() && state.chart.hash == step.parent
    }

    pub fn restart(&self, number: u64, hash: &Word) {
        self.hold().clear(number, hash);
    }

    pub fn push(&self, mut step: Step) {
        let run = Arc::new(of_step(&mut step));
        let mut state = self.hold();
        if state.chart.number != step.base() || state.chart.hash != step.parent {
            state.clear(step.base(), &step.parent);
        }
        let mut chart = (*state.chart).clone();
        chart.held.push(Held { run, last: step.number });
        chart.number = step.number;
        chart.hash = step.hash;
        state.chart = Arc::new(chart);
    }

    pub fn rewind(&self, number: u64, hash: &Word) {
        let known = matches!(self.chart().hash_of(number), Ok(Some(found)) if found == *hash);
        let mut state = self.hold();
        if !known {
            state.clear(number, hash);
            return;
        }
        let mut chart = (*state.chart).clone();
        while let Some(newest) = chart.held.last_mut() {
            if newest.run.index.base < number {
                newest.last = newest.last.min(number);
                break;
            }
            if let Some(held) = chart.held.pop() {
                state.lose(&held.run);
            }
        }
        chart.number = number;
        chart.hash = *hash;
        state.chart = Arc::new(chart);
    }

    pub(crate) fn replace(&self, old: &[Arc<Run>], new: &Arc<Run>) -> bool {
        let mut state = self.hold();
        let mut chart = (*state.chart).clone();
        let Some(from) = chart.held.iter().position(|held| Arc::ptr_eq(&held.run, &old[0])) else { return false };
        let mut to = from;
        while to < chart.held.len() && to - from < old.len() && Arc::ptr_eq(&chart.held[to].run, &old[to - from]) {
            to += 1;
        }
        let last = chart.held[to - 1].last;
        let mut held = chart.held[..from].to_vec();
        held.push(Held { run: Arc::clone(new), last });
        held.extend_from_slice(&chart.held[to..]);
        for gone in chart.held[from..to].iter() {
            state.lose(&gone.run);
        }
        chart.held = held;
        state.chart = Arc::new(chart);
        true
    }

    pub(crate) fn drop_oldest(&self, old: &[Arc<Run>]) {
        let mut state = self.hold();
        let mut chart = (*state.chart).clone();
        for run in old.iter() {
            if !chart.held.first().is_some_and(|held| Arc::ptr_eq(&held.run, run)) {
                break;
            }
            chart.held.remove(0);
            state.lose(run);
        }
        state.chart = Arc::new(chart);
    }

    pub(crate) fn take_doomed(&self) -> Vec<u64> {
        std::mem::take(&mut self.hold().doomed)
    }
}
