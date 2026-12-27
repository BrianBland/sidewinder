use std::collections::VecDeque;
use std::sync::Arc;

use evm::B256;
use keyed::lawful::HashMap;

use crate::sidecar::Sidecar;
use crate::vetted::Vetted;

const LONGEST_LIMBO: u64 = 96;

#[derive(Clone, Debug)]
pub struct Found {
    pub sidecar: Arc<Sidecar>,
    pub index: usize,
}

struct Place {
    tx: B256,
    found: Found,
}

pub(crate) struct Shelf {
    blobs: HashMap<B256, Vec<Place>>,
    limbo: VecDeque<(u64, B256)>,
    resting: HashMap<B256, (u64, Arc<Vetted>)>,
}

impl Shelf {
    pub fn new() -> Shelf {
        Shelf { blobs: HashMap::default(), limbo: VecDeque::new(), resting: HashMap::default() }
    }

    pub fn add(&mut self, tx: &Vetted) {
        let Some(sidecar) = tx.sidecar.as_ref() else { return };
        for (index, hash) in sidecar.hashes.iter().enumerate() {
            let places = self.blobs.entry(*hash).or_insert_with(Vec::new);
            if !places.iter().any(|place| place.tx == tx.hash && place.found.index == index) {
                places.push(Place { tx: tx.hash, found: Found { sidecar: sidecar.clone(), index } });
            }
        }
    }

    pub fn remove(&mut self, tx: &Vetted) {
        let Some(sidecar) = tx.sidecar.as_ref() else { return };
        for hash in sidecar.hashes.iter() {
            if let Some(places) = self.blobs.get_mut(hash) {
                places.retain(|place| place.tx != tx.hash);
                if places.is_empty() {
                    self.blobs.remove(hash);
                }
            }
        }
    }

    pub fn rest(&mut self, tx: Arc<Vetted>, height: u64) {
        if tx.sidecar.is_some() && !self.resting.contains_key(&tx.hash) {
            self.limbo.push_back((height, tx.hash));
            self.add(&tx);
            self.resting.insert(tx.hash, (height, tx));
        }
    }

    pub fn wake(&mut self, hash: &B256) -> Option<Arc<Vetted>> {
        self.resting.remove(hash).map(|(_, tx)| tx)
    }

    pub fn resting(&self, hash: &B256) -> Option<&Arc<Vetted>> {
        self.resting.get(hash).map(|(_, tx)| tx)
    }

    pub fn finalize(&mut self, height: u64, finalized: u64) {
        while self.limbo.front().is_some_and(|(at, _)| *at <= finalized || at.saturating_add(LONGEST_LIMBO) < height) {
            let Some((at, hash)) = self.limbo.pop_front() else { break };
            if self.resting.get(&hash).is_some_and(|(since, _)| *since == at) {
                if let Some((_, tx)) = self.resting.remove(&hash) {
                    self.remove(&tx);
                }
            }
        }
    }

    pub fn find(&self, hash: &B256) -> Option<Found> {
        let places = self.blobs.get(hash)?;
        let whole = places.iter().find(|place| place.found.sidecar.whole());
        whole.or_else(|| places.first()).map(|place| place.found.clone())
    }

    pub fn sizes(&self) -> (usize, usize) {
        (self.blobs.len(), self.resting.len())
    }
}
