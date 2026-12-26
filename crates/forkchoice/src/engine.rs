use crate::door::Hash;
use crate::door::Node;
use crate::door::Refusal;
use crate::door::Verdict;
use crate::store::Store;
use crate::tree::FILLED;
use crate::tree::FULL;
use crate::tree::FULL_INVALID;
use crate::tree::PENDING;
use crate::tree::PTC_AGREED;
use crate::tree::THREE;
use crate::votes::NONE;

const INVALID_KEPT: usize = 65_536;

impl Store {
    fn doubted(&self, node: u32) -> bool {
        let at = (node / 3) as usize;
        if !self.tree.has(at as u32, THREE) || node % 3 == FILLED {
            self.optimistic.contains(&self.tree.payload_hash(at as u32))
        } else {
            self.optimistic.contains(&self.tree.parent_payload_hash(at as u32))
        }
    }

    pub fn is_optimistic(&self, node: &Node) -> Result<bool, Refusal> {
        match self.node(node) {
            Some(node) => Ok(self.doubted(node)),
            None => Err(Refusal::UnknownBlock),
        }
    }

    pub fn latest_verified_ancestor(&self, node: &Node) -> Result<Node, Refusal> {
        let mut node = match self.node(node) {
            Some(node) => node,
            None => return Err(Refusal::UnknownBlock),
        };
        loop {
            let at = node / 3;
            if !self.doubted(node) {
                return Ok(self.named(node));
            }
            if node % 3 != PENDING {
                node = at.wrapping_mul(3);
            } else if self.tree.parent(at) == NONE {
                return Ok(self.named(node));
            } else {
                node = self.tree.above(at);
            }
        }
    }

    fn units(&self, from: u32) -> Vec<u32> {
        let mut units = vec![from];
        let mut at = from;
        loop {
            let parent = self.tree.parent(at);
            if parent == NONE {
                return units;
            }
            if !self.tree.has(parent, THREE) || (self.tree.has(at, THREE) && self.tree.side(at) == 1) {
                units.push(parent);
            }
            at = parent;
        }
    }

    pub fn on_verdict(&mut self, hash: &Hash, verdict: Verdict) -> Result<usize, Refusal> {
        let blocks = self.tree.len();
        let mut asked: Vec<u32> = Vec::new();
        let mut at = 0;
        while at < blocks {
            if self.tree.payload_hash(at as u32) == *hash {
                asked.push(at as u32);
            }
            at += 1;
        }
        let latest = match verdict {
            Verdict::NotValidated => return Ok(0),
            Verdict::Valid => {
                for &from in asked.iter() {
                    self.optimistic.remove(hash);
                    let mut at = from;
                    while at != NONE && !self.optimistic.is_empty() {
                        self.optimistic.remove(&self.tree.parent_payload_hash(at));
                        at = self.tree.parent(at);
                    }
                }
                return Ok(0);
            }
            Verdict::Invalid(latest) => latest,
        };
        if latest == Some([0u8; 32]) && !asked.is_empty() {
            return Err(Refusal::Poisoned);
        }
        let mut keep = vec![true; blocks];
        let mut hollow: Vec<u32> = Vec::new();
        for &from in asked.iter() {
            let units = self.units(from);
            let mut unit = from;
            if let Some(latest) = latest {
                let mut before = from;
                for &above in units.iter().skip(1) {
                    if self.tree.payload_hash(above) == latest {
                        unit = before;
                        break;
                    }
                    before = above;
                }
            }
            if self.tree.has(unit, THREE) {
                if !hollow.contains(&unit) {
                    hollow.push(unit);
                }
            } else if let Some(kept) = keep.get_mut(unit as usize) {
                *kept = false;
            }
        }
        let kept = |keep: &[bool], at: u32| keep.get(at as usize) == Some(&true);
        let mut at = 1;
        while at < blocks {
            let parent = self.tree.parent(at as u32);
            if !kept(&keep, parent) || (hollow.contains(&parent) && self.tree.side(at as u32) == 1 && self.tree.has(at as u32, THREE)) {
                if let Some(cell) = keep.get_mut(at) {
                    *cell = false;
                }
            }
            at += 1;
        }
        if !kept(&keep, 0) || !kept(&keep, self.justified_at) || !kept(&keep, self.finalized_at) {
            return Err(Refusal::Poisoned);
        }
        let mut gone: usize = 0;
        let mut at = 0;
        while at < blocks {
            if !kept(&keep, at as u32) {
                gone = gone.saturating_add(1);
                if self.invalid.len() >= INVALID_KEPT {
                    self.invalid.remove(0);
                }
                self.invalid.push((self.tree.root(at as u32), self.tree.slot(at as u32)));
            }
            at += 1;
        }
        for &unit in hollow.iter() {
            let node = unit.wrapping_mul(3).wrapping_add(FILLED);
            self.tree.raise(unit, FULL_INVALID);
            self.tree.lower(unit, FULL | PTC_AGREED);
            self.tree.clear(node);
            self.votes.dropped(node);
            self.optimistic.remove(&self.tree.payload_hash(unit));
        }
        if (self.unrealized_justified_at != NONE && !kept(&keep, self.unrealized_justified_at)) || (self.unrealized_finalized_at != NONE && !kept(&keep, self.unrealized_finalized_at)) {
            self.unrealized_justified = self.justified;
            self.unrealized_justified_at = self.justified_at;
            self.unrealized_finalized = self.finalized;
            self.unrealized_finalized_at = self.finalized_at;
        }
        if gone > 0 || !hollow.is_empty() {
            self.compact(&keep);
            self.cast = self.cast.wrapping_add(1);
        }
        Ok(gone)
    }
}
