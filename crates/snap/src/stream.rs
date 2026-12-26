use crate::keys::prefix;
use crate::leaves::Leaves;
use crate::range::Cell;
use crate::range::Outcome;
use crate::range::Verifier;
use crate::Error;

pub use crate::keys::{below, lane_end, lane_last, lane_of, lane_start, successor};
pub use crate::progress::{depth_for, estimate, progress, Absorbed};

pub struct Stream {
    depth: usize,
    end: Option<[u8; 32]>,
    carry: Leaves,
    carry_prefix: u64,
}

impl Stream {
    pub fn new(depth: usize, end: Option<[u8; 32]>) -> Stream {
        Stream { depth: depth, end: end, carry: Leaves::new(), carry_prefix: 0 }
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn reset(&mut self) {
        self.carry.clear();
    }

    pub fn close(&mut self, verifier: &mut Verifier, out: &mut Vec<Cell>) -> Result<(), Error> {
        if self.carry.len() > 0 {
            verifier.subtree(&self.carry, self.depth, self.depth, out)?;
            self.carry.clear();
        }
        Ok(())
    }

    fn take(&mut self, verifier: &mut Verifier, leaves: &Leaves, index: usize, out: &mut Vec<Cell>) -> Result<(), Error> {
        let group = prefix(&leaves.keys[index], self.depth);
        if self.carry.len() > 0 && group != self.carry_prefix {
            self.close(verifier, out)?;
        }
        self.carry_prefix = group;
        self.carry.push(&leaves.keys[index], leaves.value(index));
        Ok(())
    }

    pub fn absorb(&mut self, verifier: &mut Verifier, leaves: &Leaves, cells: &[Cell], outcome: &Outcome, out: &mut Vec<Cell>) -> Result<Absorbed, Error> {
        let step = progress(leaves, outcome.more, &self.end);
        let head = if outcome.head < step.kept { outcome.head } else { step.kept };
        let mut index: usize = 0;
        while index < head {
            self.take(verifier, leaves, index, out)?;
            index += 1;
        }
        let limit = match &self.end {
            Some(end) => Some(prefix(end, self.depth)),
            None => None,
        };
        let mut at: usize = 0;
        while at < cells.len() {
            match limit {
                Some(limit) => {
                    if cells[at].prefix >= limit {
                        break;
                    }
                }
                None => {}
            }
            if at == 0 {
                self.close(verifier, out)?;
            }
            out.push(cells[at]);
            at += 1;
        }
        index = if outcome.tail > head { outcome.tail } else { head };
        while index < step.kept {
            self.take(verifier, leaves, index, out)?;
            index += 1;
        }
        if step.finished {
            self.close(verifier, out)?;
        }
        Ok(step)
    }
}
