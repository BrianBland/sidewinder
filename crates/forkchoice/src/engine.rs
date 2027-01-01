use crate::door::Hash;
use crate::door::Node;
use crate::door::Refusal;
use crate::door::Status;
use crate::door::Verdict;
use crate::door::NO_ROOT;
use crate::store::Ballot;
use crate::store::Store;
use crate::tree::cell;
use crate::tree::Payload;

const INVALID_KEPT: usize = 65_536;

impl Store {
    pub fn is_optimistic(&self, node: &Node) -> Result<bool, Refusal> {
        let (_, entry) = self.find(&node.root)?;
        let inside = entry.payload == Payload::Inside;
        if !inside && !entry.has(node.status) {
            return Err(Refusal::UnknownBlock);
        }
        let own = inside || node.status == Status::Full;
        Ok(self.optimistic.contains(if own { &entry.block.payload_hash } else { &entry.block.parent_payload_hash }))
    }

    pub fn on_verdict(&mut self, hash: &Hash, verdict: Verdict) -> Result<usize, Refusal> {
        let mut carriers: Vec<usize> = Vec::new();
        for (at, entry) in self.tree.entries().iter().enumerate() {
            if entry.block.payload_hash == *hash {
                carriers.push(at);
            }
        }
        match verdict {
            Verdict::NotValidated => Ok(0),
            Verdict::Valid => {
                for from in carriers {
                    self.optimistic.remove(hash);
                    let mut next = Some(from);
                    while let Some(at) = next {
                        let entry = self.tree.get(at)?;
                        self.optimistic.remove(&entry.block.parent_payload_hash);
                        next = entry.above.map(|(parent, _)| parent);
                    }
                }
                Ok(0)
            }
            Verdict::Invalid(latest) => self.without(&carriers, latest),
        }
    }

    fn first_invalid(&self, from: usize, latest: Option<Hash>) -> Result<usize, Refusal> {
        let latest = match latest {
            Some(latest) => latest,
            None => return Ok(from),
        };
        let mut at = from;
        while let Some(above) = self.tree.carrier(at)? {
            if self.tree.get(above)?.block.payload_hash == latest {
                return Ok(at);
            }
            at = above;
        }
        Ok(from)
    }

    fn without(&mut self, carriers: &[usize], latest: Option<Hash>) -> Result<usize, Refusal> {
        if latest == Some(NO_ROOT) && !carriers.is_empty() {
            return Err(Refusal::Poisoned);
        }
        let mut bad: Vec<usize> = Vec::new();
        for from in carriers {
            bad.push(self.first_invalid(*from, latest)?);
        }
        let mut keep: Vec<bool> = Vec::with_capacity(self.tree.len());
        for (at, entry) in self.tree.entries().iter().enumerate() {
            let own = entry.payload != Payload::Inside || !bad.contains(&at);
            keep.push(own && entry.above.is_none_or(|(parent, status)| keep.get(parent) == Some(&true) && !(status == Status::Full && bad.contains(&parent))));
        }
        let kept = |at: Option<usize>| at.and_then(|at| keep.get(at)) == Some(&true);
        if !kept(Some(0)) || !kept(self.at(&self.justified().root)) || !kept(self.at(&self.finalized().root)) {
            return Err(Refusal::Poisoned);
        }
        let mut gone: usize = 0;
        for (entry, kept) in self.tree.entries().iter().zip(keep.iter()) {
            if !kept {
                gone = gone.saturating_add(1);
                if self.invalid.len() >= INVALID_KEPT {
                    self.invalid.remove(0);
                }
                self.invalid.push((entry.block.root, entry.block.slot));
            }
        }
        for at in bad.iter() {
            let entry = self.tree.get_mut(*at)?;
            if entry.payload != Payload::Inside {
                entry.payload = Payload::Invalid;
                *cell(&mut entry.votes, Status::Full) = 0;
                self.optimistic.remove(&entry.block.payload_hash);
            }
        }
        for ballot in self.ballots.iter_mut() {
            if let Ballot::Cast { slot, block, status: Status::Full } = *ballot {
                if bad.contains(&(block as usize)) {
                    *ballot = Ballot::Lost { slot };
                }
            }
        }
        if !bad.is_empty() {
            self.compact(&keep)?;
            self.unrealize();
        }
        Ok(gone)
    }
}
