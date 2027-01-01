use crate::config::Config;
use crate::door::Block;
use crate::door::Checkpoint;
use crate::door::Refusal;
use crate::door::Status;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Payload {
    Inside,
    Awaited,
    Here,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Said {
    pub present: bool,
    pub available: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    pub block: Block,
    pub above: Option<(usize, Status)>,
    pub payload: Payload,
    pub early: bool,
    pub said: Vec<Option<Said>>,
    pub votes: [u64; 3],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Branch {
    Bare,
    Barren,
    Best(usize),
}

pub struct Sight<'a> {
    pub config: &'a Config,
    pub now: u64,
    pub justified: Checkpoint,
    pub finalized: (u64, usize),
    pub boost: Option<usize>,
}

pub struct Picture {
    pub weights: Vec<[u64; 3]>,
    leaves: Vec<bool>,
    branches: Vec<[Branch; 3]>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tree {
    entries: Vec<Entry>,
}

pub fn read<T: Copy>(row: &[T; 3], status: Status) -> T {
    let [pending, empty, full] = row;
    match status {
        Status::Pending => *pending,
        Status::Empty => *empty,
        Status::Full => *full,
    }
}

pub fn cell<T>(row: &mut [T; 3], status: Status) -> &mut T {
    let [pending, empty, full] = row;
    match status {
        Status::Pending => pending,
        Status::Empty => empty,
        Status::Full => full,
    }
}

impl Tree {
    pub fn new(anchor: Entry) -> Tree {
        Tree { entries: vec![anchor] }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn push(&mut self, entry: Entry) {
        self.entries.push(entry);
    }

    pub fn get(&self, at: usize) -> Result<&Entry, Refusal> {
        self.entries.get(at).ok_or(Refusal::Broken)
    }

    pub fn get_mut(&mut self, at: usize) -> Result<&mut Entry, Refusal> {
        self.entries.get_mut(at).ok_or(Refusal::Broken)
    }

    pub fn ancestor(&self, from: usize, slot: u64) -> Result<usize, Refusal> {
        let mut at = from;
        loop {
            let entry = self.get(at)?;
            match entry.above {
                Some((parent, _)) if entry.block.slot > slot => at = parent,
                Some(_) | None => return Ok(at),
            }
        }
    }

    pub fn common(&self, left: usize, right: usize) -> Result<usize, Refusal> {
        let (mut left, mut right) = (left, right);
        while left != right {
            let deeper = if left > right { &mut left } else { &mut right };
            match self.get(*deeper)?.above {
                Some((parent, _)) => *deeper = parent,
                None => return Ok(0),
            }
        }
        Ok(left)
    }

    pub fn carrier(&self, from: usize) -> Result<Option<usize>, Refusal> {
        let mut at = from;
        loop {
            match self.get(at)?.above {
                Some((parent, Status::Pending | Status::Full)) => return Ok(Some(parent)),
                Some((parent, Status::Empty)) => at = parent,
                None => return Ok(None),
            }
        }
    }

    pub fn on_final(&self, at: usize, sight: &Sight) -> Result<bool, Refusal> {
        let (epoch, last) = sight.finalized;
        Ok(epoch == 0 || self.ancestor(at, sight.config.start_of(epoch))? == last)
    }

    fn finals(&self, sight: &Sight) -> Vec<bool> {
        let (epoch, last) = sight.finalized;
        let start = sight.config.start_of(epoch);
        let mut finals: Vec<bool> = Vec::with_capacity(self.entries.len());
        for (at, entry) in self.entries.iter().enumerate() {
            finals.push(match entry.above {
                _ if epoch == 0 => true,
                Some((parent, _)) if entry.block.slot > start => finals.get(parent) == Some(&true),
                Some(_) | None => at == last,
            });
        }
        finals
    }

    pub fn weights(&self) -> Result<Vec<[u64; 3]>, Refusal> {
        let mut weights: Vec<[u64; 3]> = self.entries.iter().map(|entry| entry.votes).collect();
        for (at, entry) in self.entries.iter().enumerate().rev() {
            let own = weights.get_mut(at).ok_or(Refusal::Broken)?;
            let [pending, empty, full] = *own;
            let all = pending.wrapping_add(empty).wrapping_add(full);
            *cell(own, Status::Pending) = all;
            if let Some((parent, status)) = entry.above {
                let sum = cell(weights.get_mut(parent).ok_or(Refusal::Broken)?, status);
                *sum = sum.wrapping_add(all);
            }
        }
        Ok(weights)
    }

    pub fn boosted(&self, weights: &mut [[u64; 3]], boost: usize, score: u64) -> Result<(), Refusal> {
        let mut node = Some((boost, Status::Pending));
        while let Some((at, status)) = node {
            let row = weights.get_mut(at).ok_or(Refusal::Broken)?;
            let sum = cell(row, status);
            *sum = sum.wrapping_add(score);
            if status != Status::Pending {
                let sum = cell(row, Status::Pending);
                *sum = sum.wrapping_add(score);
            }
            node = self.get(at)?.above;
        }
        Ok(())
    }

    pub fn picture(&self, weights: Vec<[u64; 3]>, sight: &Sight) -> Result<Picture, Refusal> {
        let epoch = sight.config.epoch_of(sight.now);
        let start = sight.config.start_of(epoch);
        let mut leaves = self.finals(sight);
        let mut branches = vec![[Branch::Bare; 3]; self.entries.len()];
        for (at, entry) in self.entries.iter().enumerate().rev() {
            let block = &entry.block;
            let voting = if block.slot < start { block.unrealized_justified.epoch } else { block.justified.epoch };
            let reaches = sight.justified.epoch == 0 || voting == sight.justified.epoch || voting.saturating_add(2) >= epoch;
            let leaf = leaves.get_mut(at).ok_or(Refusal::Broken)?;
            *leaf = *leaf && reaches;
            let own = branches.get(at).ok_or(Refusal::Broken)?;
            let viable = nodes_of(entry.payload).iter().any(|status| alive(read(own, *status), *leaf));
            if let Some((parent, status)) = entry.above {
                let branch = cell(branches.get_mut(parent).ok_or(Refusal::Broken)?, status);
                *branch = match (*branch, viable) {
                    (Branch::Bare | Branch::Barren, false) => Branch::Barren,
                    (Branch::Bare | Branch::Barren, true) => Branch::Best(at),
                    (Branch::Best(rival), false) => Branch::Best(rival),
                    (Branch::Best(rival), true) => {
                        let theirs = (read(weights.get(rival).ok_or(Refusal::Broken)?, Status::Pending), self.get(rival)?.block.root);
                        let ours = (read(weights.get(at).ok_or(Refusal::Broken)?, Status::Pending), block.root);
                        Branch::Best(if theirs > ours { rival } else { at })
                    }
                };
            }
        }
        Ok(Picture { weights, leaves, branches })
    }

    fn extends(&self, at: usize, picture: &Picture, sight: &Sight) -> Result<Status, Refusal> {
        let entry = self.get(at)?;
        match entry.payload {
            Payload::Inside => return Ok(Status::Pending),
            Payload::Awaited | Payload::Invalid => return Ok(Status::Empty),
            Payload::Here => {}
        }
        let full_wins = if !picture.viable(at, Status::Full)? {
            false
        } else if !picture.viable(at, Status::Empty)? {
            true
        } else if entry.block.slot.saturating_add(1) == sight.now {
            let boosted = match sight.boost {
                Some(boost) => self.get(boost)?.above == Some((at, Status::Empty)),
                None => false,
            };
            !boosted || entry.agreed(sight.config)
        } else {
            let [_, empty, full] = *picture.weights.get(at).ok_or(Refusal::Broken)?;
            full >= empty
        };
        Ok(if full_wins { Status::Full } else { Status::Empty })
    }

    pub fn head(&self, from: usize, picture: &Picture, sight: &Sight) -> Result<(usize, Status), Refusal> {
        let mut at = from;
        loop {
            let status = self.extends(at, picture, sight)?;
            match read(picture.branches.get(at).ok_or(Refusal::Broken)?, status) {
                Branch::Best(child) => at = child,
                Branch::Bare | Branch::Barren => return Ok((at, status)),
            }
        }
    }

    pub fn viable(&self, from: usize, picture: &Picture) -> Result<Vec<(usize, Status)>, Refusal> {
        let mut under: Vec<bool> = Vec::with_capacity(self.entries.len());
        let mut nodes = Vec::new();
        for (at, entry) in self.entries.iter().enumerate() {
            let below = entry.above.is_some_and(|(parent, _)| under.get(parent) == Some(&true));
            under.push(at == from || below);
            if at != from && !below {
                continue;
            }
            let mut alive = false;
            for status in nodes_of(entry.payload) {
                if picture.viable(at, *status)? {
                    alive = true;
                    if *status != Status::Pending {
                        nodes.push((at, *status));
                    }
                }
            }
            if alive {
                nodes.push((at, Status::Pending));
            }
        }
        Ok(nodes)
    }

    pub fn keep(&mut self, keep: &[bool]) -> Vec<Option<usize>> {
        let mut places: Vec<Option<usize>> = Vec::with_capacity(self.entries.len());
        let mut kept: Vec<Entry> = Vec::new();
        for (at, mut entry) in std::mem::take(&mut self.entries).into_iter().enumerate() {
            if keep.get(at) != Some(&true) {
                places.push(None);
                continue;
            }
            entry.above = match entry.above {
                Some((parent, status)) => places.get(parent).copied().flatten().map(|parent| (parent, status)),
                None => None,
            };
            places.push(Some(kept.len()));
            kept.push(entry);
        }
        self.entries = kept;
        places
    }
}

impl Entry {
    pub fn has(&self, status: Status) -> bool {
        status == Status::Pending || nodes_of(self.payload).contains(&status)
    }

    pub fn verified(&self) -> bool {
        match self.payload {
            Payload::Inside | Payload::Here => true,
            Payload::Awaited | Payload::Invalid => false,
        }
    }

    pub fn agreed(&self, config: &Config) -> bool {
        let present = self.said.iter().filter(|said| said.is_some_and(|said| said.present)).count();
        let available = self.said.iter().filter(|said| said.is_some_and(|said| said.available)).count();
        present > config.payload_votes_timely() && available > config.payload_votes_available()
    }
}

impl Picture {
    pub fn viable(&self, at: usize, status: Status) -> Result<bool, Refusal> {
        let leaf = *self.leaves.get(at).ok_or(Refusal::Broken)?;
        Ok(alive(read(self.branches.get(at).ok_or(Refusal::Broken)?, status), leaf))
    }
}

fn nodes_of(payload: Payload) -> &'static [Status] {
    match payload {
        Payload::Inside => &[Status::Pending],
        Payload::Awaited | Payload::Invalid => &[Status::Empty],
        Payload::Here => &[Status::Empty, Status::Full],
    }
}

fn alive(branch: Branch, leaf: bool) -> bool {
    match branch {
        Branch::Bare => leaf,
        Branch::Barren => false,
        Branch::Best(_) => true,
    }
}
