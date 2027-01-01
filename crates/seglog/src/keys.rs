use crate::bytes::fold;

pub const MARK: u32 = u32::MAX;
const LONGEST_RUN: usize = 65_536;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Tag {
    pub high: u64,
    pub low: u64,
}

impl Tag {
    pub fn is_before(&self, other: &Tag) -> bool {
        if self.high != other.high { self.high < other.high } else { self.low < other.low }
    }

    pub fn after(&self) -> Tag {
        match self.low.checked_add(1) {
            Some(low) => Tag { high: self.high, low },
            None => Tag { high: self.high.saturating_add(1), low: 0 },
        }
    }

    pub fn fold(&self) -> u64 {
        fold(self.high ^ 0x8d1f_7c4b_a2e6_9035, self.low ^ 0x3b9a_e5d0_617c_f248)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Key {
    pub tag: Tag,
    pub row: u32,
    pub place: u32,
}

impl Key {
    fn order(&self) -> (u64, u64, u32, u32) {
        (self.tag.high, self.tag.low, self.row, self.place)
    }

    pub fn is_before(&self, other: &Key) -> bool {
        if self.tag != other.tag {
            return self.tag.is_before(&other.tag);
        }
        if self.row != other.row { self.row < other.row } else { self.place < other.place }
    }

    pub fn after(&self) -> Key {
        match (self.place.checked_add(1), self.row.checked_add(1)) {
            (Some(place), _) => Key { place, ..*self },
            (None, Some(row)) => Key { tag: self.tag, row, place: 0 },
            (None, None) => Key { tag: self.tag.after(), row: 0, place: 0 },
        }
    }
}

pub fn first_from(keys: &[Key], from: &Key) -> usize {
    let (mut low, mut high) = (0usize, keys.len());
    while low < high {
        let middle = low + (high - low) / 2;
        match keys.get(middle) {
            Some(key) if key.is_before(from) => low = middle.saturating_add(1),
            _ => high = middle,
        }
    }
    low
}

fn merged(left: &[Key], right: &[Key]) -> Vec<Key> {
    let mut out: Vec<Key> = Vec::with_capacity(left.len().saturating_add(right.len()));
    let (mut left, mut right) = (left, right);
    loop {
        let next = match (left.split_first(), right.split_first()) {
            (Some((first, rest)), Some((second, _))) if first.is_before(second) => {
                left = rest;
                *first
            }
            (_, Some((second, rest))) => {
                right = rest;
                *second
            }
            (Some((first, rest)), None) => {
                left = rest;
                *first
            }
            (None, None) => return out,
        };
        if out.last() != Some(&next) {
            out.push(next);
        }
    }
}

pub struct Keys {
    runs: Vec<Vec<Key>>,
}

impl Keys {
    pub fn new() -> Keys {
        Keys { runs: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.runs.iter().fold(0usize, |count, run| count.saturating_add(run.len()))
    }

    pub fn insert(&mut self, mut run: Vec<Key>) {
        run.sort_unstable_by_key(|key| key.order());
        run.dedup();
        while self.runs.last().is_some_and(|last| last.len() <= LONGEST_RUN && last.len() <= run.len().saturating_mul(2)) {
            let Some(last) = self.runs.pop() else { break };
            run = merged(last.as_slice(), run.as_slice());
        }
        self.runs.push(run);
    }

    pub fn cut(&mut self, rows: u64) {
        for run in self.runs.iter_mut() {
            run.retain(|key| (key.row as u64) < rows);
        }
    }

    pub fn from(&self, from: &Key, most: usize) -> Vec<Key> {
        let mut heads: Vec<&[Key]> = self.runs.iter().filter_map(|run| run.get(first_from(run.as_slice(), from)..)).collect();
        let mut out: Vec<Key> = Vec::new();
        while out.len() < most {
            let mut least: Option<&mut &[Key]> = None;
            for head in heads.iter_mut() {
                let Some(first) = head.first() else { continue };
                if least.as_ref().and_then(|least| least.first()).is_none_or(|key| first.is_before(key)) {
                    least = Some(head);
                }
            }
            let Some(head) = least else { break };
            let Some((first, rest)) = head.split_first() else { break };
            if out.last() != Some(first) {
                out.push(*first);
            }
            *head = rest;
        }
        out
    }
}
