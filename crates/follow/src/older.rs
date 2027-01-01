use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use annals::{Chart, Step, ACCOUNTS};
use coil::record;
use evm::B256;
use rootd::{Climb, Lookout, Old, Older, Trodden};

use crate::tail::{Fault, Range, MOST_UNTRACKED};

const MOST_BLOCKS: usize = 192;
pub const MOST_WINDOW_BYTES: usize = 256 << 20;

type Node = (B256, u8, u32);

struct Replaced {
    base: u64,
    number: u64,
    hash: B256,
    nodes: Vec<Old>,
}

#[derive(Clone, Default)]
pub struct Window {
    blocks: VecDeque<Arc<Replaced>>,
}

fn node_of(old: &Old) -> Node {
    (old.trie, old.level, old.prefix)
}

impl Window {
    pub fn covers(&self, number: u64) -> bool {
        self.blocks.iter().any(|block| block.base == number)
    }

    pub fn bytes(&self) -> usize {
        self.blocks.iter().map(|block| block.nodes.capacity().saturating_mul(size_of::<Old>())).sum()
    }

    pub fn with(&self, (base, parent): (u64, &B256), number: u64, hash: B256, mut nodes: Vec<Old>) -> Window {
        nodes.sort_by_key(node_of);
        nodes.dedup_by(|later, first| node_of(later) == node_of(first));
        nodes.shrink_to_fit();
        let mut next = if self.blocks.back().is_some_and(|last| last.number == base && last.hash == *parent) { self.clone() } else { Window::default() };
        next.blocks.push_back(Arc::new(Replaced { base, number, hash, nodes }));
        next.trim(MOST_WINDOW_BYTES);
        next
    }

    pub(crate) fn trim(&mut self, most_bytes: usize) {
        while self.blocks.len() > MOST_BLOCKS || self.bytes() > most_bytes {
            self.blocks.pop_front();
        }
    }

    pub fn rewound(&self, number: u64, hash: &B256) -> Window {
        let mut next = self.clone();
        while next.blocks.back().is_some_and(|last| last.number > number) {
            next.blocks.pop_back();
        }
        if next.blocks.back().is_some_and(|last| last.number != number || last.hash != *hash) { Window::default() } else { next }
    }
}

pub struct Then<'a> {
    pub number: u64,
    pub state: &'a Chart,
    pub references: &'a Window,
    pub version: u64,
}

pub(crate) struct Way {
    older: Older,
    trodden: Trodden,
}

pub struct Route {
    pub(crate) accounts: Way,
    pub(crate) storage: Way,
}

impl Way {
    pub fn climb<R: Fn()>(&mut self, lookout: &Lookout, then: Option<&Then<'_>>, trie: &B256, root: &B256, key: &B256, rest: &R) -> Result<Climb, Fault> {
        let place = if *trie == ACCOUNTS { lookout.accounts() } else { lookout.storage(trie) };
        let Some(then) = then else {
            let climb = lookout.climb(place, root, key, &mut self.trodden).filter(|_| place.is_none_or(|place| lookout.root(&place) == *root));
            return climb.ok_or(Fault::Moved);
        };
        let (climb, fits) = lookout.climb_older(place, root, key, &mut self.older, |level, first, count| {
            rest();
            Ok::<_, Fault>(then.references_of(trie, level, first, count))
        })?;
        if fits || lookout.version() == then.version { Ok(climb) } else { Err(Fault::Moved) }
    }
}

impl Route {
    pub fn new() -> Route {
        let way = || Way { older: Older::new(), trodden: Trodden::new() };
        Route { accounts: way(), storage: way() }
    }
}

pub fn state_step(bytes: &[u8]) -> Option<Step> {
    if bytes.len() < record::RECORD_HEADER + record::BODY_FIXED || record::kind(bytes) != record::KIND_APPLY || record::block(bytes) == 0 {
        return None;
    }
    let hash = *record::hash(bytes).first_chunk::<32>()?;
    let parent = *record::parent(bytes).first_chunk::<32>()?;
    let mut step = Step::new(record::block(bytes), record::skipped(bytes) as u64, hash, parent);
    record::olds(bytes, |trie, path, old| step.keep(trie, path, old))?;
    Some(step)
}

pub(crate) fn unread(error: annals::Error) -> Fault {
    match error {
        annals::Error::Gone => Fault::Moved,
        annals::Error::Damaged | annals::Error::Io(_) => Fault::Damaged,
    }
}

fn last_of(range: &Range) -> B256 {
    let Some(end) = range.1 else { return [0xff; 32] };
    let mut last = end;
    for byte in last.iter_mut().rev() {
        *byte = byte.wrapping_sub(1);
        if *byte != 0xff {
            break;
        }
    }
    last
}

impl Then<'_> {
    pub(crate) fn olds(&self, trie: &B256, range: &Range) -> Result<BTreeMap<B256, Vec<u8>>, Fault> {
        let found = self.state.range(trie, &range.0, &last_of(range), self.number, MOST_UNTRACKED + 1).map_err(unread)?;
        if found.len() > MOST_UNTRACKED { Err(Fault::TooMany) } else { Ok(found.into_iter().collect()) }
    }

    fn references_of(&self, trie: &B256, level: usize, first: usize, count: usize) -> Vec<(usize, u8, [u8; 32])> {
        let mut found: BTreeMap<u32, &Old> = BTreeMap::new();
        for block in self.references.blocks.iter().filter(|block| block.base >= self.number) {
            let from = block.nodes.partition_point(|old| node_of(old) < (*trie, level as u8, first as u32));
            let inside = block.nodes.iter().skip(from).take_while(|old| old.trie == *trie && old.level as usize == level && (old.prefix as usize) < first.saturating_add(count));
            for old in inside {
                found.entry(old.prefix).or_insert(old);
            }
        }
        found.into_values().map(|old| (old.prefix as usize, old.tag, old.bytes)).collect()
    }
}
