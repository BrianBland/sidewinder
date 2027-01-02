use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{fence, AtomicU64, Ordering};

use coil::frontier::{Place, Window, FANOUT, FANOUT_BYTES};
use keccak::keccak256;
use roots::lookout::{rung_only_child, step_child, write_span_old, write_span_rung, Path, Span, StepChild, INLINE_LIMIT};
use trie::{encode_extension, NodeRef, EMPTY_ROOT};

use crate::subtrie::{combine, nibble_at, root_of_ref, MAX_DEPTH};
use crate::table::Signs;

pub use roots::lookout::Twig;

#[derive(Clone, Copy)]
pub struct Hang {
    pub from: usize,
    pub depth: usize,
    pub prefix: usize,
    node: NodeRef,
}

impl Hang {
    pub fn whole(root: &[u8; 32]) -> Hang {
        Hang { from: 0, depth: 0, prefix: 0, node: NodeRef::hash(root) }
    }

    pub fn holds(&self, twig: &Twig) -> bool {
        if self.from == 0 {
            return twig.root().map(|root| NodeRef::hash(&root)).is_some_and(|root| same_ref(&root, &self.node));
        }
        same_ref(&twig.top(), &self.node)
    }
}

struct Step {
    tags: [u8; FANOUT],
    refs: [u8; FANOUT_BYTES],
    branch: Vec<u8>,
    node: NodeRef,
}

pub struct Trodden {
    steps: BTreeMap<(usize, usize), Step>,
}

impl Trodden {
    pub fn new() -> Trodden {
        Trodden { steps: BTreeMap::new() }
    }
}

pub struct Older {
    spans: BTreeMap<(usize, usize), (usize, Span)>,
}

impl Older {
    pub fn new() -> Older {
        Older { spans: BTreeMap::new() }
    }
}

pub struct Climb {
    pub nodes: Vec<Vec<u8>>,
    pub hang: Option<Hang>,
}

pub struct Lookout {
    window: Window,
    signs: Signs,
    accounts: Arc<AtomicU64>,
    version: Arc<AtomicU64>,
}

fn same_ref(left: &NodeRef, right: &NodeRef) -> bool {
    left.is_hash() == right.is_hash() && left.as_hash() == right.as_hash() && left.inline_node() == right.inline_node()
}

fn hangs(encoded: &[u8], from: usize, expected: &NodeRef) -> bool {
    if from == 0 {
        return expected.as_hash() == Some(keccak256(encoded));
    }
    same_ref(&NodeRef::of_node(encoded), expected)
}

impl Lookout {
    pub(crate) fn new(window: Window, signs: Signs, accounts: Arc<AtomicU64>, version: Arc<AtomicU64>) -> Lookout {
        Lookout { window, signs, accounts, version }
    }

    pub fn version(&self) -> u64 {
        fence(Ordering::Acquire);
        self.version.load(Ordering::Acquire)
    }

    pub fn accounts(&self) -> Option<Place> {
        if self.window.is_faulted() {
            return None;
        }
        Place::unpack(self.accounts.load(Ordering::Acquire))
    }

    pub fn storage(&self, account_key: &[u8; 32]) -> Option<Place> {
        if self.window.is_faulted() {
            return None;
        }
        self.signs.place(account_key)
    }

    pub fn refresh(&self) {
        self.signs.refresh();
    }

    pub fn root(&self, place: &Place) -> [u8; 32] {
        let (tag, bytes) = self.window.top(place);
        root_of_ref(tag, &bytes)
    }

    pub fn climb(&self, place: Option<Place>, root: &[u8; 32], key: &[u8; 32], trodden: &mut Trodden) -> Option<Climb> {
        if self.window.is_faulted() {
            return None;
        }
        let mut nodes: Vec<Vec<u8>> = Vec::new();
        if *root == EMPTY_ROOT {
            return Some(Climb { nodes, hang: None });
        }
        let place = match place {
            Some(place) => place,
            None => return Some(Climb { nodes, hang: Some(Hang::whole(root)) }),
        };
        if place.depth > MAX_DEPTH {
            return None;
        }
        let mut expected = NodeRef::hash(root);
        let mut level = 0usize;
        let mut index = 0usize;
        let mut tags = [0u8; FANOUT];
        let mut refs = [0u8; FANOUT_BYTES];
        loop {
            let known = trodden.steps.get(&(level, index)).filter(|step| same_ref(&step.node, &expected));
            if let Some(step) = known {
                nodes.push(step.branch.clone());
                let nibble = nibble_at(key, level);
                match step_child(&step.tags, &step.refs, nibble) {
                    StepChild::Next(next) => {
                        expected = next;
                        index = index * FANOUT + nibble as usize;
                        level += 1;
                        continue;
                    }
                    StepChild::Empty => return Some(Climb { nodes, hang: None }),
                    StepChild::Bad => return None,
                }
            }
            let from = level;
            let mut path = Path::new();
            loop {
                if level == place.depth || self.window.is_missing(&place, level, index) {
                    return Some(Climb { nodes, hang: Some(Hang { from, depth: level, prefix: index, node: expected }) });
                }
                self.window.children(&place, level, index, &mut tags, &mut refs);
                if self.window.is_faulted() {
                    return None;
                }
                let (present, only) = rung_only_child(&tags);
                if present == 0 {
                    return None;
                }
                if present > 1 {
                    break;
                }
                if !path.push(only) {
                    return None;
                }
                index = index * FANOUT + only as usize;
                level += 1;
            }
            let mut branch: Vec<u8> = Vec::new();
            combine(&tags, &refs, &mut branch)?;
            if level == from {
                if !hangs(branch.as_slice(), from, &expected) {
                    return None;
                }
                if level == 0 || branch.len() >= INLINE_LIMIT {
                    trodden.steps.insert((level, index), Step { tags, refs, branch: branch.clone(), node: expected });
                }
            } else {
                let mut extension: Vec<u8> = Vec::new();
                encode_extension(&mut extension, path.as_slice(), &NodeRef::of_node(branch.as_slice()));
                if !hangs(extension.as_slice(), from, &expected) {
                    return None;
                }
                if from == 0 || extension.len() >= INLINE_LIMIT {
                    nodes.push(extension);
                }
                if !path.matches_key(key, from) {
                    return Some(Climb { nodes, hang: None });
                }
            }
            if level == 0 || branch.len() >= INLINE_LIMIT {
                nodes.push(branch);
            }
            let nibble = nibble_at(key, level);
            match step_child(&tags, &refs, nibble) {
                StepChild::Next(next) => {
                    expected = next;
                    index = index * FANOUT + nibble as usize;
                    level += 1;
                }
                StepChild::Empty => return Some(Climb { nodes, hang: None }),
                StepChild::Bad => return None,
            }
        }
    }
}

impl Lookout {
    fn span<E, F: FnMut(usize, usize, usize) -> Result<Vec<(usize, u8, [u8; 32])>, E>>(&self, place: &Place, level: usize, prefix: usize, below: usize, expected: &NodeRef, olds: &mut F) -> Result<Option<Span>, E> {
        if below <= level || below - level - 1 > 1 {
            return Ok(None);
        }
        let parents = 1usize << (4 * (below - level - 1)) as u32;
        let first = prefix * parents;
        let mut tags = vec![0u8; parents * FANOUT];
        let mut refs = vec![0u8; parents * FANOUT_BYTES];
        let mut some = [0u8; FANOUT];
        let mut bytes = [0u8; FANOUT_BYTES];
        for parent in 0..parents {
            self.window.children(place, below - 1, first + parent, &mut some, &mut bytes);
            if self.window.is_faulted() {
                return Ok(None);
            }
            if !write_span_rung(tags.as_mut_slice(), refs.as_mut_slice(), parent, &some, &bytes) {
                return Ok(None);
            }
        }
        for (index, tag, reference) in olds(below, first * FANOUT, parents * FANOUT)? {
            if !write_span_old(tags.as_mut_slice(), refs.as_mut_slice(), first * FANOUT, index, tag, &reference) {
                return Ok(None);
            }
        }
        let span = Span::build(tags.as_slice(), refs.as_slice(), parents, *expected).filter(|span| hangs(span.top.encoded.as_slice(), level, expected));
        Ok(span)
    }

    fn below(&self, place: &Place, level: usize, prefix: usize) -> Option<usize> {
        let (known, next) = (self.window.known(place), level + 1 + level % 2);
        if next >= place.depth || self.window.is_missing(place, level, prefix) {
            return None;
        }
        let between = known > level && known < next && (0..FANOUT).any(|nibble| self.window.is_missing(place, known, prefix * FANOUT + nibble));
        Some(if between { known } else { next })
    }

    pub fn climb_older<E, F: FnMut(usize, usize, usize) -> Result<Vec<(usize, u8, [u8; 32])>, E>>(&self, place: Option<Place>, root: &[u8; 32], key: &[u8; 32], older: &mut Older, mut olds: F) -> Result<(Climb, bool), E> {
        let mut nodes: Vec<Vec<u8>> = Vec::new();
        if *root == EMPTY_ROOT {
            return Ok((Climb { nodes, hang: None }, true));
        }
        let mut expected = NodeRef::hash(root);
        let mut level = 0usize;
        let mut prefix = 0usize;
        loop {
            let hang = Hang { from: level, depth: level, prefix, node: expected };
            if older.spans.get(&(level, prefix)).is_none_or(|(_, span)| !same_ref(&span.node, &expected)) {
                let Some((place, below)) = place.and_then(|place| Some((place, self.below(&place, level, prefix)?))) else { return Ok((Climb { nodes, hang: Some(hang) }, true)) };
                match self.span(&place, level, prefix, below, &expected, &mut olds)? {
                    Some(span) => older.spans.insert((level, prefix), (below, span)),
                    None => return Ok((Climb { nodes, hang: Some(hang) }, false)),
                };
            }
            let Some((below, span)) = older.spans.get(&(level, prefix)) else { return Ok((Climb { nodes, hang: Some(hang) }, false)) };
            let mut rung = &span.top;
            while level < *below {
                if level == 0 || rung.encoded.len() >= INLINE_LIMIT {
                    nodes.push(rung.encoded.clone());
                }
                let nibble = nibble_at(key, level);
                match step_child(&rung.tags, &rung.refs, nibble) {
                    StepChild::Next(next) => expected = next,
                    StepChild::Empty => return Ok((Climb { nodes, hang: None }, true)),
                    StepChild::Bad => return Ok((Climb { nodes, hang: Some(hang) }, false)),
                }
                prefix = prefix * FANOUT + nibble as usize;
                level += 1;
                if level < *below {
                    if let Some(child) = span.child(nibble) {
                        rung = child;
                    } else {
                        return Ok((Climb { nodes, hang: Some(hang) }, false));
                    }
                }
            }
        }
    }
}
