use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{fence, AtomicU64, Ordering};

use coil::frontier::{Place, Window, FANOUT, FANOUT_BYTES};
use keccak::keccak256;
use trie::{encode_branch, encode_extension, encode_leaf, Nibbles, NodeRef, EMPTY_ROOT};

use crate::lanes::ref_entry;
use crate::memo::shared_nibbles;
use crate::subtrie::{combine, nibble_at, root_of_ref, MAX_DEPTH, NODE_BRANCH, NODE_CHAIN, NODE_EMPTY, TAG_EMPTY, TAG_HASH};
use crate::table::Signs;

const INLINE_LIMIT: usize = 32;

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
        same_ref(&twig.top, &self.node)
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

struct Rung {
    tags: [u8; FANOUT],
    refs: [u8; FANOUT_BYTES],
    kind: u8,
    encoded: Vec<u8>,
}

struct Span {
    node: NodeRef,
    rungs: Vec<Rung>,
}

pub struct Older {
    spans: BTreeMap<(usize, usize), Span>,
}

impl Older {
    pub fn new() -> Older {
        Older { spans: BTreeMap::new() }
    }
}

impl Rung {
    fn of(tags: &[u8], refs: &[u8]) -> Rung {
        let mut rung = Rung { tags: [0u8; FANOUT], refs: [0u8; FANOUT_BYTES], kind: NODE_EMPTY, encoded: Vec::new() };
        rung.tags.copy_from_slice(tags);
        rung.refs.copy_from_slice(refs);
        rung.kind = combine(&rung.tags, &rung.refs, &mut rung.encoded).0;
        rung
    }

    fn reference(&self) -> (u8, [u8; 32]) {
        if self.kind == NODE_EMPTY {
            return (TAG_EMPTY, [0u8; 32]);
        }
        ref_entry(&NodeRef::of_node(self.encoded.as_slice()), self.kind == NODE_BRANCH)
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

fn ref_of(tag: u8, bytes: &[u8]) -> Option<NodeRef> {
    if tag == TAG_EMPTY {
        return Some(NodeRef::empty());
    }
    if tag >= TAG_HASH {
        return bytes.first_chunk::<32>().map(|arr| NodeRef::hash(&root_of_ref(tag, arr)));
    }
    bytes.get(0..tag as usize).map(NodeRef::of_node)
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
        let mut expected = NodeRef::hash(root);
        let mut level = 0usize;
        let mut index = 0usize;
        let mut tags = [0u8; FANOUT];
        let mut refs = [0u8; FANOUT_BYTES];
        loop {
            let known = trodden.steps.get(&(level, index)).filter(|step| same_ref(&step.node, &expected));
            if let Some(step) = known {
                nodes.push(step.branch.clone());
                let nibble = nibble_at(key, level) as usize;
                if step.tags[nibble] == TAG_EMPTY {
                    return Some(Climb { nodes, hang: None });
                }
                expected = ref_of(step.tags[nibble], &step.refs[nibble * 32..nibble * 32 + 32])?;
                index = index * FANOUT + nibble;
                level += 1;
                continue;
            }
            let from = level;
            let mut path = [0u8; MAX_DEPTH];
            loop {
                if level == place.depth {
                    return Some(Climb { nodes, hang: Some(Hang { from, depth: level, prefix: index, node: expected }) });
                }
                self.window.children(&place, level, index, &mut tags, &mut refs);
                if self.window.is_faulted() {
                    return None;
                }
                let mut present = 0usize;
                let mut only = 0usize;
                let mut nibble = 0usize;
                while nibble < FANOUT {
                    if tags[nibble] != TAG_EMPTY {
                        present += 1;
                        only = nibble;
                    }
                    nibble += 1;
                }
                if present == 0 {
                    return None;
                }
                if present > 1 {
                    break;
                }
                path[level - from] = only as u8;
                index = index * FANOUT + only;
                level += 1;
            }
            let mut branch: Vec<u8> = Vec::new();
            combine(&tags, &refs, &mut branch);
            if level == from {
                if !hangs(branch.as_slice(), from, &expected) {
                    return None;
                }
                if level == 0 || branch.len() >= INLINE_LIMIT {
                    trodden.steps.insert((level, index), Step { tags, refs, branch: branch.clone(), node: expected });
                }
            } else {
                let mut extension: Vec<u8> = Vec::new();
                encode_extension(&mut extension, &path[0..level - from], &NodeRef::of_node(branch.as_slice()));
                if !hangs(extension.as_slice(), from, &expected) {
                    return None;
                }
                if from == 0 || extension.len() >= INLINE_LIMIT {
                    nodes.push(extension);
                }
                let mut at = from;
                while at < level {
                    if nibble_at(key, at) != path[at - from] {
                        return Some(Climb { nodes, hang: None });
                    }
                    at += 1;
                }
            }
            if level == 0 || branch.len() >= INLINE_LIMIT {
                nodes.push(branch);
            }
            let nibble = nibble_at(key, level) as usize;
            if tags[nibble] == TAG_EMPTY {
                return Some(Climb { nodes, hang: None });
            }
            expected = ref_of(tags[nibble], &refs[nibble * 32..nibble * 32 + 32])?;
            index = index * FANOUT + nibble;
            level += 1;
        }
    }
}

impl Lookout {
    fn span<E, F: FnMut(usize, usize, usize) -> Result<Vec<(usize, u8, [u8; 32])>, E>>(&self, place: &Place, level: usize, prefix: usize, below: usize, expected: &NodeRef, olds: &mut F) -> Result<Option<Span>, E> {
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
            tags[parent * FANOUT..parent * FANOUT + FANOUT].copy_from_slice(some.as_slice());
            refs[parent * FANOUT_BYTES..parent * FANOUT_BYTES + FANOUT_BYTES].copy_from_slice(bytes.as_slice());
        }
        for (index, tag, reference) in olds(below, first * FANOUT, parents * FANOUT)? {
            let at = index - first * FANOUT;
            tags[at] = tag;
            refs[at * 32..at * 32 + 32].copy_from_slice(reference.as_slice());
        }
        let mut rungs: Vec<Rung> = Vec::with_capacity(parents + 1);
        for parent in 0..parents {
            rungs.push(Rung::of(&tags[parent * FANOUT..parent * FANOUT + FANOUT], &refs[parent * FANOUT_BYTES..parent * FANOUT_BYTES + FANOUT_BYTES]));
        }
        if rungs.iter().any(|rung| rung.kind == NODE_CHAIN) {
            return Ok(None);
        }
        if parents > 1 {
            for (nibble, rung) in rungs.iter().enumerate() {
                let (tag, reference) = rung.reference();
                some[nibble] = tag;
                bytes[nibble * 32..nibble * 32 + 32].copy_from_slice(reference.as_slice());
            }
            rungs.insert(0, Rung::of(some.as_slice(), bytes.as_slice()));
        }
        let top = &rungs[0];
        if top.kind == NODE_EMPTY || top.kind == NODE_CHAIN || !hangs(top.encoded.as_slice(), level, expected) {
            return Ok(None);
        }
        Ok(Some(Span { node: *expected, rungs }))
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
            let below = if level == 0 { 1 } else { level + 2 };
            let Some(place) = place.filter(|place| below < place.depth) else { return Ok((Climb { nodes, hang: Some(hang) }, true)) };
            if older.spans.get(&(level, prefix)).is_none_or(|span| !same_ref(&span.node, &expected)) {
                match self.span(&place, level, prefix, below, &expected, &mut olds)? {
                    Some(span) => older.spans.insert((level, prefix), span),
                    None => return Ok((Climb { nodes, hang: Some(hang) }, false)),
                };
            }
            let Some(span) = older.spans.get(&(level, prefix)) else { return Ok((Climb { nodes, hang: Some(hang) }, false)) };
            let mut rung = &span.rungs[0];
            while level < below {
                if level == 0 || rung.encoded.len() >= INLINE_LIMIT {
                    nodes.push(rung.encoded.clone());
                }
                let nibble = nibble_at(key, level) as usize;
                if rung.tags[nibble] == TAG_EMPTY {
                    return Ok((Climb { nodes, hang: None }, true));
                }
                let Some(next) = ref_of(rung.tags[nibble], &rung.refs[nibble * 32..nibble * 32 + 32]) else {
                    return Ok((Climb { nodes, hang: Some(hang) }, false));
                };
                expected = next;
                prefix = prefix * FANOUT + nibble;
                level += 1;
                if level < below {
                    rung = &span.rungs[1 + nibble];
                }
            }
        }
    }
}

struct Node {
    at: usize,
    owner: usize,
    encoded: Vec<u8>,
}

pub struct Twig {
    keys: Vec<[u8; 32]>,
    nodes: Vec<Node>,
    top: NodeRef,
    root: Option<[u8; 32]>,
}

impl Twig {
    pub fn grow(leaves: Vec<([u8; 32], Vec<u8>)>, from: usize) -> Twig {
        let mut twig = Twig { keys: Vec::with_capacity(leaves.len()), nodes: Vec::new(), top: NodeRef::empty(), root: None };
        let mut values: Vec<Vec<u8>> = Vec::with_capacity(leaves.len());
        for (key, value) in leaves {
            twig.keys.push(key);
            values.push(value);
        }
        if values.is_empty() {
            twig.root = Some(EMPTY_ROOT);
            return twig;
        }
        twig.top = twig.plant(values.as_slice(), 0, values.len(), from, from == 0);
        twig
    }

    pub fn root(&self) -> Option<[u8; 32]> {
        self.root
    }

    #[cfg(test)]
    pub(crate) fn top(&self) -> NodeRef {
        self.top
    }

    fn keep(&mut self, encoded: Vec<u8>, at: usize, owner: usize, top: bool) -> NodeRef {
        let node = NodeRef::of_node(encoded.as_slice());
        if top {
            self.root = Some(node.as_hash().unwrap_or_else(|| keccak256(encoded.as_slice())));
        }
        if top || encoded.len() >= INLINE_LIMIT {
            self.nodes.push(Node { at, owner, encoded });
        }
        node
    }

    fn plant(&mut self, values: &[Vec<u8>], low: usize, high: usize, from: usize, top: bool) -> NodeRef {
        let path = Nibbles::from_key(self.keys[low].as_slice()).unwrap_or(Nibbles::new());
        let mut encoded: Vec<u8> = Vec::new();
        if high - low == 1 {
            encode_leaf(&mut encoded, &path.as_slice()[from..], values[low].as_slice());
            return self.keep(encoded, from, low, top);
        }
        let split = shared_nibbles(&self.keys[low], &self.keys[high - 1]);
        let mut children = [NodeRef::empty(); FANOUT];
        let mut start = low;
        while start < high {
            let nibble = nibble_at(&self.keys[start], split);
            let mut end = start + 1;
            while end < high && nibble_at(&self.keys[end], split) == nibble {
                end += 1;
            }
            children[nibble as usize] = self.plant(values, start, end, split + 1, false);
            start = end;
        }
        let nothing: &[u8] = &[];
        encode_branch(&mut encoded, &children, nothing);
        let branch = self.keep(encoded, split, low, top && split == from);
        if split == from {
            return branch;
        }
        let mut encoded: Vec<u8> = Vec::new();
        encode_extension(&mut encoded, &path.as_slice()[from..split], &branch);
        self.keep(encoded, from, low, top)
    }

    pub fn collect(&self, key: &[u8; 32], out: &mut Vec<Vec<u8>>) {
        let mut along: Vec<&Node> = Vec::new();
        for node in self.nodes.iter() {
            if node.at == 0 || shared_nibbles(&self.keys[node.owner], key) >= node.at {
                along.push(node);
            }
        }
        along.sort_by_key(|node| node.at);
        for node in along {
            out.push(node.encoded.clone());
        }
    }
}
