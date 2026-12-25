use crate::nibbles::common_prefix_len;
use crate::nibbles::joined;
use crate::nibbles::same_path;
use crate::nibbles::starts_with;
use crate::nibbles::Nibbles;
use crate::node::decode_node;
use crate::node::encode_branch;
use crate::node::encode_extension;
use crate::node::encode_leaf;
use crate::node::ChildRef;
use crate::node::Node;
use crate::node::NodeRef;
use crate::proof::ProofNodes;
use crate::Error;
use crate::EMPTY_ROOT;
use crate::HASH_BATCH;
use keccak::keccak256;
use keccak::keccak256_batch;

const NONE: u32 = 0xffff_ffff;

enum SparseNode {
    Free,
    Blinded,
    Leaf { path: Nibbles, value: Vec<u8> },
    Extension { path: Nibbles, child: u32 },
    Branch { children: [u32; 16] },
}

struct Slot {
    node: SparseNode,
    cached: NodeRef,
    dirty: bool,
}

enum Step {
    Descend(u32, usize),
    Update,
    AddChild,
    SplitLeaf(usize),
    SplitExtension(usize),
    Fail(Error),
}

pub struct SparseTrie {
    nodes: Vec<Slot>,
    free: Vec<u32>,
    root: u32,
    walk: Vec<u32>,
    order: Vec<u32>,
    level_starts: Vec<usize>,
    spans: Vec<(u32, usize, usize)>,
    buf: Vec<u8>,
    hashes: Vec<[u8; 32]>,
    veiled: [u8; 32],
}

fn path_of(path: &[u8]) -> Nibbles {
    joined(path, &path[..0])
}

fn encode_slot(nodes: &[Slot], index: u32, out: &mut Vec<u8>) {
    match &nodes[index as usize].node {
        SparseNode::Leaf { path, value } => encode_leaf(out, path.as_slice(), value.as_slice()),
        SparseNode::Extension { path, child } => {
            let reference = nodes[*child as usize].cached;
            encode_extension(out, path.as_slice(), &reference);
        }
        SparseNode::Branch { children } => {
            let mut refs = [NodeRef::empty(); 16];
            let mut i: usize = 0;
            while i < 16 {
                if children[i] != NONE {
                    refs[i] = nodes[children[i] as usize].cached;
                }
                i += 1;
            }
            let nothing: &[u8] = &[];
            encode_branch(out, &refs, nothing);
        }
        SparseNode::Blinded => {}
        SparseNode::Free => {}
    }
}

fn hash_spans(nodes: &mut Vec<Slot>, buf: &[u8], spans: &[(u32, usize, usize)]) {
    let nothing: &[u8] = &[];
    let mut done: usize = 0;
    while done < spans.len() {
        let mut inputs: [&[u8]; HASH_BATCH] = [nothing; HASH_BATCH];
        let mut hashes = [[0u8; 32]; HASH_BATCH];
        let mut count: usize = 0;
        while count < HASH_BATCH && done + count < spans.len() {
            let (_, start, len) = spans[done + count];
            inputs[count] = &buf[start..start + len];
            count += 1;
        }
        keccak256_batch(&inputs[..count], &mut hashes[..count]);
        let mut i: usize = 0;
        while i < count {
            let (index, _, _) = spans[done + i];
            nodes[index as usize].cached = NodeRef::hash(&hashes[i]);
            i += 1;
        }
        done += count;
    }
}

impl SparseTrie {
    pub fn new() -> SparseTrie {
        SparseTrie {
            nodes: Vec::new(),
            free: Vec::new(),
            root: NONE,
            walk: Vec::new(),
            order: Vec::new(),
            level_starts: Vec::new(),
            spans: Vec::new(),
            buf: Vec::new(),
            hashes: Vec::new(),
            veiled: [0u8; 32],
        }
    }

    pub fn from_root(root: &[u8; 32]) -> SparseTrie {
        let mut trie = SparseTrie::new();
        if *root != EMPTY_ROOT {
            trie.root = trie.alloc(SparseNode::Blinded, NodeRef::hash(root), false);
        }
        trie
    }

    pub fn veiled(&self) -> &[u8; 32] {
        &self.veiled
    }

    fn note_veiled(&mut self, path: &[u8], last: Option<u8>) {
        let mut key = [0u8; 32];
        let mut at: usize = 0;
        while at < path.len() + last.is_some() as usize && at < 64 {
            let nibble = if at < path.len() { path[at] } else { last.unwrap_or(0) };
            key[at / 2] |= if at % 2 == 0 { nibble << 4 } else { nibble };
            at += 1;
        }
        self.veiled = key;
    }

    pub fn is_empty(&self) -> bool {
        self.root == NONE
    }

    pub fn live_nodes(&self) -> usize {
        self.nodes.len() - self.free.len()
    }

    fn alloc(&mut self, node: SparseNode, cached: NodeRef, dirty: bool) -> u32 {
        let slot = Slot { node, cached, dirty };
        match self.free.pop() {
            Some(index) => {
                self.nodes[index as usize] = slot;
                index
            }
            None => {
                self.nodes.push(slot);
                (self.nodes.len() - 1) as u32
            }
        }
    }

    fn alloc_dirty(&mut self, node: SparseNode) -> u32 {
        self.alloc(node, NodeRef::empty(), true)
    }

    fn alloc_leaf(&mut self, path: &[u8], value: &[u8]) -> u32 {
        let mut stored: Vec<u8> = Vec::with_capacity(value.len());
        stored.extend_from_slice(value);
        self.alloc_dirty(SparseNode::Leaf { path: path_of(path), value: stored })
    }

    fn release(&mut self, index: u32) {
        self.nodes[index as usize].node = SparseNode::Free;
        self.free.push(index);
    }

    fn place_branch(&mut self, slot: u32, prefix: &[u8], children: [u32; 16]) {
        if prefix.len() == 0 {
            self.nodes[slot as usize].node = SparseNode::Branch { children };
        } else {
            let branch = self.alloc_dirty(SparseNode::Branch { children });
            self.nodes[slot as usize].node = SparseNode::Extension { path: path_of(prefix), child: branch };
        }
    }

    fn mark_walk_dirty(&mut self) {
        let mut i: usize = 0;
        while i < self.walk.len() {
            self.nodes[self.walk[i] as usize].dirty = true;
            i += 1;
        }
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<&[u8]>, Error> {
        let full = match Nibbles::from_key(key) {
            Some(full) => full,
            None => {
                return Err(Error::KeyTooLong);
            }
        };
        let path = full.as_slice();
        if self.root == NONE {
            return Ok(None);
        }
        let mut current = self.root;
        let mut at: usize = 0;
        loop {
            let rest = &path[at..];
            match &self.nodes[current as usize].node {
                SparseNode::Leaf { path: tail, value } => {
                    if same_path(tail.as_slice(), rest) {
                        return Ok(Some(value.as_slice()));
                    }
                    return Ok(None);
                }
                SparseNode::Extension { path: shared, child } => {
                    if !starts_with(rest, shared.as_slice()) {
                        return Ok(None);
                    }
                    at += shared.len();
                    current = *child;
                }
                SparseNode::Branch { children } => {
                    if rest.len() == 0 {
                        return Ok(None);
                    }
                    let child = children[rest[0] as usize];
                    if child == NONE {
                        return Ok(None);
                    }
                    at += 1;
                    current = child;
                }
                SparseNode::Blinded => {
                    return Err(Error::Blinded);
                }
                SparseNode::Free => {
                    return Err(Error::InvalidNode);
                }
            }
        }
    }

    pub fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<(), Error> {
        if value.len() == 0 {
            return match self.remove(key) {
                Ok(_) => Ok(()),
                Err(error) => Err(error),
            };
        }
        let full = match Nibbles::from_key(key) {
            Some(full) => full,
            None => {
                return Err(Error::KeyTooLong);
            }
        };
        let path = full.as_slice();
        if self.root == NONE {
            self.root = self.alloc_leaf(path, value);
            return Ok(());
        }
        self.walk.clear();
        let mut current = self.root;
        let mut at: usize = 0;
        loop {
            self.walk.push(current);
            let rest = &path[at..];
            let step = match &self.nodes[current as usize].node {
                SparseNode::Leaf { path: tail, value: _ } => {
                    let shared = common_prefix_len(tail.as_slice(), rest);
                    if shared == tail.len() && shared == rest.len() {
                        Step::Update
                    } else if shared == tail.len() || shared == rest.len() {
                        Step::Fail(Error::KeyPrefix)
                    } else {
                        Step::SplitLeaf(shared)
                    }
                }
                SparseNode::Extension { path: run, child } => {
                    let shared = common_prefix_len(run.as_slice(), rest);
                    if shared == run.len() {
                        Step::Descend(*child, shared)
                    } else if shared == rest.len() {
                        Step::Fail(Error::KeyPrefix)
                    } else {
                        Step::SplitExtension(shared)
                    }
                }
                SparseNode::Branch { children } => {
                    if rest.len() == 0 {
                        Step::Fail(Error::KeyPrefix)
                    } else {
                        let child = children[rest[0] as usize];
                        if child == NONE {
                            Step::AddChild
                        } else {
                            Step::Descend(child, 1)
                        }
                    }
                }
                SparseNode::Blinded => Step::Fail(Error::Blinded),
                SparseNode::Free => Step::Fail(Error::InvalidNode),
            };
            match step {
                Step::Descend(child, consumed) => {
                    current = child;
                    at += consumed;
                }
                Step::Fail(error) => {
                    self.note_veiled(&path[..at], None);
                    return Err(error);
                }
                Step::Update => {
                    if let SparseNode::Leaf { path: _, value: stored } = &mut self.nodes[current as usize].node {
                        stored.clear();
                        stored.extend_from_slice(value);
                    }
                    break;
                }
                Step::AddChild => {
                    let leaf = self.alloc_leaf(&rest[1..], value);
                    if let SparseNode::Branch { children } = &mut self.nodes[current as usize].node {
                        children[rest[0] as usize] = leaf;
                    }
                    break;
                }
                Step::SplitLeaf(shared) => {
                    let old = core::mem::replace(&mut self.nodes[current as usize].node, SparseNode::Free);
                    if let SparseNode::Leaf { path: tail, value: stored } = old {
                        let run = tail.as_slice();
                        let moved = self.alloc_dirty(SparseNode::Leaf { path: path_of(&run[shared + 1..]), value: stored });
                        let added = self.alloc_leaf(&rest[shared + 1..], value);
                        let mut children = [NONE; 16];
                        children[run[shared] as usize] = moved;
                        children[rest[shared] as usize] = added;
                        self.place_branch(current, &run[..shared], children);
                    }
                    break;
                }
                Step::SplitExtension(shared) => {
                    let old = core::mem::replace(&mut self.nodes[current as usize].node, SparseNode::Free);
                    if let SparseNode::Extension { path: tail, child } = old {
                        let run = tail.as_slice();
                        let below = if run.len() > shared + 1 {
                            self.alloc_dirty(SparseNode::Extension { path: path_of(&run[shared + 1..]), child })
                        } else {
                            child
                        };
                        let added = self.alloc_leaf(&rest[shared + 1..], value);
                        let mut children = [NONE; 16];
                        children[run[shared] as usize] = below;
                        children[rest[shared] as usize] = added;
                        self.place_branch(current, &run[..shared], children);
                    }
                    break;
                }
            }
        }
        self.mark_walk_dirty();
        Ok(())
    }

    pub fn remove(&mut self, key: &[u8]) -> Result<bool, Error> {
        let full = match Nibbles::from_key(key) {
            Some(full) => full,
            None => {
                return Err(Error::KeyTooLong);
            }
        };
        let path = full.as_slice();
        if self.root == NONE {
            return Ok(false);
        }
        self.walk.clear();
        let mut current = self.root;
        let mut at: usize = 0;
        loop {
            let rest = &path[at..];
            let (child, consumed) = match &self.nodes[current as usize].node {
                SparseNode::Leaf { path: tail, value: _ } => {
                    if same_path(tail.as_slice(), rest) {
                        break;
                    }
                    return Ok(false);
                }
                SparseNode::Extension { path: run, child } => {
                    if !starts_with(rest, run.as_slice()) {
                        return Ok(false);
                    }
                    (*child, run.len())
                }
                SparseNode::Branch { children } => {
                    if rest.len() == 0 {
                        return Ok(false);
                    }
                    let child = children[rest[0] as usize];
                    if child == NONE {
                        return Ok(false);
                    }
                    (child, 1)
                }
                SparseNode::Blinded => {
                    self.note_veiled(&path[..at], None);
                    return Err(Error::Blinded);
                }
                SparseNode::Free => {
                    return Err(Error::InvalidNode);
                }
            };
            self.walk.push(current);
            current = child;
            at += consumed;
        }
        let depth = self.walk.len();
        if depth == 0 {
            self.release(current);
            self.root = NONE;
            return Ok(true);
        }
        let parent = self.walk[depth - 1];
        let nibble = path[at - 1] as usize;
        let mut others: usize = 0;
        let mut survivor_nibble: usize = 0;
        let mut survivor = NONE;
        match &self.nodes[parent as usize].node {
            SparseNode::Branch { children } => {
                let mut i: usize = 0;
                while i < 16 {
                    if i != nibble && children[i] != NONE {
                        others += 1;
                        survivor_nibble = i;
                        survivor = children[i];
                    }
                    i += 1;
                }
            }
            _ => {
                return Err(Error::InvalidNode);
            }
        }
        if others == 0 {
            return Err(Error::InvalidNode);
        }
        if others >= 2 {
            if let SparseNode::Branch { children } = &mut self.nodes[parent as usize].node {
                children[nibble] = NONE;
            }
            self.release(current);
            self.mark_walk_dirty();
            return Ok(true);
        }
        if let SparseNode::Blinded = &self.nodes[survivor as usize].node {
            self.note_veiled(&path[..at - 1], Some(survivor_nibble as u8));
            return Err(Error::Blinded);
        }
        self.release(current);
        let head = [survivor_nibble as u8];
        let taken = core::mem::replace(&mut self.nodes[survivor as usize].node, SparseNode::Free);
        let mut merged = match taken {
            SparseNode::Leaf { path: tail, value } => {
                self.release(survivor);
                SparseNode::Leaf { path: joined(&head, tail.as_slice()), value }
            }
            SparseNode::Extension { path: tail, child } => {
                self.release(survivor);
                SparseNode::Extension { path: joined(&head, tail.as_slice()), child }
            }
            other => {
                self.nodes[survivor as usize].node = other;
                SparseNode::Extension { path: path_of(&head), child: survivor }
            }
        };
        let mut target = parent;
        if depth >= 2 {
            let above = self.walk[depth - 2];
            let run = match &self.nodes[above as usize].node {
                SparseNode::Extension { path: run, child: _ } => Some(*run),
                _ => None,
            };
            if let Some(run) = run {
                merged = match merged {
                    SparseNode::Leaf { path: tail, value } => SparseNode::Leaf { path: joined(run.as_slice(), tail.as_slice()), value },
                    SparseNode::Extension { path: tail, child } => {
                        SparseNode::Extension { path: joined(run.as_slice(), tail.as_slice()), child }
                    }
                    other => other,
                };
                self.release(parent);
                self.walk.truncate(depth - 1);
                target = above;
            }
        }
        self.nodes[target as usize].node = merged;
        self.mark_walk_dirty();
        Ok(true)
    }

    fn rehash(&mut self) {
        if !self.nodes[self.root as usize].dirty {
            return;
        }
        self.order.clear();
        self.level_starts.clear();
        self.order.push(self.root);
        let mut start: usize = 0;
        loop {
            let end = self.order.len();
            if start == end {
                break;
            }
            self.level_starts.push(start);
            let mut i = start;
            while i < end {
                match &self.nodes[self.order[i] as usize].node {
                    SparseNode::Extension { path: _, child } => {
                        if self.nodes[*child as usize].dirty {
                            self.order.push(*child);
                        }
                    }
                    SparseNode::Branch { children } => {
                        let mut n: usize = 0;
                        while n < 16 {
                            let child = children[n];
                            if child != NONE && self.nodes[child as usize].dirty {
                                self.order.push(child);
                            }
                            n += 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            start = end;
        }
        let mut level = self.level_starts.len();
        let mut end = self.order.len();
        while level > 0 {
            level -= 1;
            let begin = self.level_starts[level];
            self.buf.clear();
            self.spans.clear();
            let mut i = begin;
            while i < end {
                let index = self.order[i];
                let at = self.buf.len();
                encode_slot(self.nodes.as_slice(), index, &mut self.buf);
                let len = self.buf.len() - at;
                if len < 32 {
                    self.nodes[index as usize].cached = NodeRef::of_node(&self.buf[at..]);
                    self.buf.truncate(at);
                } else {
                    self.spans.push((index, at, len));
                }
                self.nodes[index as usize].dirty = false;
                i += 1;
            }
            hash_spans(&mut self.nodes, self.buf.as_slice(), self.spans.as_slice());
            end = begin;
        }
        self.buf.clear();
        self.spans.clear();
    }

    pub fn root(&mut self) -> [u8; 32] {
        if self.root == NONE {
            return EMPTY_ROOT;
        }
        self.rehash();
        let cached = self.nodes[self.root as usize].cached;
        match cached.as_hash() {
            Some(hash) => hash,
            None => keccak256(cached.inline_node()),
        }
    }

    pub fn prove(&mut self, keys: &[&[u8]], out: &mut ProofNodes) -> Result<(), Error> {
        if self.root == NONE {
            return Ok(());
        }
        self.rehash();
        let mut k: usize = 0;
        while k < keys.len() {
            let full = match Nibbles::from_key(keys[k]) {
                Some(full) => full,
                None => {
                    return Err(Error::KeyTooLong);
                }
            };
            let path = full.as_slice();
            let mut current = self.root;
            let mut at: usize = 0;
            loop {
                let slot = &self.nodes[current as usize];
                if let SparseNode::Blinded = &slot.node {
                    return Err(Error::Blinded);
                }
                if current == self.root || slot.cached.is_hash() {
                    self.buf.clear();
                    encode_slot(self.nodes.as_slice(), current, &mut self.buf);
                    out.insert(&path[..at], self.buf.as_slice());
                }
                let rest = &path[at..];
                match &self.nodes[current as usize].node {
                    SparseNode::Extension { path: run, child } => {
                        if !starts_with(rest, run.as_slice()) {
                            break;
                        }
                        at += run.len();
                        current = *child;
                    }
                    SparseNode::Branch { children } => {
                        if rest.len() == 0 {
                            break;
                        }
                        let child = children[rest[0] as usize];
                        if child == NONE {
                            break;
                        }
                        at += 1;
                        current = child;
                    }
                    _ => {
                        break;
                    }
                }
            }
            k += 1;
        }
        self.buf.clear();
        Ok(())
    }

    fn install_child<'a>(&mut self, child: &ChildRef<'a>, inline: &mut Vec<(u32, &'a [u8])>) -> u32 {
        match child {
            ChildRef::Empty => NONE,
            ChildRef::Hash(hash) => self.alloc(SparseNode::Blinded, NodeRef::hash(hash), false),
            ChildRef::Inline(raw) => {
                let index = self.alloc(SparseNode::Blinded, NodeRef::of_node(raw), false);
                inline.push((index, *raw));
                index
            }
        }
    }

    fn install(&mut self, slot: u32, encoded: &[u8]) -> Result<(), Error> {
        let mut inline: Vec<(u32, &[u8])> = Vec::new();
        inline.push((slot, encoded));
        loop {
            let (index, raw) = match inline.pop() {
                Some(entry) => entry,
                None => {
                    return Ok(());
                }
            };
            let node = match decode_node(raw)? {
                Node::Leaf { path, value } => {
                    let mut stored: Vec<u8> = Vec::with_capacity(value.len());
                    stored.extend_from_slice(value);
                    SparseNode::Leaf { path, value: stored }
                }
                Node::Extension { path, child } => {
                    let below = self.install_child(&child, &mut inline);
                    SparseNode::Extension { path, child: below }
                }
                Node::Branch { children, value } => {
                    if value.len() != 0 {
                        return Err(Error::BranchValue);
                    }
                    let mut below = [NONE; 16];
                    let mut i: usize = 0;
                    while i < 16 {
                        below[i] = self.install_child(&children[i], &mut inline);
                        i += 1;
                    }
                    SparseNode::Branch { children: below }
                }
            };
            self.nodes[index as usize].node = node;
        }
    }

    pub fn reveal(&mut self, key: &[u8], proof: &[&[u8]]) -> Result<(), Error> {
        let full = match Nibbles::from_key(key) {
            Some(full) => full,
            None => {
                return Err(Error::KeyTooLong);
            }
        };
        let path = full.as_slice();
        if self.root == NONE {
            return Ok(());
        }
        self.hashes.clear();
        let zero = [0u8; 32];
        let mut i: usize = 0;
        while i < proof.len() {
            self.hashes.push(zero);
            i += 1;
        }
        let mut done: usize = 0;
        while done < proof.len() {
            let mut count = proof.len() - done;
            if count > HASH_BATCH {
                count = HASH_BATCH;
            }
            keccak256_batch(&proof[done..done + count], &mut self.hashes.as_mut_slice()[done..done + count]);
            done += count;
        }
        let mut current = self.root;
        let mut at: usize = 0;
        loop {
            let blinded = match &self.nodes[current as usize].node {
                SparseNode::Blinded => true,
                _ => false,
            };
            if blinded {
                let wanted = match self.nodes[current as usize].cached.as_hash() {
                    Some(hash) => hash,
                    None => {
                        return Err(Error::InvalidNode);
                    }
                };
                let mut found = proof.len();
                let mut n: usize = 0;
                while n < proof.len() {
                    if self.hashes[n] == wanted {
                        found = n;
                        break;
                    }
                    n += 1;
                }
                if found == proof.len() {
                    return Err(Error::ProofIncomplete);
                }
                self.install(current, proof[found])?;
            }
            let rest = &path[at..];
            match &self.nodes[current as usize].node {
                SparseNode::Extension { path: run, child } => {
                    if !starts_with(rest, run.as_slice()) {
                        return Ok(());
                    }
                    at += run.len();
                    current = *child;
                }
                SparseNode::Branch { children } => {
                    if rest.len() == 0 {
                        return Ok(());
                    }
                    let child = children[rest[0] as usize];
                    if child == NONE {
                        return Ok(());
                    }
                    at += 1;
                    current = child;
                }
                _ => {
                    return Ok(());
                }
            }
        }
    }
}
