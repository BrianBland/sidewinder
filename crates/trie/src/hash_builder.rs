use crate::nibbles::common_prefix_len;
use crate::nibbles::starts_with;
use crate::nibbles::Nibbles;
use crate::node::encode_branch;
use crate::node::encode_extension;
use crate::node::encode_leaf;
use crate::node::NodeRef;
use crate::proof::ProofNodes;
use crate::Error;
use crate::EMPTY_ROOT;
use crate::HASH_BATCH;
use keccak::keccak256;
use keccak::keccak256_batch;

struct Frame {
    depth: usize,
    pending: u16,
    children: [NodeRef; 16],
    value: Vec<u8>,
}

#[derive(Clone, Copy)]
struct Pending {
    frame: usize,
    nibble: usize,
    start: usize,
    len: usize,
}

pub struct HashBuilder {
    frames: Vec<Frame>,
    open: usize,
    key: Nibbles,
    value: Vec<u8>,
    hint: Option<NodeRef>,
    has_leaf: bool,
    shallowest: usize,
    buf: Vec<u8>,
    pending: [Pending; HASH_BATCH],
    pending_len: usize,
    targets: Vec<Nibbles>,
    proof: ProofNodes,
}

impl HashBuilder {
    pub fn new() -> HashBuilder {
        HashBuilder {
            frames: Vec::new(),
            open: 0,
            key: Nibbles::new(),
            value: Vec::new(),
            hint: None,
            has_leaf: false,
            shallowest: 0,
            buf: Vec::new(),
            pending: [Pending { frame: 0, nibble: 0, start: 0, len: 0 }; HASH_BATCH],
            pending_len: 0,
            targets: Vec::new(),
            proof: ProofNodes::new(),
        }
    }

    pub fn reset(&mut self) {
        self.open = 0;
        self.hint = None;
        self.has_leaf = false;
        self.shallowest = 0;
        self.buf.clear();
        self.pending_len = 0;
    }

    pub fn set_proof_targets(&mut self, keys: &[&[u8]]) -> Result<(), Error> {
        self.targets.clear();
        self.proof.clear();
        let mut i: usize = 0;
        while i < keys.len() {
            match Nibbles::from_key(keys[i]) {
                Some(path) => self.targets.push(path),
                None => {
                    self.targets.clear();
                    return Err(Error::KeyTooLong);
                }
            }
            i += 1;
        }
        Ok(())
    }

    pub fn proof(&self) -> &ProofNodes {
        &self.proof
    }

    pub fn clear_proof(&mut self) {
        self.proof.clear();
    }

    pub fn add_leaf(&mut self, key: &[u8], value: &[u8]) -> Result<(), Error> {
        match Nibbles::from_key(key) {
            Some(path) => self.add_leaf_path(&path, value),
            None => Err(Error::KeyTooLong),
        }
    }

    pub fn add_leaf_path(&mut self, path: &Nibbles, value: &[u8]) -> Result<(), Error> {
        if value.len() == 0 {
            return Err(Error::EmptyValue);
        }
        let next = path.as_slice();
        if self.has_leaf {
            let previous = self.key.as_slice();
            let shared = common_prefix_len(previous, next);
            if shared == next.len() {
                return Err(Error::KeyOrder);
            }
            if shared < previous.len() && next[shared] < previous[shared] {
                return Err(Error::KeyOrder);
            }
            if shared < self.shallowest {
                self.shallowest = shared;
            }
            self.close_to(shared);
        } else {
            self.shallowest = next.len();
        }
        self.key = *path;
        self.value.clear();
        self.value.extend_from_slice(value);
        self.hint = None;
        self.has_leaf = true;
        Ok(())
    }

    pub fn add_leaf_hinted(&mut self, path: &Nibbles, value: &[u8], node: &NodeRef) -> Result<(), Error> {
        self.add_leaf_path(path, value)?;
        self.hint = Some(*node);
        Ok(())
    }

    pub fn root(&mut self) -> [u8; 32] {
        let out = match self.finish_node(0) {
            Ok(Some(start)) => {
                self.retain(0, start);
                keccak256(&self.buf[start..])
            }
            _ => EMPTY_ROOT,
        };
        self.reset();
        out
    }

    pub fn finish_subtrie(&mut self, base_depth: usize) -> Result<NodeRef, Error> {
        let result = match self.finish_node(base_depth) {
            Ok(Some(start)) => {
                if self.buf.len() - start >= 32 {
                    self.retain(base_depth, start);
                }
                Ok(NodeRef::of_node(&self.buf[start..]))
            }
            Ok(None) => Ok(NodeRef::empty()),
            Err(error) => Err(error),
        };
        self.reset();
        result
    }

    fn push_frame(&mut self, depth: usize) {
        if self.open == self.frames.len() {
            self.frames.push(Frame { depth, pending: 0, children: [NodeRef::empty(); 16], value: Vec::new() });
        } else {
            let frame = &mut self.frames[self.open];
            frame.depth = depth;
            frame.pending = 0;
            frame.children = [NodeRef::empty(); 16];
            frame.value.clear();
        }
        self.open += 1;
    }

    fn retain(&mut self, path_len: usize, start: usize) {
        if self.targets.len() == 0 {
            return;
        }
        let path = &self.key.as_slice()[..path_len];
        let mut i: usize = 0;
        while i < self.targets.len() {
            if starts_with(self.targets[i].as_slice(), path) {
                self.proof.insert(path, &self.buf[start..]);
                return;
            }
            i += 1;
        }
    }

    fn flush(&mut self) {
        let count = self.pending_len;
        if count == 0 {
            return;
        }
        let nothing: &[u8] = &[];
        let mut inputs: [&[u8]; HASH_BATCH] = [nothing; HASH_BATCH];
        let mut hashes = [[0u8; 32]; HASH_BATCH];
        let mut i: usize = 0;
        while i < count {
            let item = self.pending[i];
            inputs[i] = &self.buf[item.start..item.start + item.len];
            i += 1;
        }
        keccak256_batch(&inputs[..count], &mut hashes[..count]);
        i = 0;
        while i < count {
            let item = self.pending[i];
            let frame = &mut self.frames[item.frame];
            frame.children[item.nibble] = NodeRef::hash(&hashes[i]);
            frame.pending = 0;
            i += 1;
        }
        self.pending_len = 0;
        self.buf.clear();
    }

    fn emit(&mut self, start: usize, frame: usize, nibble: usize) {
        let len = self.buf.len() - start;
        if len < 32 {
            self.frames[frame].children[nibble] = NodeRef::of_node(&self.buf[start..]);
            self.buf.truncate(start);
            return;
        }
        self.pending[self.pending_len] = Pending { frame, nibble, start, len };
        self.pending_len += 1;
        self.frames[frame].pending |= 1u16 << (nibble as u32);
        if self.pending_len == HASH_BATCH {
            self.flush();
        }
    }

    fn take_reference(&mut self, start: usize) -> NodeRef {
        let reference = NodeRef::of_node(&self.buf[start..]);
        self.buf.truncate(start);
        reference
    }

    fn attach_leaf(&mut self) {
        let frame = self.open - 1;
        let depth = self.frames[frame].depth;
        if let Some(node) = self.hint {
            if self.targets.len() == 0 {
                let nibble = self.key.at(depth) as usize;
                self.frames[frame].children[nibble] = node;
                return;
            }
        }
        let start = self.buf.len();
        encode_leaf(&mut self.buf, &self.key.as_slice()[depth + 1..], self.value.as_slice());
        if self.buf.len() - start >= 32 {
            self.retain(depth + 1, start);
        }
        let nibble = self.key.at(depth) as usize;
        self.emit(start, frame, nibble);
    }

    fn pop_branch(&mut self) -> (usize, usize) {
        let index = self.open - 1;
        if self.frames[index].pending != 0 {
            self.flush();
        }
        let start = self.buf.len();
        let frame = &self.frames[index];
        encode_branch(&mut self.buf, &frame.children, frame.value.as_slice());
        self.open -= 1;
        (start, frame.depth)
    }

    fn link_branch(&mut self, start: usize, depth: usize, parent: usize, parent_depth: usize) {
        if self.buf.len() - start >= 32 {
            self.retain(depth, start);
        }
        if depth > parent_depth + 1 {
            let child = self.take_reference(start);
            encode_extension(&mut self.buf, &self.key.as_slice()[parent_depth + 1..depth], &child);
            if self.buf.len() - start >= 32 {
                self.retain(parent_depth + 1, start);
            }
        }
        let nibble = self.key.at(parent_depth) as usize;
        self.emit(start, parent, nibble);
    }

    fn close_to(&mut self, shared: usize) {
        if shared == self.key.len() {
            self.push_frame(shared);
            let frame = &mut self.frames[self.open - 1];
            frame.value.extend_from_slice(self.value.as_slice());
            return;
        }
        if self.open == 0 || self.frames[self.open - 1].depth < shared {
            self.push_frame(shared);
        }
        self.attach_leaf();
        while self.frames[self.open - 1].depth > shared {
            let (start, depth) = self.pop_branch();
            if self.open == 0 || self.frames[self.open - 1].depth < shared {
                self.push_frame(shared);
            }
            let parent = self.open - 1;
            let parent_depth = self.frames[parent].depth;
            self.link_branch(start, depth, parent, parent_depth);
        }
    }

    fn finish_node(&mut self, base_depth: usize) -> Result<Option<usize>, Error> {
        if !self.has_leaf {
            return Ok(None);
        }
        if base_depth > self.shallowest {
            return Err(Error::InvalidPath);
        }
        if self.open == 0 {
            let start = self.buf.len();
            encode_leaf(&mut self.buf, &self.key.as_slice()[base_depth..], self.value.as_slice());
            return Ok(Some(start));
        }
        self.attach_leaf();
        loop {
            let (start, depth) = self.pop_branch();
            if self.open == 0 {
                if depth > base_depth {
                    if self.buf.len() - start >= 32 {
                        self.retain(depth, start);
                    }
                    let child = self.take_reference(start);
                    encode_extension(&mut self.buf, &self.key.as_slice()[base_depth..depth], &child);
                }
                return Ok(Some(start));
            }
            let parent = self.open - 1;
            let parent_depth = self.frames[parent].depth;
            self.link_branch(start, depth, parent, parent_depth);
        }
    }
}
