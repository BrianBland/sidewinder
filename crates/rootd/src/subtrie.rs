use coil::AccountValue;
use keccak::keccak256;
use trie::{HashBuilder, Nibbles, NodeRef, EMPTY_ROOT};
use u256::U256;

pub const MAX_DEPTH: usize = 8;
pub const TAG_EMPTY: u8 = 0;
pub const TAG_HASH: u8 = 32;
pub const TAG_BRANCH: u8 = 33;
pub const NODE_EMPTY: u8 = 0;
pub const NODE_BRANCH: u8 = 1;
pub const NODE_EXTENSION: u8 = 2;
pub const NODE_CHAIN: u8 = 3;

pub fn slot_floor(depth: usize, leaves_per_slot: u64) -> u128 {
    (leaves_per_slot as u128) << (4 * depth) as u32
}

pub fn depth_for(count: u64, leaves_per_slot: u64) -> usize {
    let mut depth = 0usize;
    while depth < MAX_DEPTH && count as u128 >= slot_floor(depth + 1, leaves_per_slot) {
        depth += 1;
    }
    depth
}

pub fn next_depth(current: usize, count: u64, leaves_per_slot: u64) -> usize {
    let target = depth_for(count, leaves_per_slot);
    if target >= current {
        return target;
    }
    let relaxed = depth_for(count.saturating_mul(2), leaves_per_slot);
    if relaxed < current { relaxed } else { current }
}

pub fn nibble_at(key: &[u8; 32], position: usize) -> u8 {
    let byte = key[position / 2];
    if position % 2 == 0 { byte >> 4 } else { byte & 0x0f }
}

pub fn prefix_of(key: &[u8; 32], depth: usize) -> usize {
    let mut prefix = 0usize;
    let mut position = 0usize;
    while position < depth {
        prefix = (prefix << 4) | nibble_at(key, position) as usize;
        position += 1;
    }
    prefix
}

pub fn prefix_start(prefix: usize, depth: usize) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut position = 0usize;
    while position < depth {
        let nibble = ((prefix >> (4 * (depth - 1 - position)) as u32) & 0x0f) as u8;
        if position % 2 == 0 {
            key[position / 2] |= nibble << 4;
        } else {
            key[position / 2] |= nibble;
        }
        position += 1;
    }
    key
}

pub fn prefix_end(prefix: usize, depth: usize) -> Option<[u8; 32]> {
    if prefix + 1 >= 1usize << (4 * depth) as u32 {
        return None;
    }
    Some(prefix_start(prefix + 1, depth))
}

pub fn small_id(account: &[u8; 32]) -> u64 {
    let [first, _, _, _] = account.as_chunks::<8>().0 else { return 0 };
    u64::from_be_bytes(*first)
}

pub fn encode_account_leaf(out: &mut Vec<u8>, value: &AccountValue) {
    let balance = value.balance.to_be_bytes();
    let payload = rlp::encoded_len_u64(value.nonce) + rlp::encoded_len_be_trimmed(balance.as_slice()) + 33 + 33;
    rlp::encode_list_header(out, payload);
    rlp::encode_u64(out, value.nonce);
    rlp::encode_be_trimmed(out, balance.as_slice());
    rlp::encode_bytes(out, value.storage_root.as_slice());
    rlp::encode_bytes(out, value.code_hash.as_slice());
}

pub fn encode_slot_leaf(out: &mut Vec<u8>, value: U256) {
    let bytes = value.to_be_bytes();
    rlp::encode_be_trimmed(out, bytes.as_slice());
}

pub fn root_of(node: &NodeRef) -> [u8; 32] {
    if node.is_empty() {
        return EMPTY_ROOT;
    }
    match node.as_hash() {
        Some(hash) => hash,
        None => keccak256(node.inline_node()),
    }
}

pub fn root_of_ref(tag: u8, reference: &[u8]) -> [u8; 32] {
    if tag == TAG_EMPTY {
        return EMPTY_ROOT;
    }
    if tag >= TAG_HASH {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&reference[0..32]);
        return hash;
    }
    keccak256(&reference[0..tag as usize])
}

#[derive(Clone, Copy)]
pub struct Sub {
    pub prefix: usize,
    pub node: NodeRef,
    pub branch: bool,
    pub leaves: u64,
}

pub struct Fold {
    builder: HashBuilder,
    depth: usize,
    open: bool,
    prefix: usize,
    first: u8,
    branch: bool,
    leaves: u64,
    total: u64,
    error: Option<trie::Error>,
}

impl Fold {
    pub fn new() -> Fold {
        Fold {
            builder: HashBuilder::new(),
            depth: 0,
            open: false,
            prefix: 0,
            first: 0,
            branch: false,
            leaves: 0,
            total: 0,
            error: None,
        }
    }

    pub fn begin(&mut self, depth: usize) {
        self.builder.reset();
        self.depth = depth;
        self.open = false;
        self.total = 0;
        self.error = None;
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn error(&self) -> Option<trie::Error> {
        self.error
    }

    pub fn leaf(&mut self, key: &[u8; 32], value: &[u8]) -> Option<Sub> {
        let done = self.enter(key);
        if let Err(error) = self.builder.add_leaf(key.as_slice(), value) {
            self.error = Some(error);
        }
        done
    }

    pub fn leaf_hinted(&mut self, key: &[u8; 32], value: &[u8], node: &NodeRef) -> Option<Sub> {
        let done = self.enter(key);
        let result = match Nibbles::from_key(key.as_slice()) {
            Some(path) => self.builder.add_leaf_hinted(&path, value, node),
            None => Err(trie::Error::KeyTooLong),
        };
        if let Err(error) = result {
            self.error = Some(error);
        }
        done
    }

    fn enter(&mut self, key: &[u8; 32]) -> Option<Sub> {
        let prefix = prefix_of(key, self.depth);
        let nibble = nibble_at(key, self.depth);
        let mut done = None;
        if self.open && prefix != self.prefix {
            done = self.close();
        }
        if !self.open {
            self.open = true;
            self.prefix = prefix;
            self.first = nibble;
            self.branch = false;
            self.leaves = 0;
        } else if nibble != self.first {
            self.branch = true;
        }
        self.leaves += 1;
        self.total += 1;
        done
    }

    pub fn close(&mut self) -> Option<Sub> {
        if !self.open {
            return None;
        }
        self.open = false;
        match self.builder.finish_subtrie(self.depth) {
            Ok(node) => Some(Sub { prefix: self.prefix, node, branch: self.branch, leaves: self.leaves }),
            Err(error) => {
                self.error = Some(error);
                None
            }
        }
    }
}

pub fn subtrie_ref(fold: &mut Fold, depth: usize, keys: &[[u8; 32]], values: &[&[u8]]) -> Result<Option<Sub>, trie::Error> {
    fold.begin(depth);
    let mut index = 0usize;
    while index < keys.len() {
        if fold.leaf(&keys[index], values[index]).is_some() {
            return Err(trie::Error::KeyPrefix);
        }
        index += 1;
    }
    let out = fold.close();
    match fold.error() {
        Some(error) => Err(error),
        None => Ok(out),
    }
}

pub fn combine(tags: &[u8], refs: &[u8], out: &mut Vec<u8>) -> (u8, usize) {
    let mut present = 0usize;
    let mut last = 0usize;
    let mut payload = 1usize;
    let mut index = 0usize;
    while index < 16 {
        let tag = tags[index];
        if tag == TAG_EMPTY {
            payload += 1;
        } else {
            present += 1;
            last = index;
            payload += if tag >= TAG_HASH { 33 } else { tag as usize };
        }
        index += 1;
    }
    if present == 0 {
        return (NODE_EMPTY, 0);
    }
    if present == 1 {
        if tags[last] != TAG_BRANCH {
            return (NODE_CHAIN, last);
        }
        out.push(0xc0 + 34);
        out.push(0x10 | last as u8);
        out.push(0xa0);
        out.extend_from_slice(&refs[last * 32..last * 32 + 32]);
        return (NODE_EXTENSION, last);
    }
    if payload < 56 {
        out.push(0xc0 + payload as u8);
    } else if payload < 256 {
        out.push(0xf8);
        out.push(payload as u8);
    } else {
        out.push(0xf9);
        out.push((payload >> 8) as u8);
        out.push(payload as u8);
    }
    index = 0;
    while index < 16 {
        let tag = tags[index];
        if tag == TAG_EMPTY {
            out.push(0x80);
        } else if tag >= TAG_HASH {
            out.push(0xa0);
            out.extend_from_slice(&refs[index * 32..index * 32 + 32]);
        } else {
            out.extend_from_slice(&refs[index * 32..index * 32 + tag as usize]);
        }
        index += 1;
    }
    out.push(0x80);
    (NODE_BRANCH, 0)
}
