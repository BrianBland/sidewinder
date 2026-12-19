use core::cmp::Ordering;

use crate::nibbles::compare_paths;
use crate::nibbles::same_path;
use crate::nibbles::starts_with;
use crate::nibbles::Nibbles;
use crate::node::decode_node;
use crate::node::ChildRef;
use crate::node::Node;
use crate::Error;
use crate::EMPTY_ROOT;
use keccak::keccak256;
use keccak::keccak256_20;
use keccak::keccak256_32;

pub struct ProofNodes {
    paths: Vec<Nibbles>,
    spans: Vec<(usize, usize)>,
    bytes: Vec<u8>,
}

impl ProofNodes {
    pub fn new() -> ProofNodes {
        ProofNodes { paths: Vec::new(), spans: Vec::new(), bytes: Vec::new() }
    }

    pub fn clear(&mut self) {
        self.paths.clear();
        self.spans.clear();
        self.bytes.clear();
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn path(&self, index: usize) -> &[u8] {
        self.paths[index].as_slice()
    }

    pub fn node(&self, index: usize) -> &[u8] {
        let (start, len) = self.spans[index];
        &self.bytes[start..start + len]
    }

    pub fn insert(&mut self, path: &[u8], node: &[u8]) -> bool {
        let stored = match Nibbles::from_nibbles(path) {
            Some(stored) => stored,
            None => {
                return false;
            }
        };
        let mut low: usize = 0;
        let mut high: usize = self.paths.len();
        while low < high {
            let middle = low + (high - low) / 2;
            match compare_paths(self.paths[middle].as_slice(), path) {
                Ordering::Less => {
                    low = middle + 1;
                }
                Ordering::Greater => {
                    high = middle;
                }
                Ordering::Equal => {
                    return false;
                }
            }
        }
        let start = self.bytes.len();
        self.bytes.extend_from_slice(node);
        self.paths.insert(low, stored);
        self.spans.insert(low, (start, node.len()));
        true
    }

    pub fn proof_for<'a>(&'a self, key: &[u8], out: &mut Vec<&'a [u8]>) -> bool {
        let full = match Nibbles::from_key(key) {
            Some(full) => full,
            None => {
                return false;
            }
        };
        let mut i: usize = 0;
        while i < self.paths.len() {
            if starts_with(full.as_slice(), self.paths[i].as_slice()) {
                out.push(self.node(i));
            }
            i += 1;
        }
        true
    }
}

fn finish<'a>(used: usize, total: usize, value: Option<&'a [u8]>) -> Result<Option<&'a [u8]>, Error> {
    if used != total {
        return Err(Error::ProofTrailing);
    }
    Ok(value)
}

pub fn verify_proof<'a>(root: &[u8; 32], key: &[u8], proof: &[&'a [u8]]) -> Result<Option<&'a [u8]>, Error> {
    let full = match Nibbles::from_key(key) {
        Some(full) => full,
        None => {
            return Err(Error::KeyTooLong);
        }
    };
    let path = full.as_slice();
    if proof.len() == 0 {
        if *root == EMPTY_ROOT {
            return Ok(None);
        }
        return Err(Error::ProofIncomplete);
    }
    let mut expected = *root;
    let mut used: usize = 0;
    let mut at: usize = 0;
    loop {
        if used == proof.len() {
            return Err(Error::ProofIncomplete);
        }
        let mut raw: &'a [u8] = proof[used];
        used += 1;
        if keccak256(raw) != expected {
            return Err(Error::ProofMismatch);
        }
        loop {
            let child = match decode_node(raw)? {
                Node::Leaf { path: tail, value } => {
                    if same_path(tail.as_slice(), &path[at..]) {
                        return finish(used, proof.len(), Some(value));
                    }
                    return finish(used, proof.len(), None);
                }
                Node::Extension { path: shared, child } => {
                    if !starts_with(&path[at..], shared.as_slice()) {
                        return finish(used, proof.len(), None);
                    }
                    at += shared.len();
                    child
                }
                Node::Branch { children, value } => {
                    if at == path.len() {
                        if value.len() == 0 {
                            return finish(used, proof.len(), None);
                        }
                        return finish(used, proof.len(), Some(value));
                    }
                    let child = children[path[at] as usize];
                    at += 1;
                    child
                }
            };
            match child {
                ChildRef::Empty => {
                    return finish(used, proof.len(), None);
                }
                ChildRef::Hash(hash) => {
                    expected = hash;
                    break;
                }
                ChildRef::Inline(inline) => {
                    raw = inline;
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountLeaf {
    pub nonce: u64,
    pub balance: [u8; 32],
    pub storage_root: [u8; 32],
    pub code_hash: [u8; 32],
}

fn lift<T>(result: Result<T, rlp::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Rlp(error)),
    }
}

fn next_item<'a>(cursor: &mut rlp::ListCursor<'a>) -> Result<rlp::Rlp<'a>, Error> {
    match cursor.next() {
        None => Err(Error::InvalidNode),
        Some(item) => lift(item),
    }
}

pub fn decode_account(leaf: &[u8]) -> Result<AccountLeaf, Error> {
    let top = lift(rlp::decode_exact(leaf))?;
    let mut cursor = lift(top.items())?;
    let nonce = lift(next_item(&mut cursor)?.as_u64())?;
    let balance = lift(next_item(&mut cursor)?.as_u256_bytes())?;
    let storage_root = lift(next_item(&mut cursor)?.as_hash())?;
    let code_hash = lift(next_item(&mut cursor)?.as_hash())?;
    if !cursor.is_done() {
        return Err(Error::InvalidNode);
    }
    Ok(AccountLeaf { nonce, balance, storage_root, code_hash })
}

pub fn verify_account_proof(state_root: &[u8; 32], address: &[u8; 20], proof: &[&[u8]]) -> Result<Option<AccountLeaf>, Error> {
    let key = keccak256_20(address);
    match verify_proof(state_root, &key, proof)? {
        None => Ok(None),
        Some(leaf) => {
            let account = decode_account(leaf)?;
            Ok(Some(account))
        }
    }
}

pub fn verify_storage_proof(storage_root: &[u8; 32], slot: &[u8; 32], proof: &[&[u8]]) -> Result<[u8; 32], Error> {
    let key = keccak256_32(slot);
    match verify_proof(storage_root, &key, proof)? {
        None => Ok([0u8; 32]),
        Some(leaf) => {
            let item = lift(rlp::decode_exact(leaf))?;
            let value = lift(item.as_u256_bytes())?;
            if value == [0u8; 32] {
                return Err(Error::EmptyValue);
            }
            Ok(value)
        }
    }
}
