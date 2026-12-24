mod hash_builder;
mod nibbles;
mod node;
mod ordered;
mod proof;
mod sparse;
mod wire;

pub use hash_builder::HashBuilder;
pub use nibbles::common_prefix_len;
pub use nibbles::compare_paths;
pub use nibbles::hex_prefix_decode;
pub use nibbles::hex_prefix_encode;
pub use nibbles::hex_prefix_len;
pub use nibbles::starts_with;
pub use nibbles::Nibbles;
pub use nibbles::MAX_NIBBLES;
pub use node::decode_node;
pub use node::encode_branch;
pub use node::encode_extension;
pub use node::encode_leaf;
pub use node::encode_node;
pub use node::ChildRef;
pub use node::Node;
pub use node::NodeRef;
pub use ordered::ordered_trie_root;
pub use ordered::ordered_trie_root_with;
pub use proof::decode_account;
pub use proof::verify_account_proof;
pub use proof::verify_proof;
pub use proof::verify_storage_proof;
pub use proof::AccountLeaf;
pub use proof::ProofNodes;
pub use sparse::SparseTrie;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub const EMPTY_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6,
    0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0,
    0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

pub const HASH_BATCH: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Rlp(rlp::Error),
    InvalidNode,
    InvalidPath,
    InvalidChild,
    EmptyValue,
    KeyTooLong,
    KeyOrder,
    KeyPrefix,
    BranchValue,
    Blinded,
    ProofMismatch,
    ProofIncomplete,
    ProofTrailing,
}
