use crate::hash::hash_pair;

pub fn fork_data_root(version: &[u8; 4], genesis_validators_root: &[u8; 32]) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    chunk[..4].copy_from_slice(version);
    hash_pair(&chunk, genesis_validators_root)
}

pub fn domain_of(kind: &[u8; 4], fork_data_root: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(kind);
    out[4..].copy_from_slice(&fork_data_root[..28]);
    out
}

pub fn signing_root(object: &[u8; 32], domain: &[u8; 32]) -> [u8; 32] {
    hash_pair(object, domain)
}
