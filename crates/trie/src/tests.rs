use crate::decode_node;
use crate::encode_branch;
use crate::encode_node;
use crate::hex_prefix_decode;
use crate::hex_prefix_encode;
use crate::ordered_trie_root;
use crate::vectors;
use crate::verify_account_proof;
use crate::verify_proof;
use crate::verify_storage_proof;
use crate::Error;
use crate::HashBuilder;
use crate::Nibbles;
use crate::NodeRef;
use crate::EMPTY_ROOT;
use keccak::keccak256;

fn digit(c: u8) -> u8 {
    if c >= b'a' {
        c - b'a' + 10
    } else {
        c - b'0'
    }
}

fn unhex(text: &str) -> Vec<u8> {
    unhex_ascii(text.as_bytes())
}

fn unhex_ascii(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 2);
    let mut i: usize = 0;
    while i + 1 < bytes.len() {
        out.push(digit(bytes[i]) * 16 + digit(bytes[i + 1]));
        i += 2;
    }
    out
}

fn unhex32(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.as_slice());
    out
}

fn unhex_all(texts: &[&str]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for text in texts {
        out.push(unhex(text));
    }
    out
}

fn unhex_all_ascii(texts: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for text in texts {
        out.push(unhex_ascii(text));
    }
    out
}

fn slices(owned: &Vec<Vec<u8>>) -> Vec<&[u8]> {
    let mut out: Vec<&[u8]> = Vec::new();
    for item in owned {
        out.push(item.as_slice());
    }
    out
}

fn build_root(pairs: &[(&str, &str)]) -> [u8; 32] {
    let mut builder = HashBuilder::new();
    for (key, value) in pairs {
        builder.add_leaf(unhex(key).as_slice(), unhex(value).as_slice()).unwrap();
    }
    builder.root()
}

#[test]
fn empty_root_is_hash_of_empty_string() {
    assert_eq!(EMPTY_ROOT, unhex32(vectors::EMPTY_ROOT));
    assert_eq!(EMPTY_ROOT, keccak256(&[0x80]));
    assert_eq!(HashBuilder::new().root(), EMPTY_ROOT);
    assert_eq!(ordered_trie_root(&[]), EMPTY_ROOT);
}

#[test]
fn hex_prefix_matches_reference() {
    for (path, leaf, encoded) in vectors::HEX_PREFIX {
        let mut nibbles: Vec<u8> = Vec::new();
        for c in path.as_bytes() {
            nibbles.push(digit(*c));
        }
        let expected = unhex(encoded);
        let mut out: Vec<u8> = Vec::new();
        hex_prefix_encode(&mut out, nibbles.as_slice(), *leaf);
        assert_eq!(out, expected);
        let (decoded, decoded_leaf) = hex_prefix_decode(expected.as_slice()).unwrap();
        assert_eq!(decoded.as_slice(), nibbles.as_slice());
        assert_eq!(decoded_leaf, *leaf);
    }
    for encoded in vectors::INVALID_HEX_PREFIX {
        assert!(hex_prefix_decode(unhex(encoded).as_slice()).is_none(), "{}", encoded);
    }
}

fn assert_reencodes(encoded: &[u8]) {
    let node = decode_node(encoded).unwrap();
    let mut out: Vec<u8> = Vec::new();
    encode_node(&mut out, &node);
    assert_eq!(out.as_slice(), encoded);
}

#[test]
fn node_decoder_accepts_and_reencodes_reference_nodes() {
    for encoded in vectors::VALID_NODES {
        assert_reencodes(unhex(encoded).as_slice());
    }
    for encoded in vectors::PROOF_NODES {
        let bytes = unhex(encoded);
        assert_reencodes(bytes.as_slice());
        let mut cut: usize = 0;
        while cut < bytes.len() {
            assert!(decode_node(&bytes[..cut]).is_err());
            cut += 1;
        }
    }
    for (_, proof, _, _, _, _, _, _) in vectors::ETH_ACCOUNTS {
        for encoded in *proof {
            assert_reencodes(unhex(encoded).as_slice());
        }
    }
}

#[test]
fn node_decoder_rejects_malformed_nodes() {
    for encoded in vectors::INVALID_NODES {
        assert!(decode_node(unhex(encoded).as_slice()).is_err(), "{}", encoded);
    }
}

#[test]
fn hash_builder_matches_reference_roots() {
    for (pairs, root) in vectors::TRIES {
        assert_eq!(build_root(pairs), unhex32(root));
    }
}

#[test]
fn hash_builder_is_reusable_after_root() {
    let mut builder = HashBuilder::new();
    for (pairs, root) in vectors::TRIES {
        for (key, value) in *pairs {
            builder.add_leaf(unhex(key).as_slice(), unhex(value).as_slice()).unwrap();
        }
        assert_eq!(builder.root(), unhex32(root));
    }
}

#[test]
fn hash_builder_rejects_unsorted_and_duplicate_keys() {
    for (pairs, _) in vectors::TRIES {
        if pairs.len() < 2 {
            continue;
        }
        let last = pairs.len() - 1;
        let mut builder = HashBuilder::new();
        builder.add_leaf(unhex(pairs[last].0).as_slice(), &[1]).unwrap();
        assert_eq!(builder.add_leaf(unhex(pairs[last].0).as_slice(), &[1]), Err(Error::KeyOrder));
        assert_eq!(builder.add_leaf(unhex(pairs[0].0).as_slice(), &[1]), Err(Error::KeyOrder));
    }
    let mut builder = HashBuilder::new();
    assert_eq!(builder.add_leaf(&[0u8; 33], &[1]), Err(Error::KeyTooLong));
    assert_eq!(builder.add_leaf(&[0u8; 32], &[]), Err(Error::EmptyValue));
}

#[test]
fn subtrie_references_compose_into_the_root() {
    let mut composed: usize = 0;
    for (pairs, root) in vectors::TRIES {
        let mut groups: usize = 0;
        let mut children = [NodeRef::empty(); 16];
        let mut builder = HashBuilder::new();
        let mut usable = pairs.len() > 0;
        let mut nibble: usize = 0;
        while nibble < 16 {
            let mut any = false;
            for (key, value) in *pairs {
                let key = unhex(key);
                if key.len() == 0 {
                    usable = false;
                    continue;
                }
                if (key[0] >> 4) as usize == nibble {
                    builder.add_leaf(key.as_slice(), unhex(value).as_slice()).unwrap();
                    any = true;
                }
            }
            if any {
                children[nibble] = builder.finish_subtrie(1).unwrap();
                groups += 1;
            }
            nibble += 1;
        }
        if !usable || groups < 2 {
            continue;
        }
        let mut encoded: Vec<u8> = Vec::new();
        encode_branch(&mut encoded, &children, &[]);
        assert_eq!(keccak256(encoded.as_slice()), unhex32(root));
        composed += 1;
    }
    assert!(composed >= 10);
    let mut builder = HashBuilder::new();
    builder.add_leaf(&[0x10, 0x00], &[1]).unwrap();
    builder.add_leaf(&[0x20, 0x00], &[1]).unwrap();
    assert!(builder.finish_subtrie(1).is_err());
}

#[test]
fn ordered_roots_match_mainnet_blocks() {
    for (_, tx_root, txs, receipt_root, receipts) in vectors::BLOCKS {
        let owned = unhex_all_ascii(txs);
        assert_eq!(ordered_trie_root(slices(&owned).as_slice()), unhex32(tx_root));
        let owned = unhex_all_ascii(receipts);
        assert_eq!(ordered_trie_root(slices(&owned).as_slice()), unhex32(receipt_root));
    }
}

#[test]
fn proofs_verify_and_match_reference_and_ignore_leaf_hints() {
    let pool = unhex_all(vectors::PROOF_NODES);
    let mut checked: usize = 0;
    let mut index: usize = 0;
    for (pairs, root) in vectors::TRIES {
        let root = unhex32(root);
        let mut keys: Vec<Vec<u8>> = Vec::new();
        let mut cases: Vec<usize> = Vec::new();
        let mut n: usize = 0;
        for (trie_index, key, _, _, _) in vectors::PROOFS {
            if *trie_index == index {
                keys.push(unhex(key));
                cases.push(n);
            }
            n += 1;
        }
        let targets = slices(&keys);
        let mut builder = HashBuilder::new();
        builder.set_proof_targets(targets.as_slice()).unwrap();
        for (key, value) in *pairs {
            builder.add_leaf(unhex(key).as_slice(), unhex(value).as_slice()).unwrap();
        }
        assert_eq!(builder.root(), root);
        let mut hinted = HashBuilder::new();
        hinted.set_proof_targets(targets.as_slice()).unwrap();
        let stale = NodeRef::of_node(b"stale".as_slice());
        for (key, value) in *pairs {
            let path = Nibbles::from_key(unhex(key).as_slice()).unwrap();
            hinted.add_leaf_hinted(&path, unhex(value).as_slice(), &stale).unwrap();
        }
        assert_eq!(hinted.root(), root);
        let mut c: usize = 0;
        while c < cases.len() {
            let (_, _, node_indices, present, value) = vectors::PROOFS[cases[c]];
            let key = keys[c].as_slice();
            let mut expected: Vec<&[u8]> = Vec::new();
            for node_index in node_indices {
                expected.push(pool[*node_index].as_slice());
            }
            let value = unhex(value);
            let wanted: Option<&[u8]> = if present { Some(value.as_slice()) } else { None };
            assert_eq!(verify_proof(&root, key, expected.as_slice()), Ok(wanted));
            let mut retained: Vec<&[u8]> = Vec::new();
            assert!(builder.proof().proof_for(key, &mut retained));
            assert_eq!(retained, expected);
            let mut retained: Vec<&[u8]> = Vec::new();
            assert!(hinted.proof().proof_for(key, &mut retained));
            assert_eq!(retained, expected);
            if expected.len() > 0 {
                assert!(verify_proof(&root, key, &expected[..expected.len() - 1]).is_err());
                let mut extended = expected.clone();
                extended.push(expected[0]);
                assert_eq!(verify_proof(&root, key, extended.as_slice()), Err(Error::ProofTrailing));
                let mut wrong_root = root;
                wrong_root[31] ^= 1;
                assert_eq!(verify_proof(&wrong_root, key, expected.as_slice()), Err(Error::ProofMismatch));
                let mut node: usize = 0;
                while node < expected.len() {
                    let mut tampered = expected[node].to_vec();
                    let spot = (c * 31 + node * 7) % tampered.len();
                    tampered[spot] ^= 0x04;
                    let mut swapped = expected.clone();
                    swapped[node] = tampered.as_slice();
                    assert_eq!(verify_proof(&root, key, swapped.as_slice()), Err(Error::ProofMismatch));
                    node += 1;
                }
            }
            checked += 1;
            c += 1;
        }
        index += 1;
    }
    assert_eq!(checked, vectors::PROOFS.len());
}

#[test]
fn mainnet_account_and_storage_proofs_verify() {
    let state_root = unhex32(vectors::ETH_STATE_ROOT);
    let mut present: usize = 0;
    let mut absent: usize = 0;
    for (address, proof, exists, nonce, balance, storage_root, code_hash, slots) in vectors::ETH_ACCOUNTS {
        let mut account_address = [0u8; 20];
        account_address.copy_from_slice(unhex(address).as_slice());
        let owned = unhex_all(proof);
        let nodes = slices(&owned);
        let account = verify_account_proof(&state_root, &account_address, nodes.as_slice()).unwrap();
        if !*exists {
            assert!(account.is_none());
            absent += 1;
            continue;
        }
        present += 1;
        let account = account.unwrap();
        assert_eq!(account.nonce, *nonce);
        assert_eq!(account.balance, unhex32(balance));
        assert_eq!(account.storage_root, unhex32(storage_root));
        assert_eq!(account.code_hash, unhex32(code_hash));
        let mut other = account_address;
        other[19] ^= 1;
        assert!(verify_account_proof(&state_root, &other, nodes.as_slice()).is_err());
        for (slot, slot_proof, value) in *slots {
            let owned = unhex_all(slot_proof);
            let nodes = slices(&owned);
            let found = verify_storage_proof(&account.storage_root, &unhex32(slot), nodes.as_slice()).unwrap();
            assert_eq!(found, unhex32(value));
        }
    }
    assert!(present >= 2);
    assert!(absent >= 1);
}
