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
use crate::ProofNodes;
use crate::SparseTrie;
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

struct Shuffle {
    state: u64,
}

impl Shuffle {
    fn next(&mut self, bound: usize) -> usize {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.state >> 33) as usize) % bound
    }

    fn order(&mut self, count: usize) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        let mut i: usize = 0;
        while i < count {
            out.push(i);
            i += 1;
        }
        i = count;
        while i > 1 {
            let j = self.next(i);
            out.swap(i - 1, j);
            i -= 1;
        }
        out
    }
}

#[test]
fn empty_root_is_hash_of_empty_string() {
    assert_eq!(EMPTY_ROOT, unhex32(vectors::EMPTY_ROOT));
    assert_eq!(EMPTY_ROOT, keccak256(&[0x80]));
    assert_eq!(HashBuilder::new().root(), EMPTY_ROOT);
    assert_eq!(SparseTrie::new().root(), EMPTY_ROOT);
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
    for (_, pairs, root) in vectors::TRIES {
        assert_eq!(build_root(pairs), unhex32(root));
    }
}

#[test]
fn hash_builder_is_reusable_after_root() {
    let mut builder = HashBuilder::new();
    for (_, pairs, root) in vectors::TRIES {
        for (key, value) in *pairs {
            builder.add_leaf(unhex(key).as_slice(), unhex(value).as_slice()).unwrap();
        }
        assert_eq!(builder.root(), unhex32(root));
    }
}

#[test]
fn hash_builder_rejects_unsorted_and_duplicate_keys() {
    for (_, pairs, _) in vectors::TRIES {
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
    for (_, pairs, root) in vectors::TRIES {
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
fn sparse_trie_matches_reference_roots_in_any_insertion_order() {
    let mut shuffle = Shuffle { state: 7 };
    for (prefix_free, pairs, root) in vectors::TRIES {
        if !*prefix_free {
            continue;
        }
        let mut round: usize = 0;
        while round < 3 {
            let order = shuffle.order(pairs.len());
            let mut trie = SparseTrie::new();
            let mut step: usize = 0;
            for index in order {
                let (key, value) = pairs[index];
                trie.insert(unhex(key).as_slice(), unhex(value).as_slice()).unwrap();
                if round == 1 && step % 7 == 0 {
                    trie.root();
                }
                step += 1;
            }
            assert_eq!(trie.root(), unhex32(root));
            for (key, value) in *pairs {
                assert_eq!(trie.get(unhex(key).as_slice()).unwrap().unwrap(), unhex(value).as_slice());
            }
            round += 1;
        }
    }
}

#[test]
fn sparse_trie_rejects_keys_that_prefix_each_other() {
    let mut trie = SparseTrie::new();
    trie.insert(&[0x12, 0x34], &[1]).unwrap();
    trie.insert(&[0x12, 0x35], &[2]).unwrap();
    let before = trie.root();
    assert_eq!(trie.insert(&[0x12], &[3]), Err(Error::KeyPrefix));
    assert_eq!(trie.insert(&[0x12, 0x34, 0x56], &[3]), Err(Error::KeyPrefix));
    assert_eq!(trie.insert(&[], &[3]), Err(Error::KeyPrefix));
    assert_eq!(trie.insert(&[0u8; 33], &[3]), Err(Error::KeyTooLong));
    assert_eq!(trie.root(), before);
    assert_eq!(build_root(&[("1234", "01"), ("1235", "02")]), before);
}

fn apply(trie: &mut SparseTrie, ops: &[(u8, &str, &str, &str)], root_every: usize) {
    let mut step: usize = 0;
    for (op, key, value, root) in ops {
        let key = unhex(key);
        if *op == 1 {
            trie.insert(key.as_slice(), unhex(value).as_slice()).unwrap();
        } else {
            assert_eq!(trie.remove(key.as_slice()).unwrap(), value.len() != 0);
        }
        step += 1;
        if step % root_every == 0 || step == ops.len() {
            assert_eq!(trie.root(), unhex32(root), "step {}", step);
        }
    }
}

#[test]
fn sparse_trie_tracks_reference_through_inserts_and_removes() {
    for ops in vectors::SEQUENCES {
        for root_every in [1usize, 5, 1000] {
            let mut trie = SparseTrie::new();
            apply(&mut trie, ops, root_every);
            assert!(trie.is_empty());
            assert_eq!(trie.live_nodes(), 0);
        }
    }
}

#[test]
fn sparse_trie_treats_empty_value_as_removal() {
    let ops = vectors::SEQUENCES[0];
    let mut trie = SparseTrie::new();
    for (op, key, value, root) in ops {
        let stored = if *op == 1 { unhex(value) } else { Vec::new() };
        trie.insert(unhex(key).as_slice(), stored.as_slice()).unwrap();
        assert_eq!(trie.root(), unhex32(root));
    }
}

#[test]
fn proofs_verify_and_match_reference_and_ignore_leaf_hints() {
    let pool = unhex_all(vectors::PROOF_NODES);
    let mut checked: usize = 0;
    let mut index: usize = 0;
    for (prefix_free, pairs, root) in vectors::TRIES {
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
        let mut sparse_proof = ProofNodes::new();
        if *prefix_free {
            let mut trie = SparseTrie::new();
            for (key, value) in *pairs {
                trie.insert(unhex(key).as_slice(), unhex(value).as_slice()).unwrap();
            }
            trie.prove(targets.as_slice(), &mut sparse_proof).unwrap();
        }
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
            if *prefix_free {
                let mut retained: Vec<&[u8]> = Vec::new();
                assert!(sparse_proof.proof_for(key, &mut retained));
                assert_eq!(retained, expected);
            }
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

#[test]
fn revealed_sparse_trie_tracks_reference() {
    for (base_root, nodes, keys, ops) in vectors::REVEALS {
        let base_root = unhex32(base_root);
        let owned = unhex_all(nodes);
        let proof = slices(&owned);
        let mut trie = SparseTrie::from_root(&base_root);
        assert_eq!(trie.root(), base_root);
        for key in *keys {
            trie.reveal(unhex(key).as_slice(), proof.as_slice()).unwrap();
            assert_eq!(trie.root(), base_root);
        }
        apply(&mut trie, ops, 1);
        let mut trie = SparseTrie::from_root(&base_root);
        let mut half: usize = 0;
        for key in *keys {
            if half % 2 == 0 {
                trie.reveal(unhex(key).as_slice(), proof.as_slice()).unwrap();
            }
            half += 1;
        }
        let mut step: usize = 0;
        for (op, key, value, root) in *ops {
            let key = unhex(key);
            trie.reveal(key.as_slice(), proof.as_slice()).unwrap();
            for near in *keys {
                trie.reveal(unhex(near).as_slice(), proof.as_slice()).unwrap();
            }
            if *op == 1 {
                trie.insert(key.as_slice(), unhex(value).as_slice()).unwrap();
            } else {
                assert_eq!(trie.remove(key.as_slice()).unwrap(), value.len() != 0);
            }
            step += 1;
            if step % 9 == 0 || step == ops.len() {
                assert_eq!(trie.root(), unhex32(root));
            }
        }
    }
}

#[test]
fn blinded_sibling_blocks_collapse_without_changing_the_trie() {
    let (root, key, proof) = vectors::BLINDED_COLLAPSE;
    let root = unhex32(root);
    let key = unhex(key);
    let owned = unhex_all(proof);
    let nodes = slices(&owned);
    let mut trie = SparseTrie::from_root(&root);
    assert_eq!(trie.get(key.as_slice()), Err(Error::Blinded));
    assert_eq!(trie.insert(key.as_slice(), &[1]), Err(Error::Blinded));
    assert_eq!(trie.reveal(key.as_slice(), &nodes[..nodes.len() - 1]), Err(Error::ProofIncomplete));
    trie.reveal(key.as_slice(), nodes.as_slice()).unwrap();
    let stored = trie.get(key.as_slice()).unwrap().unwrap().to_vec();
    assert_eq!(verify_proof(&root, key.as_slice(), nodes.as_slice()), Ok(Some(stored.as_slice())));
    assert_eq!(trie.remove(key.as_slice()), Err(Error::Blinded));
    assert_eq!(trie.root(), root);
    assert_eq!(trie.get(key.as_slice()).unwrap().unwrap(), stored.as_slice());
    let mut proof = ProofNodes::new();
    trie.prove(&[key.as_slice()], &mut proof).unwrap();
    let mut retained: Vec<&[u8]> = Vec::new();
    assert!(proof.proof_for(key.as_slice(), &mut retained));
    assert_eq!(retained, nodes);
}
