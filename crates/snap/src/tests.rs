use crate::account;
use crate::account::Account;
use crate::message;
use crate::range::prefix;
use crate::range::shared;
use crate::range::Cell;
use crate::range::Leaves;
use crate::range::Verifier;
use crate::range::NO_CELLS;
use crate::Error;
use trie::HashBuilder;
use trie::NodeRef;

struct Dice {
    state: u64,
}

impl Dice {
    fn new(seed: u64) -> Dice {
        Dice { state: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1 }
    }

    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn fill(&mut self, out: &mut [u8]) {
        let mut index = 0;
        while index < out.len() {
            out[index] = (self.next() >> 24) as u8;
            index += 1;
        }
    }
}

const RANDOM: u8 = 0;
const CLOSE: u8 = 1;

fn account_value(dice: &mut Dice) -> Vec<u8> {
    let mut balance = [0u8; 32];
    let digits = dice.below(12);
    dice.fill(&mut balance[32 - digits..]);
    let mut storage_root = account::EMPTY_ROOT;
    let mut code_hash = account::EMPTY_CODE_HASH;
    if dice.below(3) == 0 {
        dice.fill(&mut storage_root);
        dice.fill(&mut code_hash);
    }
    let entry = Account { nonce: dice.next() >> (8 + dice.below(56)), balance: balance, storage_root: storage_root, code_hash: code_hash };
    let mut out = Vec::new();
    account::encode_full(&entry, &mut out);
    out
}

fn slot_value(dice: &mut Dice) -> Vec<u8> {
    let mut word = [0u8; 32];
    let digits = 1 + dice.below(32);
    dice.fill(&mut word[32 - digits..]);
    if word[32 - digits] == 0 {
        word[32 - digits] = 1;
    }
    let mut out = Vec::new();
    rlp::encode_bytes(&mut out, &word[32 - digits..]);
    out
}

fn make_trie(count: usize, shape: u8, accounts: bool, seed: u64) -> Vec<([u8; 32], Vec<u8>)> {
    let mut dice = Dice::new(seed);
    let mut keys: Vec<[u8; 32]> = Vec::new();
    let mut stem = [0u8; 32];
    dice.fill(&mut stem);
    while keys.len() < count {
        let mut key = [0u8; 32];
        dice.fill(&mut key);
        if shape == CLOSE {
            let keep = [0usize, 3, 15, 28, 30, 31][dice.below(6)];
            key[..keep].copy_from_slice(&stem[..keep]);
            if dice.below(2) == 0 && keep < 31 {
                key[keep] = (stem[keep] & 0xf0) | (key[keep] & 0x0f);
            }
        }
        keys.push(key);
    }
    keys.sort();
    keys.dedup();
    let mut out = Vec::new();
    for key in keys {
        let value = if accounts {
            account_value(&mut dice)
        } else if shape == CLOSE && dice.below(2) == 0 {
            vec![1 + dice.below(0x7f) as u8]
        } else {
            slot_value(&mut dice)
        };
        out.push((key, value));
    }
    out
}

fn prove(pairs: &[([u8; 32], Vec<u8>)], targets: &[[u8; 32]]) -> ([u8; 32], Vec<Vec<u8>>) {
    let slices: Vec<&[u8]> = targets.iter().map(|key| key.as_slice()).collect();
    let mut builder = HashBuilder::new();
    builder.set_proof_targets(slices.as_slice()).unwrap();
    for (key, value) in pairs {
        builder.add_leaf(key.as_slice(), value.as_slice()).unwrap();
    }
    let root = builder.root();
    let mut nodes: Vec<Vec<u8>> = Vec::new();
    for target in targets {
        let mut found: Vec<&[u8]> = Vec::new();
        assert!(builder.proof().proof_for(target.as_slice(), &mut found));
        for node in found {
            if !nodes.iter().any(|known| known.as_slice() == node) {
                nodes.push(node.to_vec());
            }
        }
    }
    (root, nodes)
}

struct Case {
    root: [u8; 32],
    origin: [u8; 32],
    leaves: Leaves,
    proof: Vec<Vec<u8>>,
    more: bool,
}

fn leaves_of(pairs: &[([u8; 32], Vec<u8>)]) -> Leaves {
    let mut leaves = Leaves::new();
    for (key, value) in pairs {
        leaves.push(key, value.as_slice());
    }
    leaves
}

fn honest(pairs: &[([u8; 32], Vec<u8>)], origin: &[u8; 32], take: usize) -> Case {
    let first = pairs.partition_point(|(key, _)| key < origin);
    let end = (first + take).min(pairs.len());
    let mut targets = vec![*origin];
    if end > first {
        targets.push(pairs[end - 1].0);
    }
    let (root, proof) = prove(pairs, targets.as_slice());
    Case { root: root, origin: *origin, leaves: leaves_of(&pairs[first..end]), proof: proof, more: end < pairs.len() }
}

fn check(case: &Case, cut: usize, cells: &mut Vec<Cell>) -> Result<crate::Outcome, Error> {
    let proof: Vec<&[u8]> = case.proof.iter().map(|node| node.as_slice()).collect();
    Verifier::new().verify(&case.root, &case.origin, &case.leaves, proof.as_slice(), cut, cells)
}

#[track_caller]
fn refuse(case: &Case) -> Error {
    let mut cells = Vec::new();
    let outcome = check(case, 2, &mut cells);
    let refused = outcome.unwrap_err();
    assert!(cells.is_empty());
    refused
}

fn stepped(key: &[u8; 32], up: bool) -> [u8; 32] {
    let mut out = *key;
    let mut index = 32;
    while index > 0 {
        index -= 1;
        if up {
            out[index] = out[index].wrapping_add(1);
            if out[index] != 0 {
                break;
            }
        } else {
            out[index] = out[index].wrapping_sub(1);
            if out[index] != 0xff {
                break;
            }
        }
    }
    out
}

fn origins(pairs: &[([u8; 32], Vec<u8>)], dice: &mut Dice, rounds: usize) -> Vec<[u8; 32]> {
    let mut out = vec![[0u8; 32], [0xffu8; 32]];
    if pairs.is_empty() {
        return out;
    }
    out.push(pairs[0].0);
    out.push(stepped(&pairs[pairs.len() - 1].0, true));
    out.push(pairs[pairs.len() - 1].0);
    let mut round = 0;
    while round < rounds {
        let at = dice.below(pairs.len());
        out.push(pairs[at].0);
        out.push(stepped(&pairs[at].0, true));
        out.push(stepped(&pairs[at].0, false));
        let mut free = [0u8; 32];
        dice.fill(&mut free);
        out.push(free);
        let mut near = pairs[at].0;
        near[20 + dice.below(12)] ^= 1 << dice.below(8);
        out.push(near);
        round += 1;
    }
    out
}

fn bytes_of(node: &NodeRef) -> Vec<u8> {
    let mut out = Vec::new();
    node.encode(&mut out);
    out
}

fn oracle_cell(group: &[([u8; 32], Vec<u8>)], cut: usize) -> (Vec<u8>, bool) {
    let mut builder = HashBuilder::new();
    for (key, value) in group {
        builder.add_leaf(key.as_slice(), value.as_slice()).unwrap();
    }
    let node = builder.finish_subtrie(cut).unwrap();
    let branch = group.len() > 1 && shared(&group[0].0, &group[group.len() - 1].0) == cut;
    (bytes_of(&node), branch)
}

fn check_cells(pairs: &[([u8; 32], Vec<u8>)], case: &Case, cut: usize, cells: &[Cell], outcome: &crate::Outcome) {
    let count = case.leaves.len();
    assert!(outcome.head <= outcome.tail && outcome.tail <= count);
    let mut covered = outcome.head;
    let mut last: Option<u64> = None;
    for cell in cells {
        if let Some(before) = last {
            assert!(before < cell.prefix);
        }
        last = Some(cell.prefix);
        let group: Vec<([u8; 32], Vec<u8>)> = pairs.iter().filter(|(key, _)| prefix(key, cut) == cell.prefix).cloned().collect();
        assert_eq!(group.len(), cell.leaves as usize);
        assert_eq!(case.leaves.keys[covered], group[0].0);
        let (node, branch) = oracle_cell(group.as_slice(), cut);
        assert_eq!(bytes_of(&cell.node), node);
        assert_eq!(cell.branch, branch);
        covered += group.len();
    }
    assert_eq!(covered, outcome.tail);
    let mut index = 0;
    while index < count {
        if index < outcome.head || index >= outcome.tail {
            let own = prefix(&case.leaves.keys[index], cut);
            assert!(own == prefix(&case.origin, cut) || own == prefix(&case.leaves.keys[count - 1], cut));
            assert!(!cells.iter().any(|cell| cell.prefix == own));
        }
        index += 1;
    }
    if count > 0 {
        let low = prefix(&case.origin, cut);
        let high = prefix(&case.leaves.keys[count - 1], cut);
        for (key, _) in pairs {
            let own = prefix(key, cut);
            if own > low && own < high {
                assert!(cells.iter().any(|cell| cell.prefix == own));
            }
        }
    }
}

fn tries() -> Vec<Vec<([u8; 32], Vec<u8>)>> {
    let mut out = Vec::new();
    let mut seed = 1u64;
    for count in [0usize, 1, 2, 3, 5, 16, 17, 40, 300, 2500] {
        for shape in [RANDOM, CLOSE] {
            for accounts in [true, false] {
                out.push(make_trie(count, shape, accounts, seed));
                seed += 1;
            }
        }
    }
    out
}

#[test]
fn honest_ranges_are_accepted_with_their_cells() {
    let mut dice = Dice::new(77);
    let mut checked = 0usize;
    for pairs in tries() {
        let rounds = if pairs.len() > 1000 { 3 } else { 6 };
        for origin in origins(pairs.as_slice(), &mut dice, rounds) {
            for take in [0usize, 1, 2, 7, 60, 100_000] {
                let case = honest(pairs.as_slice(), &origin, take);
                let empty_is_true = pairs.partition_point(|(key, _)| key < &origin) == pairs.len();
                if take == 0 && !empty_is_true {
                    continue;
                }
                for cut in [NO_CELLS, 0, 1, 2, 3, 5] {
                    let mut cells = Vec::new();
                    let outcome = check(&case, cut, &mut cells).unwrap();
                    assert_eq!(outcome.more, case.more);
                    if cut != NO_CELLS {
                        check_cells(pairs.as_slice(), &case, cut, cells.as_slice(), &outcome);
                    } else {
                        assert!(cells.is_empty());
                    }
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 5000);
}

#[test]
fn a_large_trie_in_consecutive_ranges_gives_every_cell_once() {
    let pairs = make_trie(20_000, RANDOM, true, 4242);
    let (root, _) = prove(pairs.as_slice(), &[]);
    let cut = 3;
    let mut verifier = Verifier::new();
    let mut origin = [0u8; 32];
    let mut at = 0usize;
    let mut seen: Vec<u64> = Vec::new();
    let mut open: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let mut dice = Dice::new(5);
    loop {
        let take = 1 + dice.below(900);
        let case = honest(pairs.as_slice(), &origin, take);
        assert_eq!(case.root, root);
        let proof: Vec<&[u8]> = case.proof.iter().map(|node| node.as_slice()).collect();
        let mut cells = Vec::new();
        let outcome = verifier.verify(&root, &origin, &case.leaves, proof.as_slice(), cut, &mut cells).unwrap();
        let count = case.leaves.len();
        let mut index = 0;
        while index < outcome.head {
            if !open.is_empty() && prefix(&open[0].0, cut) != prefix(&case.leaves.keys[index], cut) {
                seen.push(prefix(&open[0].0, cut));
                open.clear();
            }
            open.push((case.leaves.keys[index], case.leaves.value(index).to_vec()));
            index += 1;
        }
        if outcome.tail > outcome.head || !cells.is_empty() {
            if !open.is_empty() {
                seen.push(prefix(&open[0].0, cut));
                open.clear();
            }
        }
        for cell in cells.iter() {
            seen.push(cell.prefix);
        }
        index = outcome.tail;
        while index < count {
            if !open.is_empty() && prefix(&open[0].0, cut) != prefix(&case.leaves.keys[index], cut) {
                seen.push(prefix(&open[0].0, cut));
                open.clear();
            }
            open.push((case.leaves.keys[index], case.leaves.value(index).to_vec()));
            index += 1;
        }
        at += count;
        if !outcome.more {
            break;
        }
        origin = stepped(&case.leaves.keys[count - 1], true);
    }
    if !open.is_empty() {
        seen.push(prefix(&open[0].0, cut));
    }
    assert_eq!(at, pairs.len());
    let mut expected: Vec<u64> = pairs.iter().map(|(key, _)| prefix(key, cut)).collect();
    expected.dedup();
    assert_eq!(seen, expected);
    assert!(verifier.leaves_hashed >= pairs.len() as u64);
}

fn without(case: &Case, index: usize) -> Leaves {
    let mut leaves = Leaves::new();
    let mut at = 0;
    while at < case.leaves.len() {
        if at != index {
            leaves.push(&case.leaves.keys[at], case.leaves.value(at));
        }
        at += 1;
    }
    leaves
}

fn lies(pairs: &[([u8; 32], Vec<u8>)], case: &Case, dice: &mut Dice, counts: &mut [usize; 16]) {
    let count = case.leaves.len();
    let mut cells = Vec::new();
    check(case, 2, &mut cells).unwrap();
    if count >= 3 {
        let lie = Case { root: case.root, origin: case.origin, leaves: without(case, 1 + dice.below(count - 2)), proof: case.proof.clone(), more: case.more };
        assert_eq!(refuse(&lie), Error::Root);
        counts[0] += 1;
    }
    if count >= 2 {
        let lie = Case { root: case.root, origin: case.origin, leaves: without(case, 0), proof: case.proof.clone(), more: case.more };
        assert_eq!(refuse(&lie), Error::Root);
        counts[1] += 1;
        let lie = Case { root: case.root, origin: case.origin, leaves: without(case, count - 1), proof: case.proof.clone(), more: case.more };
        let mut cells = Vec::new();
        match check(&lie, 2, &mut cells) {
            Ok(outcome) => {
                assert!(outcome.more);
                let shorter = honest(pairs, &case.origin, count - 1);
                assert!(shorter.proof.len() <= case.proof.len());
            }
            Err(refused) => {
                assert!(refused == Error::Root || refused == Error::Stray || refused == Error::MissingNode, "{:?}", refused);
                counts[2] += 1;
            }
        }
    }
    if count >= 1 {
        let at = dice.below(count);
        let mut leaves = Leaves::new();
        let mut index = 0;
        while index < count {
            let mut value = case.leaves.value(index).to_vec();
            if index == at {
                let spot = dice.below(value.len());
                value[spot] ^= 1 << dice.below(8);
            }
            leaves.push(&case.leaves.keys[index], value.as_slice());
            index += 1;
        }
        let lie = Case { root: case.root, origin: case.origin, leaves: leaves, proof: case.proof.clone(), more: case.more };
        assert_eq!(refuse(&lie), Error::Root);
        counts[3] += 1;

        let mut root = case.root;
        root[dice.below(32)] ^= 1 << dice.below(8);
        let lie = Case { root: root, origin: case.origin, leaves: leaves_of(&[]), proof: case.proof.clone(), more: case.more };
        let mut wrong = lie;
        wrong.leaves = without(case, usize::MAX);
        let refused = refuse(&wrong);
        assert!(refused == Error::MissingNode || refused == Error::Root);
        counts[4] += 1;

        let mut proof = case.proof.clone();
        let stranger = make_trie(40, RANDOM, true, dice.next());
        let (_, other) = prove(stranger.as_slice(), &[stranger[7].0]);
        proof.push(other[other.len() - 1].clone());
        let lie = Case { root: case.root, origin: case.origin, leaves: without(case, usize::MAX), proof: proof, more: case.more };
        if case.proof.is_empty() {
            assert!(refuse(&lie) == Error::MissingNode);
        } else {
            let mut plain = Vec::new();
            let mut padded = Vec::new();
            let bare = check(case, 2, &mut plain).unwrap();
            let outcome = check(&lie, 2, &mut padded).unwrap();
            assert!(outcome.more == bare.more && padded.len() == plain.len());
        }
        counts[5] += 1;

        let lie = Case { root: case.root, origin: case.origin, leaves: Leaves::new(), proof: prove(pairs, &[case.origin]).1, more: false };
        assert_eq!(refuse(&lie), Error::Root);
        counts[6] += 1;

        let at = dice.below(count);
        let mut leaves = Leaves::new();
        let mut index = 0;
        while index < count {
            let mut key = case.leaves.keys[index];
            if index == at {
                key[31] ^= 0x10;
            }
            leaves.push(&key, case.leaves.value(index));
            index += 1;
        }
        let lie = Case { root: case.root, origin: case.origin, leaves: leaves, proof: case.proof.clone(), more: case.more };
        let refused = refuse(&lie);
        assert!(refused == Error::Root || refused == Error::Order || refused == Error::BeforeOrigin || refused == Error::Stray || refused == Error::MissingNode, "{:?}", refused);
        counts[7] += 1;

        if !case.proof.is_empty() {
            let gone = dice.below(case.proof.len());
            let mut proof = case.proof.clone();
            proof.remove(gone);
            if !(proof.is_empty() && count == pairs.len()) {
                let lie = Case { root: case.root, origin: case.origin, leaves: without(case, usize::MAX), proof: proof, more: case.more };
                let refused = refuse(&lie);
                assert!(refused == Error::MissingNode || refused == Error::Root, "{:?}", refused);
                counts[8] += 1;
            }

            let hit = dice.below(case.proof.len());
            let mut proof = case.proof.clone();
            let spot = dice.below(proof[hit].len());
            proof[hit][spot] ^= 1 << dice.below(8);
            let lie = Case { root: case.root, origin: case.origin, leaves: without(case, usize::MAX), proof: proof, more: case.more };
            let refused = refuse(&lie);
            assert!(refused == Error::MissingNode || refused == Error::Root, "{:?}", refused);
            counts[9] += 1;
        }
    }
    let first = pairs.partition_point(|(key, _)| key < &case.origin);
    if first > 0 && count >= 1 {
        let mut leaves = Leaves::new();
        leaves.push(&pairs[first - 1].0, pairs[first - 1].1.as_slice());
        let mut index = 0;
        while index < count {
            leaves.push(&case.leaves.keys[index], case.leaves.value(index));
            index += 1;
        }
        let lie = Case { root: case.root, origin: case.origin, leaves: leaves, proof: case.proof.clone(), more: case.more };
        assert_eq!(refuse(&lie), Error::BeforeOrigin);
        counts[10] += 1;
    }
    if count >= 2 {
        let mut leaves = Leaves::new();
        leaves.push(&case.leaves.keys[1], case.leaves.value(1));
        leaves.push(&case.leaves.keys[0], case.leaves.value(0));
        let mut index = 2;
        while index < count {
            leaves.push(&case.leaves.keys[index], case.leaves.value(index));
            index += 1;
        }
        let lie = Case { root: case.root, origin: case.origin, leaves: leaves, proof: case.proof.clone(), more: case.more };
        let refused = refuse(&lie);
        assert!(refused == Error::Order || refused == Error::BeforeOrigin);
        counts[11] += 1;

        let mut leaves = Leaves::new();
        leaves.push(&case.leaves.keys[0], case.leaves.value(0));
        let mut index = 0;
        while index < count {
            leaves.push(&case.leaves.keys[index], case.leaves.value(index));
            index += 1;
        }
        let lie = Case { root: case.root, origin: case.origin, leaves: leaves, proof: case.proof.clone(), more: case.more };
        assert_eq!(refuse(&lie), Error::Order);
        counts[12] += 1;
    }
    if count >= 1 && count < pairs.len() && !case.proof.is_empty() {
        let lie = Case { root: case.root, origin: case.origin, leaves: without(case, usize::MAX), proof: Vec::new(), more: false };
        assert_eq!(refuse(&lie), Error::Root);
        counts[13] += 1;
    }
    if count >= 1 {
        let mut extra = case.leaves.keys[count - 1];
        extra = stepped(&extra, true);
        if first + count >= pairs.len() || pairs[first + count].0 != extra {
            let mut leaves = without(case, usize::MAX);
            leaves.push(&extra, case.leaves.value(count - 1));
            let lie = Case { root: case.root, origin: case.origin, leaves: leaves, proof: case.proof.clone(), more: case.more };
            let refused = refuse(&lie);
            assert!(refused == Error::Root || refused == Error::Stray || refused == Error::MissingNode, "{:?}", refused);
            counts[14] += 1;
        }
        let mut leaves = Leaves::new();
        let mut index = 0;
        while index < count {
            if index == count / 2 {
                leaves.seal(&case.leaves.keys[index]);
            } else {
                leaves.push(&case.leaves.keys[index], case.leaves.value(index));
            }
            index += 1;
        }
        let lie = Case { root: case.root, origin: case.origin, leaves: leaves, proof: case.proof.clone(), more: case.more };
        assert_eq!(refuse(&lie), Error::EmptyValue);
        counts[15] += 1;
    }
}

#[test]
fn every_kind_of_lie_is_refused_and_a_stray_node_in_a_proof_is_not_one() {
    let mut dice = Dice::new(909);
    let mut counts = [0usize; 16];
    for pairs in tries() {
        if pairs.is_empty() {
            continue;
        }
        let rounds = if pairs.len() > 1000 { 1 } else { 4 };
        for origin in origins(pairs.as_slice(), &mut dice, rounds) {
            for take in [1usize, 2, 3, 9, 70, 100_000] {
                let case = honest(pairs.as_slice(), &origin, take);
                if case.leaves.len() == 0 {
                    continue;
                }
                lies(pairs.as_slice(), &case, &mut dice, &mut counts);
            }
        }
    }
    for count in counts {
        assert!(count >= 50, "{:?}", counts);
    }
}

#[test]
fn a_proof_for_another_origin_does_not_serve() {
    let pairs = make_trie(500, RANDOM, false, 31);
    let mut dice = Dice::new(8);
    let mut refused = 0;
    let mut round = 0;
    while round < 200 {
        let at = 1 + dice.below(pairs.len() - 40);
        let case = honest(pairs.as_slice(), &pairs[at].0, 20);
        let earlier = pairs[at - 1].0;
        let lie = Case { root: case.root, origin: earlier, leaves: without(&case, usize::MAX), proof: case.proof.clone(), more: case.more };
        let mut cells = Vec::new();
        match check(&lie, NO_CELLS, &mut cells) {
            Ok(_) => panic!("accepted a range that skips a leaf"),
            Err(_) => refused += 1,
        }
        round += 1;
    }
    assert_eq!(refused, 200);
}

#[test]
fn a_whole_trie_from_key_zero_is_accepted_with_the_proofs_of_its_two_ends() {
    let mut checked = 0;
    for count in [1usize, 2, 17, 300] {
        for accounts in [true, false] {
            let pairs = make_trie(count, RANDOM, accounts, 500 + count as u64);
            let case = honest(pairs.as_slice(), &[0u8; 32], count);
            assert!(!case.proof.is_empty() && case.leaves.len() == count && !case.more);
            for cut in [NO_CELLS, 0, 2] {
                let mut cells = Vec::new();
                let outcome = check(&case, cut, &mut cells).unwrap();
                assert!(!outcome.more);
                let fewer = Case { root: case.root, origin: case.origin, leaves: without(&case, count / 2), proof: case.proof.clone(), more: false };
                assert!(check(&fewer, cut, &mut cells).is_err());
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 24);
}

#[test]
fn an_empty_trie_after_a_range_with_cells_has_no_cells_at_no_place() {
    let pairs = make_trie(300, RANDOM, false, 41);
    let case = honest(pairs.as_slice(), &[0u8; 32], 200);
    let proof: Vec<&[u8]> = case.proof.iter().map(|node| node.as_slice()).collect();
    let mut verifier = Verifier::new();
    let mut cells = Vec::new();
    let outcome = verifier.verify(&case.root, &case.origin, &case.leaves, proof.as_slice(), 1, &mut cells).unwrap();
    assert!(outcome.head < outcome.tail && !cells.is_empty());
    let given = cells.len();
    let (root, _) = prove(&[], &[[0u8; 32]]);
    let outcome = verifier.verify(&root, &[0u8; 32], &Leaves::new(), &[], 1, &mut cells).unwrap();
    assert!(!outcome.more && cells.len() == given);
    assert_eq!((outcome.head, outcome.tail), (0, 0));
}

#[test]
fn twice_the_same_node_is_tolerated_and_too_many_are_not() {
    let pairs = make_trie(300, RANDOM, true, 12);
    let case = honest(pairs.as_slice(), &pairs[100].0, 30);
    let mut proof = case.proof.clone();
    proof.push(case.proof[0].clone());
    let twice = Case { root: case.root, origin: case.origin, leaves: without(&case, usize::MAX), proof: proof, more: case.more };
    let mut cells = Vec::new();
    assert_eq!(check(&twice, NO_CELLS, &mut cells).unwrap().more, true);
    let mut proof = Vec::new();
    while proof.len() <= crate::range::MAX_PROOF_NODES {
        proof.push(case.proof[proof.len() % case.proof.len()].clone());
    }
    let many = Case { root: case.root, origin: case.origin, leaves: without(&case, usize::MAX), proof: proof, more: case.more };
    assert_eq!(check(&many, NO_CELLS, &mut cells), Err(Error::TooManyNodes));
}

#[test]
fn slim_accounts_round_trip_and_reject_what_is_not_one() {
    let mut dice = Dice::new(3);
    let mut round = 0;
    while round < 2000 {
        let full = account_value(&mut dice);
        let entry = account::decode(full.as_slice()).unwrap();
        let mut slim = Vec::new();
        account::encode_slim(&entry, &mut slim);
        assert!(slim.len() <= full.len());
        assert_eq!(account::decode(slim.as_slice()).unwrap(), entry);
        let mut again = Vec::new();
        account::encode_full(&entry, &mut again);
        assert_eq!(again, full);
        if !entry.has_code() && !entry.has_storage() {
            assert!(slim.len() + 64 == full.len() || slim.len() + 65 == full.len());
            assert!(slim.len() < 56);
        }
        let mut cut = full.clone();
        cut.pop();
        assert!(account::decode(cut.as_slice()).is_err());
        round += 1;
    }
    assert_eq!(account::EMPTY_CODE_HASH, keccak::keccak256(&[]));
    assert_eq!(account::EMPTY_ROOT, keccak::keccak256(&[0x80]));
    let mut five = Vec::new();
    let marker = rlp::begin_list(&mut five);
    for _ in 0..5 {
        rlp::encode_u64(&mut five, 1);
    }
    rlp::end_list(&mut five, marker);
    assert!(account::decode(five.as_slice()).is_err());
    let mut short = Vec::new();
    let marker = rlp::begin_list(&mut short);
    rlp::encode_u64(&mut short, 1);
    rlp::encode_u64(&mut short, 1);
    rlp::encode_bytes(&mut short, &[7u8; 31]);
    rlp::encode_bytes(&mut short, &[]);
    rlp::end_list(&mut short, marker);
    assert_eq!(account::decode(short.as_slice()), Err(Error::HashLength));
}

fn asked(fields: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    let mut wire = Vec::new();
    let marker = rlp::begin_list(&mut wire);
    fields(&mut wire);
    rlp::end_list(&mut wire, marker);
    wire
}

#[test]
fn requests_hold_their_fields_and_no_more() {
    let hash = [5u8; 32];
    let accounts = |out: &mut Vec<u8>, more: bool| {
        rlp::encode_u64(out, 7);
        for _ in 0..3 {
            rlp::encode_bytes(out, &hash);
        }
        rlp::encode_u64(out, 100);
        if more {
            rlp::encode_u64(out, 1);
        }
    };
    assert!(message::decode_get_account_range(&asked(|out| accounts(out, false))).is_ok());
    assert_eq!(message::decode_get_account_range(&asked(|out| accounts(out, true))).err(), Some(Error::TrailingField));
    let slots = |out: &mut Vec<u8>, more: bool| {
        rlp::encode_u64(out, 7);
        rlp::encode_bytes(out, &hash);
        let list = rlp::begin_list(out);
        rlp::encode_bytes(out, &hash);
        rlp::end_list(out, list);
        rlp::encode_bytes(out, &[]);
        rlp::encode_bytes(out, &[]);
        rlp::encode_u64(out, 100);
        if more {
            rlp::encode_bytes(out, &[]);
        }
    };
    assert!(message::decode_get_storage_ranges(&asked(|out| slots(out, false))).is_ok());
    assert_eq!(message::decode_get_storage_ranges(&asked(|out| slots(out, true))).err(), Some(Error::TrailingField));
    let codes = |out: &mut Vec<u8>, more: bool| {
        rlp::encode_u64(out, 7);
        let list = rlp::begin_list(out);
        rlp::encode_bytes(out, &hash);
        rlp::end_list(out, list);
        rlp::encode_u64(out, 100);
        if more {
            rlp::encode_list_header(out, 0);
        }
    };
    assert!(message::decode_hash_request(&asked(|out| codes(out, false))).is_ok());
    assert_eq!(message::decode_hash_request(&asked(|out| codes(out, true))).err(), Some(Error::TrailingField));
}

#[test]
fn a_header_request_says_its_skip_and_its_way() {
    let headers = |skip: u64, way: u64| {
        asked(|out| {
            rlp::encode_u64(out, 7);
            let inner = rlp::begin_list(out);
            rlp::encode_bytes(out, &[5u8; 32]);
            rlp::encode_u64(out, 9);
            rlp::encode_u64(out, skip);
            rlp::encode_u64(out, way);
            rlp::end_list(out, inner);
        })
    };
    for (skip, way) in [(0, 0), (0, 1), (3, 1)] {
        let request = message::decode_get_headers(&headers(skip, way)).unwrap();
        assert_eq!((request.request_id, request.count, request.skip, request.reverse), (7, 9, skip, way == 1));
    }
    assert!(message::decode_get_headers(&headers(0, 2)).is_err());
    let mut wire = Vec::new();
    message::encode_get_headers(7, &[5u8; 32], 9, true, &mut wire);
    assert_eq!(wire, headers(0, 1));
}

#[test]
fn messages_round_trip() {
    let request = message::GetAccountRange { request_id: 77, root: [1u8; 32], origin: [2u8; 32], limit: [0xffu8; 32], bytes: 524_288 };
    let mut wire = Vec::new();
    message::encode_get_account_range(&request, &mut wire);
    assert_eq!(message::decode_get_account_range(wire.as_slice()).unwrap(), request);
    assert_eq!(message::request_id_of(wire.as_slice()).unwrap(), 77);
    assert!(message::decode_get_account_range(&wire[..wire.len() - 1]).is_err());

    let mut wire = Vec::new();
    let (marker, list) = message::begin_entries(9, &mut wire);
    message::put_entry(&mut wire, &[3u8; 32], b"abc");
    message::put_entry(&mut wire, &[4u8; 32], b"");
    let mut slim = Vec::new();
    account::encode_slim(&Account { nonce: 3, balance: [0u8; 32], storage_root: account::EMPTY_ROOT, code_hash: account::EMPTY_CODE_HASH }, &mut slim);
    message::put_account(&mut wire, &[5u8; 32], slim.as_slice());
    rlp::end_list(&mut wire, list);
    message::put_blobs(&mut wire, &[b"node one".as_slice(), b"node two".as_slice()]);
    rlp::end_list(&mut wire, marker);
    let reply = message::decode_account_range(wire.as_slice()).unwrap();
    assert_eq!(reply.request_id, 9);
    let mut accounts = reply.accounts;
    assert_eq!(accounts.next().unwrap().unwrap(), ([3u8; 32], b"abc".as_slice()));
    assert_eq!(accounts.next().unwrap().unwrap(), ([4u8; 32], b"".as_slice()));
    let (hash, body) = accounts.next().unwrap().unwrap();
    assert_eq!((hash, body), ([5u8; 32], slim.as_slice()));
    assert_eq!(account::decode(body).unwrap().nonce, 3);
    assert!(accounts.next().is_none());
    let mut nodes = Vec::new();
    reply.proof.collect(&mut nodes).unwrap();
    assert_eq!(nodes, vec![b"node one".as_slice(), b"node two".as_slice()]);

    let accounts = [[5u8; 32], [6u8; 32]];
    for (origin, limit) in [(None, None), (Some([7u8; 32]), Some([8u8; 32]))] {
        let request = message::GetStorageRanges { request_id: 4, root: [9u8; 32], accounts: &accounts, origin: origin, limit: limit, bytes: 1000 };
        let mut wire = Vec::new();
        message::encode_get_storage_ranges(&request, &mut wire);
        let decoded = message::decode_get_storage_ranges(wire.as_slice()).unwrap();
        assert_eq!(decoded.request_id, 4);
        assert_eq!(decoded.root, [9u8; 32]);
        assert_eq!(decoded.origin, origin.unwrap_or([0u8; 32]));
        assert_eq!(decoded.limit, limit.unwrap_or([0xffu8; 32]));
        assert_eq!(decoded.bytes, 1000);
        let mut hashes = decoded.accounts;
        assert_eq!(hashes.next().unwrap().unwrap(), [5u8; 32]);
        assert_eq!(hashes.next().unwrap().unwrap(), [6u8; 32]);
        assert!(hashes.next().is_none());
    }

    let mut wire = Vec::new();
    message::encode_hash_request(12, &accounts, 2_000_000, &mut wire);
    let decoded = message::decode_hash_request(wire.as_slice()).unwrap();
    assert_eq!((decoded.request_id, decoded.bytes), (12, 2_000_000));

    let mut wire = Vec::new();
    message::encode_blobs(5, &[b"code".as_slice(), b"".as_slice()], &mut wire);
    let decoded = message::decode_byte_codes(wire.as_slice()).unwrap();
    let mut codes = Vec::new();
    decoded.codes.collect(&mut codes).unwrap();
    assert_eq!(codes, vec![b"code".as_slice(), b"".as_slice()]);

    let mut list = Vec::new();
    let marker = rlp::begin_list(&mut list);
    rlp::encode_bytes(&mut list, &[1u8; 20]);
    rlp::end_list(&mut list, marker);
    let mut wire = Vec::new();
    message::encode_block_access_lists(6, &[list.as_slice(), b"".as_slice(), list.as_slice()], &mut wire);
    let decoded = message::decode_block_access_lists(wire.as_slice()).unwrap();
    let mut lists = decoded.lists;
    assert_eq!(lists.next().unwrap().unwrap(), list.as_slice());
    assert_eq!(lists.next().unwrap().unwrap().len(), 0);
    assert_eq!(lists.next().unwrap().unwrap(), list.as_slice());
    assert!(lists.next().is_none());

    for code in [message::ACCOUNT_RANGE, message::STORAGE_RANGES, message::BYTE_CODES, message::BLOCK_ACCESS_LISTS] {
        let mut wire = Vec::new();
        message::encode_empty_reply(code, 3, &mut wire);
        assert_eq!(message::request_id_of(wire.as_slice()).unwrap(), 3);
        if code == message::ACCOUNT_RANGE {
            assert!(message::decode_account_range(wire.as_slice()).unwrap().accounts.next().is_none());
        } else if code == message::STORAGE_RANGES {
            assert!(message::decode_storage_ranges(wire.as_slice()).unwrap().slots.next().is_none());
        } else if code == message::BYTE_CODES {
            assert!(message::decode_byte_codes(wire.as_slice()).unwrap().codes.next().is_none());
        } else {
            assert!(message::decode_block_access_lists(wire.as_slice()).unwrap().lists.next().is_none());
        }
    }
    assert_eq!(message::message_count(1), 8);
    assert_eq!(message::message_count(2), 10);
}

use crate::mock;
use crate::mock::World;
use crate::stream::depth_for;
use crate::stream::lane_of;
use crate::sync::Config;
use crate::sync::Dropped;
use crate::sync::Engine;
use crate::sync::Fault;
use crate::sync::LargeResume;
use crate::sync::LargeStart;
use crate::sync::Order;
use crate::sync::Pivot;
use crate::sync::Plan;
use crate::sync::Resume;
use crate::work::slot_value as word_of;
use crate::work::Rules;
use crate::work::Worker;
use keyed::HashMap;

struct LargeBook {
    start: LargeStart,
    cells: Vec<Vec<Cell>>,
    last_key: Vec<Option<[u8; 32]>>,
    closed: Vec<bool>,
    part_slots: Vec<u64>,
    part_bytes: Vec<u64>,
    done: Option<(u64, u64)>,
}

struct Shelf {
    plan: Option<Plan>,
    accounts: HashMap<[u8; 32], Account>,
    slots: HashMap<([u8; 32], [u8; 32]), [u8; 32]>,
    codes: HashMap<[u8; 32], usize>,
    shard_cells: Vec<Vec<Cell>>,
    shard_last: Vec<Option<[u8; 32]>>,
    sealed: Vec<bool>,
    owed: Vec<[u8; 32]>,
    storage_cells: HashMap<[u8; 32], (usize, usize, Vec<Cell>)>,
    larges: Vec<LargeBook>,
    headers: Vec<(u64, [u8; 32])>,
    lists: HashMap<u64, Vec<u8>>,
    pivots_used: Vec<u64>,
    naive: bool,
}

impl Shelf {
    fn new() -> Shelf {
        Shelf {
            plan: None,
            accounts: HashMap::default(),
            slots: HashMap::default(),
            codes: HashMap::default(),
            shard_cells: Vec::new(),
            shard_last: Vec::new(),
            sealed: Vec::new(),
            owed: Vec::new(),
            storage_cells: HashMap::default(),
            larges: Vec::new(),
            headers: Vec::new(),
            lists: HashMap::default(),
            pivots_used: Vec::new(),
            naive: false,
        }
    }

    fn lay_out(&mut self, plan: Plan) {
        self.plan = Some(plan);
        let count = 1usize << plan.shard_bits;
        while self.shard_cells.len() < count {
            self.shard_cells.push(Vec::new());
            self.shard_last.push(None);
            self.sealed.push(false);
        }
    }

    fn touched(&mut self, world: &World, number: u64) {
        for touch in world.block(number).touches.iter() {
            match &touch.account {
                Some(value) => {
                    self.accounts.insert(touch.key, *value);
                }
                None => {
                    self.accounts.remove(&touch.key);
                    let key = touch.key;
                    self.slots.retain(|place, _| place.0 != key);
                }
            }
            for slot in touch.slots.iter() {
                if slot.value == [0u8; 32] || touch.account.is_none() {
                    self.slots.remove(&(touch.key, slot.key));
                } else {
                    self.slots.insert((touch.key, slot.key), slot.value);
                }
            }
            if let Some(code) = &touch.code {
                self.codes.insert(keccak::keccak256(code.as_slice()), code.len());
            }
        }
    }

    fn apply(&mut self, world: &World, order: Order) {
        match order {
            Order::Plan(plan) => {
                assert!(self.plan.is_none());
                self.lay_out(plan);
            }
            Order::Batch(batch) => {
                let plan = self.plan.unwrap();
                let shard = batch.shard as usize;
                assert!(!self.sealed[shard]);
                assert_eq!(batch.keys.len(), batch.accounts.len());
                if !self.pivots_used.contains(&batch.pivot) {
                    self.pivots_used.push(batch.pivot);
                }
                for index in 0..batch.keys.len() {
                    let key = batch.keys[index];
                    assert_eq!(lane_of(&key, plan.shard_bits), batch.shard);
                    if let Some(last) = self.shard_last[shard] {
                        assert!(last < key);
                    }
                    self.shard_last[shard] = Some(key);
                    assert!(self.accounts.insert(key, batch.accounts[index]).is_none() || self.naive);
                }
                let mut covered = vec![false; batch.keys.len()];
                for storage in batch.storages.iter() {
                    let key = batch.keys[storage.account];
                    assert!(batch.accounts[storage.account].has_storage() && !covered[storage.account]);
                    covered[storage.account] = true;
                    assert!(storage.slots.len() > 0);
                    for index in 0..storage.slots.len() {
                        if index > 0 {
                            assert!(storage.slots.keys[index - 1] < storage.slots.keys[index]);
                        }
                        let value = word_of(storage.slots.value(index)).unwrap();
                        assert!(self.slots.insert((key, storage.slots.keys[index]), value).is_none() || self.naive);
                    }
                    assert!(self.storage_cells.insert(key, (storage.depth as usize, storage.slots.len(), storage.cells.clone())).is_none());
                }
                for (index, id) in batch.larges.iter() {
                    assert!(!covered[*index]);
                    covered[*index] = true;
                    assert_eq!(self.larges[*id as usize].start.account, batch.keys[*index]);
                }
                for index in 0..batch.keys.len() {
                    assert_eq!(covered[index], batch.accounts[index].has_storage());
                }
                for cell in batch.cells.iter() {
                    if let Some(last) = self.shard_cells[shard].last() {
                        assert!(last.prefix < cell.prefix);
                    }
                    self.shard_cells[shard].push(*cell);
                }
            }
            Order::Seal { shard, owed } => {
                assert!(!self.sealed[shard as usize]);
                self.sealed[shard as usize] = true;
                self.owed.extend_from_slice(owed.as_slice());
            }
            Order::Large(start) => {
                assert_eq!(start.id as usize, self.larges.len());
                let parts = 1usize << start.part_bits;
                self.larges.push(LargeBook {
                    start: start,
                    cells: vec![Vec::new(); parts],
                    last_key: vec![None; parts],
                    closed: vec![false; parts],
                    part_slots: vec![0; parts],
                    part_bytes: vec![0; parts],
                    done: None,
                });
            }
            Order::Part(part) => {
                let book = &mut self.larges[part.large as usize];
                let at = part.part as usize;
                assert!(!book.closed[at] && book.done.is_none());
                let account = book.start.account;
                for index in 0..part.slots.len() {
                    let key = part.slots.keys[index];
                    assert_eq!(lane_of(&key, book.start.part_bits), part.part as u64);
                    if let Some(last) = book.last_key[at] {
                        assert!(last < key);
                    }
                    book.last_key[at] = Some(key);
                    let value = word_of(part.slots.value(index)).unwrap();
                    assert!(self.slots.insert((account, key), value).is_none());
                    book.part_bytes[at] += 32 + part.slots.value(index).len() as u64;
                }
                book.part_slots[at] += part.slots.len() as u64;
                for cell in part.cells.iter() {
                    if let Some(last) = book.cells[at].last() {
                        assert!(last.prefix < cell.prefix);
                    }
                    book.cells[at].push(*cell);
                }
                book.closed[at] = part.last;
            }
            Order::LargeDone { id, slots, bytes } => {
                let book = &mut self.larges[id as usize];
                assert!(book.closed.iter().all(|closed| *closed));
                assert_eq!(book.part_slots.iter().sum::<u64>(), slots);
                assert_eq!(book.part_bytes.iter().sum::<u64>(), bytes);
                book.done = Some((slots, bytes));
            }
            Order::Code { hash, code } => {
                assert_eq!(keccak::keccak256(code.as_slice()), hash);
                assert!(self.codes.insert(hash, code.len()).is_none());
            }
            Order::Header { number, hash, raw } => {
                assert_eq!(keccak::keccak256(raw.as_slice()), hash);
                assert_eq!(world.block(number).hash, hash);
                self.headers.push((number, hash));
            }
            Order::List { number, hash, raw } => {
                assert_eq!(world.block(number).hash, hash);
                assert_eq!(world.block(number).list, raw);
                assert!(self.lists.insert(number, raw).is_none());
                if self.naive {
                    self.touched(world, number);
                }
            }
        }
    }

    fn replay(&mut self, world: &World, last: u64) {
        let first = self.plan.unwrap().first.number;
        for number in first + 1..=last {
            assert!(self.lists.contains_key(&number), "list {} is missing", number);
            self.touched(world, number);
        }
    }

    fn differences(&self, world: &World, number: u64) -> usize {
        let block = world.block(number);
        let mut wrong = 0usize;
        let mut slots = 0usize;
        for entry in block.entries.iter() {
            if self.accounts.get(&entry.key) != Some(&entry.account) {
                wrong += 1;
            }
            for slot in entry.slots.iter() {
                slots += 1;
                if self.slots.get(&(entry.key, slot.key)) != Some(&slot.value) {
                    wrong += 1;
                }
            }
            if entry.account.has_code() && !self.codes.contains_key(&entry.account.code_hash) {
                wrong += 1;
            }
        }
        if self.accounts.len() != block.entries.len() {
            wrong += 1;
        }
        if self.slots.len() != slots {
            wrong += 1;
        }
        wrong
    }
}

fn final_cells(pairs: &[([u8; 32], Vec<u8>)], depth: usize) -> Vec<(u64, Vec<u8>, bool, usize)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < pairs.len() {
        let group = prefix(&pairs[start].0, depth);
        let mut end = start;
        while end < pairs.len() && prefix(&pairs[end].0, depth) == group {
            end += 1;
        }
        let (node, branch) = oracle_cell(&pairs[start..end], depth);
        out.push((group, node, branch, end - start));
        start = end;
    }
    out
}

fn compare_cells(got: &[Cell], pairs: &[([u8; 32], Vec<u8>)], depth: usize, touched: &[u64]) -> usize {
    let wanted = final_cells(pairs, depth);
    let mut checked = 0usize;
    let mut at = 0usize;
    for (group, node, branch, leaves) in wanted.iter() {
        while at < got.len() && got[at].prefix < *group {
            assert!(touched.contains(&got[at].prefix), "a cell that the head does not have");
            at += 1;
        }
        if touched.contains(group) {
            continue;
        }
        assert!(at < got.len() && got[at].prefix == *group, "cell {:x} is missing", group);
        assert_eq!((bytes_of(&got[at].node), got[at].branch, got[at].leaves as usize), (node.clone(), *branch, *leaves));
        checked += 1;
        at += 1;
    }
    checked
}

fn check_all_cells(shelf: &Shelf, world: &World, last: u64) -> usize {
    let plan = shelf.plan.unwrap();
    let depth = plan.depth as usize;
    let block = world.block(last);
    let mut touched_accounts: Vec<[u8; 32]> = Vec::new();
    let mut touched_slots: Vec<([u8; 32], [u8; 32])> = Vec::new();
    for number in plan.first.number + 1..=last {
        for touch in world.block(number).touches.iter() {
            touched_accounts.push(touch.key);
            for slot in touch.slots.iter() {
                touched_slots.push((touch.key, slot.key));
            }
        }
    }
    let touched: Vec<u64> = touched_accounts.iter().map(|key| prefix(key, depth)).collect();
    let mut got: Vec<Cell> = Vec::new();
    for cells in shelf.shard_cells.iter() {
        for cell in cells.iter() {
            if let Some(last) = got.last() {
                assert!(last.prefix < cell.prefix);
            }
            got.push(*cell);
        }
    }
    let mut pairs: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    for entry in block.entries.iter() {
        let mut body = Vec::new();
        account::encode_full(&entry.account, &mut body);
        pairs.push((entry.key, body));
    }
    let mut checked = compare_cells(got.as_slice(), pairs.as_slice(), depth, touched.as_slice());
    for entry in block.entries.iter() {
        if touched_accounts.contains(&entry.key) || entry.slots.len() == 0 {
            continue;
        }
        let mut slots: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        for slot in entry.slots.iter() {
            let mut body = Vec::new();
            mock::slot_body(&slot.value, &mut body);
            slots.push((slot.key, body));
        }
        match shelf.storage_cells.get(&entry.key) {
            Some((depth, count, cells)) => {
                assert_eq!(*count, entry.slots.len());
                assert_eq!(*depth, depth_for(*count as u64, 8, 8));
                if *depth > 0 {
                    checked += compare_cells(cells.as_slice(), slots.as_slice(), *depth, &[]);
                } else {
                    assert_eq!(cells.len(), 0);
                }
            }
            None => {
                let book = shelf.larges.iter().find(|book| book.start.account == entry.key).expect("a storage without cells");
                let depth = book.start.depth as usize;
                let mut cells: Vec<Cell> = Vec::new();
                for part in book.cells.iter() {
                    cells.extend_from_slice(part.as_slice());
                }
                checked += compare_cells(cells.as_slice(), slots.as_slice(), depth, &[]);
            }
        }
    }
    for book in shelf.larges.iter() {
        let entry = match block.entries.iter().find(|entry| entry.key == book.start.account) {
            Some(entry) => entry,
            None => continue,
        };
        if !touched_accounts.contains(&entry.key) {
            continue;
        }
        let depth = book.start.depth as usize;
        let touched: Vec<u64> = touched_slots.iter().filter(|place| place.0 == entry.key).map(|place| prefix(&place.1, depth)).collect();
        let mut slots: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        for slot in entry.slots.iter() {
            let mut body = Vec::new();
            mock::slot_body(&slot.value, &mut body);
            slots.push((slot.key, body));
        }
        let mut cells: Vec<Cell> = Vec::new();
        for part in book.cells.iter() {
            cells.extend_from_slice(part.as_slice());
        }
        checked += compare_cells(cells.as_slice(), slots.as_slice(), depth, touched.as_slice());
    }
    checked
}

struct MockPeer {
    id: u64,
    snap: u64,
    eth: u64,
    delay: u64,
    cap: u64,
    lie: Option<(u8, u64)>,
    behind: u64,
    replies: u64,
    alive: bool,
}

fn fair(id: u64, delay: u64) -> MockPeer {
    MockPeer { id: id, snap: 2, eth: 71, delay: delay, cap: u64::MAX, lie: None, behind: 0, replies: 0, alive: true }
}

struct Net {
    world: World,
    peers: Vec<MockPeer>,
    engine: Engine,
    worker: Worker,
    shelf: Shelf,
    now: u64,
    waiting: Vec<(u64, u64, bool, u64, Vec<u8>)>,
    dropped: Vec<Dropped>,
    hold_orders: bool,
}

fn small_config() -> Config {
    let mut config = Config::new();
    config.shard_bits = 4;
    config.active_shards = 6;
    config.inflight = 2;
    config.first_bytes = 4096;
    config.least_bytes = 512;
    config.most_bytes = 16_384;
    config.timeout_ms = 3000;
    config.storage_run = 16;
    config.code_run = 8;
    config.list_run = 4;
    config.stale_blocks = 4;
    config.first_id = 1 << 62;
    config.rules = Rules { account_leaves: 1, storage_leaves: 8, deepest: 8, large_slots: 3000 };
    config
}

impl Net {
    fn new(world: World, peers: Vec<MockPeer>, config: Config) -> Net {
        let head = world.head();
        let first = Pivot { number: head.number, hash: head.hash };
        let mut engine = Engine::new(config, first);
        for peer in peers.iter() {
            engine.peer_ready(peer.id, peer.snap, peer.eth);
        }
        Net { world: world, peers: peers, engine: engine, worker: Worker::new(config.rules), shelf: Shelf::new(), now: 1000, waiting: Vec::new(), dropped: Vec::new(), hold_orders: false }
    }

    fn step(&mut self) {
        self.now += 10;
        self.engine.poll(self.now);
        for send in self.engine.take_sends() {
            let peer = self.peers.iter_mut().find(|peer| peer.id == send.peer).unwrap();
            if !peer.alive {
                continue;
            }
            let answer = self.world.serve(send.snap, send.code, send.payload.as_slice(), peer.cap, peer.behind);
            let (code, mut reply) = match answer {
                Some(answer) => answer,
                None => continue,
            };
            peer.replies += 1;
            if let Some((kind, every)) = peer.lie {
                if peer.replies % every == 0 {
                    reply = mock::tamper(send.snap, code, reply.as_slice(), kind);
                }
            }
            self.waiting.push((self.now + peer.delay, send.peer, send.snap, code, reply));
        }
        let mut index = 0;
        while index < self.waiting.len() {
            if self.waiting[index].0 > self.now {
                index += 1;
                continue;
            }
            let (_, peer, snap, code, data) = self.waiting.remove(index);
            if let Some(job) = self.engine.reply(peer, snap, code, data, self.now) {
                let done = job.run(&mut self.worker);
                self.engine.done(done, self.now);
            }
        }
        for dropped in self.engine.take_drops() {
            self.peers.iter_mut().find(|peer| peer.id == dropped.peer).unwrap().alive = false;
            self.dropped.push(dropped);
        }
        if !self.hold_orders {
            for ticket in self.engine.take_orders() {
                self.shelf.apply(&self.world, ticket.order);
                self.engine.stored(ticket.id);
            }
        }
    }

    fn pivot(&mut self) {
        let head = self.world.head();
        self.engine.pivot(Pivot { number: head.number, hash: head.hash });
    }

    fn run<F: FnMut(&mut Net)>(&mut self, seconds: u64, mut each: F) {
        let end = self.now + seconds * 1000;
        while !self.engine.finished() {
            assert!(self.engine.fault().is_none(), "{:?}", self.engine.fault());
            assert!(self.now < end, "not finished: {:?}", self.engine.stats);
            each(self);
            self.step();
        }
    }
}

fn code_of(index: u64) -> Vec<u8> {
    let mut code = vec![0x60u8; 40 + (index % 90) as usize];
    code[0..8].copy_from_slice(&index.to_be_bytes());
    code
}

fn fill_slots(world: &mut World, dice: &mut Dice, address: &[u8; 20], count: usize) {
    for _ in 0..count {
        let mut number = [0u8; 32];
        dice.fill(&mut number);
        let mut value = [0u8; 32];
        let width = 1 + dice.below(32);
        dice.fill(&mut value[32 - width..]);
        if value[32 - width] == 0 {
            value[32 - width] = 1;
        }
        world.set_slot(address, &number, &value);
    }
}

struct Town {
    plain: Vec<[u8; 20]>,
    contracts: Vec<[u8; 20]>,
    mediums: Vec<[u8; 20]>,
    larges: Vec<[u8; 20]>,
    next: u64,
}

fn town(world: &mut World, dice: &mut Dice, plain: usize, contracts: usize, mediums: usize, larges: usize, large_slots: usize) -> Town {
    let mut out = Town { plain: Vec::new(), contracts: Vec::new(), mediums: Vec::new(), larges: Vec::new(), next: 0 };
    for _ in 0..plain {
        let address = mock::address(out.next);
        out.next += 1;
        world.set_balance(&address, 1 + dice.next() % 1_000_000, dice.next() % 50);
        out.plain.push(address);
    }
    for index in 0..contracts {
        let address = mock::address(out.next);
        out.next += 1;
        world.set_balance(&address, dice.next() % 1000, 1);
        world.set_code(&address, code_of((index % 23) as u64).as_slice());
        if index % 5 != 0 {
            let count = if index % 17 == 3 { 150 + dice.below(200) } else { 1 + dice.below(30) };
            fill_slots(world, dice, &address, count);
        }
        out.contracts.push(address);
    }
    for index in 0..mediums {
        let address = mock::address(out.next);
        out.next += 1;
        world.set_code(&address, code_of(1000 + index as u64).as_slice());
        let count = 1100 + dice.below(500);
        fill_slots(world, dice, &address, count);
        out.mediums.push(address);
    }
    for index in 0..larges {
        let address = mock::address(out.next);
        out.next += 1;
        world.set_code(&address, code_of(2000 + index as u64).as_slice());
        fill_slots(world, dice, &address, large_slots);
        out.larges.push(address);
    }
    world.seal(None);
    out
}

fn busy_block(world: &mut World, dice: &mut Dice, town: &mut Town, round: u64) {
    for _ in 0..8 {
        let address = town.plain[dice.below(town.plain.len())];
        if world.exists(&address) {
            world.set_balance(&address, 1 + dice.next() % 1_000_000, dice.next() % 90);
        }
    }
    for _ in 0..4 {
        let address = town.contracts[dice.below(town.contracts.len())];
        if world.exists(&address) {
            fill_slots(world, dice, &address, 2);
            let numbers = world.slot_numbers(&address);
            if numbers.len() > 3 {
                world.set_slot(&address, &numbers[dice.below(numbers.len())], &[0u8; 32]);
                world.set_slot(&address, &numbers[dice.below(numbers.len())], &mock::word(round + 5));
            }
        }
    }
    for address in town.mediums.iter().chain(town.larges.iter()) {
        if !world.exists(address) {
            continue;
        }
        fill_slots(world, dice, address, 3);
        let numbers = world.slot_numbers(address);
        for _ in 0..3 {
            world.set_slot(address, &numbers[dice.below(numbers.len())], &mock::word(round * 7 + 1));
        }
        world.set_slot(address, &numbers[dice.below(numbers.len())], &[0u8; 32]);
    }
    if round % 3 == 0 {
        let address = mock::address(town.next);
        town.next += 1;
        world.set_balance(&address, 5, 1);
        world.set_code(&address, code_of(5000 + round).as_slice());
        fill_slots(world, dice, &address, 6);
        town.contracts.push(address);
    }
    if round % 4 == 1 {
        let address = town.plain[dice.below(town.plain.len())];
        if world.exists(&address) {
            world.destroy(&address);
        }
    }
    if round % 4 == 3 {
        let address = town.contracts[dice.below(town.contracts.len())];
        if world.exists(&address) {
            world.destroy(&address);
        }
    }
    if round % 5 == 2 {
        let address = town.contracts[dice.below(town.contracts.len())];
        if world.exists(&address) {
            world.clear_slots(&address);
        }
    }
    world.seal(None);
}

fn settle(net: &mut Net) -> u64 {
    let (head, root) = net.engine.head().unwrap();
    assert_eq!(net.world.block(head.number).root, root);
    net.shelf.replay(&net.world, head.number);
    head.number
}

#[test]
fn a_still_chain_from_one_honest_peer_gives_the_state_and_every_cell() {
    let mut dice = Dice::new(41);
    let mut world = World::new(6, 500);
    town(&mut world, &mut dice, 900, 260, 2, 1, 5000);
    let mut net = Net::new(world, vec![fair(1, 20)], small_config());
    net.run(600, |_| {});
    let last = settle(&mut net);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
    assert!(net.shelf.sealed.iter().all(|sealed| *sealed));
    assert_eq!(net.shelf.sealed.len(), 16);
    assert_eq!(net.shelf.larges.len(), 1);
    assert!(net.shelf.larges[0].done.is_some());
    let exact = net.shelf.larges[0].done.unwrap().0;
    let guess = net.shelf.larges[0].start.slots;
    assert!(exact == 5000 && guess > 3000 && guess < 9000, "{} {}", exact, guess);
    let checked = check_all_cells(&net.shelf, &net.world, last);
    assert!(checked > 300, "{}", checked);
    assert_eq!(net.dropped.len(), 0);
    assert_eq!(net.engine.stats.lies + net.engine.stats.timeouts, 0);
    let plan = net.shelf.plan.unwrap();
    assert!(plan.accounts > 600 && plan.accounts < 2400, "{}", plan.accounts);
    assert_eq!(plan.depth, 2);
}

#[test]
fn a_seal_names_every_code_whose_store_has_not_answered_yet() {
    let mut dice = Dice::new(47);
    let mut world = World::new(6, 500);
    town(&mut world, &mut dice, 900, 260, 2, 1, 5000);
    let mut net = Net::new(world, vec![fair(1, 20)], small_config());
    net.hold_orders = true;
    let mut late: Vec<(u64, crate::sync::Ticket)> = Vec::new();
    let mut under_way = 0usize;
    net.run(600, |net| {
        for ticket in net.engine.take_orders() {
            if let Order::Seal { shard, owed } = &ticket.order {
                for (key, account) in net.shelf.accounts.iter() {
                    if lane_of(key, 4) == *shard && account.has_code() && !net.shelf.codes.contains_key(&account.code_hash) {
                        assert!(owed.contains(&account.code_hash));
                        under_way += late.iter().any(|(_, held)| matches!(&held.order, Order::Code { hash, .. } if *hash == account.code_hash)) as usize;
                    }
                }
            }
            if matches!(ticket.order, Order::Code { .. }) {
                late.push((net.now + 400, ticket));
            } else {
                net.shelf.apply(&net.world, ticket.order);
                net.engine.stored(ticket.id);
            }
        }
        while late.len() > 0 && late[0].0 <= net.now {
            let (_, ticket) = late.remove(0);
            net.shelf.apply(&net.world, ticket.order);
            net.engine.stored(ticket.id);
        }
    });
    assert!(under_way > 0);
    let last = net.world.head().number;
    assert_eq!(net.shelf.differences(&net.world, last), 0);
}

#[test]
fn ten_peers_some_slow_some_lying_one_short_reach_the_state_of_a_moving_head() {
    let mut dice = Dice::new(7);
    let mut world = World::new(6, 100);
    let mut homes = town(&mut world, &mut dice, 4400, 840, 3, 2, 4200);
    let mut peers = vec![fair(1, 90), fair(2, 120), fair(3, 150), fair(4, 110)];
    peers.push(fair(5, 1000));
    peers.push(fair(6, 5000));
    peers.push(MockPeer { lie: Some((mock::LIE_DROP, 3)), ..fair(7, 100) });
    peers.push(MockPeer { lie: Some((mock::LIE_FLIP, 4)), ..fair(8, 100) });
    peers.push(MockPeer { cap: 700, ..fair(9, 80) });
    peers.push(MockPeer { behind: 2, ..fair(10, 100) });
    let mut config = small_config();
    config.timeout_ms = 1500;
    config.inflight = 1;
    config.active_shards = 3;
    let mut net = Net::new(world, peers, config);
    let mut ticks = 0u64;
    let mut rounds = 0u64;
    net.run(900, |net| {
        ticks += 1;
        if ticks % 50 == 0 && rounds < 60 {
            rounds += 1;
            busy_block(&mut net.world, &mut dice, &mut homes, rounds);
            if rounds % 2 == 0 {
                net.pivot();
            }
        }
    });
    let last = settle(&mut net);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
    let plan = net.shelf.plan.unwrap();
    assert!(last > plan.first.number + 4, "the head did not move: {} {} {} ms {:?}", last, plan.first.number, net.now, net.engine.stats);
    assert!(net.shelf.pivots_used.len() >= 3, "{:?}", net.shelf.pivots_used);
    for dropped in net.dropped.iter() {
        assert_eq!(dropped.lied, dropped.peer == 7 || dropped.peer == 8, "{:?}", dropped);
    }
    for liar in [7u64, 8u64] {
        assert!(net.dropped.iter().any(|dropped| dropped.peer == liar && dropped.lied), "the liar {} stayed", liar);
    }
    assert!(net.dropped.iter().any(|dropped| dropped.peer == 6), "the slowest peer stayed: {} ms {:?}", net.now, net.engine.stats);
    assert!(net.dropped.iter().any(|dropped| dropped.peer == 5), "the slow peer stayed: {} ms {:?}", net.now, net.engine.stats);
    assert!(net.peers[8].alive && net.peers[8].replies > 20, "the short peer was not used");
    assert!(net.engine.stats.lies >= 2);
    let checked = check_all_cells(&net.shelf, &net.world, last);
    assert!(checked > 200, "{}", checked);
    assert_eq!(net.shelf.larges.len(), 2);
}

#[test]
fn a_list_that_comes_before_its_range_is_replayed_after_it() {
    for naive in [false, true] {
        let mut dice = Dice::new(99);
        let mut world = World::new(8, 10);
        let homes = town(&mut world, &mut dice, 300, 60, 0, 0, 0);
        let mut slow = fair(1, 1500);
        slow.eth = 0;
        let mut lists = fair(2, 10);
        lists.snap = 0;
        let mut config = small_config();
        config.stale_blocks = 6;
        let mut net = Net::new(world, vec![slow, lists], config);
        net.shelf.naive = naive;
        let mut ticks = 0u64;
        let mut rounds = 0u64;
        net.run(900, |net| {
            ticks += 1;
            if ticks % 100 == 50 && rounds < 4 {
                rounds += 1;
                for address in homes.contracts.iter() {
                    let numbers = net.world.slot_numbers(address);
                    if numbers.len() > 0 {
                        net.world.set_slot(address, &numbers[0], &mock::word(1000 + rounds));
                    }
                }
                for address in homes.plain.iter().take(40) {
                    net.world.set_balance(address, 77 + rounds, rounds);
                }
                net.world.seal(None);
                net.pivot();
            }
        });
        assert_eq!(rounds, 4);
        let (head, _) = net.engine.head().unwrap();
        if naive {
            assert!(net.shelf.differences(&net.world, head.number) > 0, "this run does not meet the case");
        } else {
            net.shelf.replay(&net.world, head.number);
            assert_eq!(net.shelf.differences(&net.world, head.number), 0);
        }
    }
}

#[test]
fn an_open_contract_is_proved_against_its_root_at_each_pivot() {
    let mut dice = Dice::new(5);
    let mut world = World::new(8, 10);
    let homes = town(&mut world, &mut dice, 200, 30, 0, 1, 9000);
    let large = homes.larges[0];
    let mut config = small_config();
    config.most_bytes = 4096;
    config.stale_blocks = 6;
    let mut net = Net::new(world, vec![fair(1, 60), fair(2, 80)], config);
    let mut ticks = 0u64;
    let mut rounds = 0u64;
    net.run(900, |net| {
        ticks += 1;
        if ticks % 30 == 0 && rounds < 12 && net.shelf.larges.len() == 1 && net.shelf.larges[0].done.is_none() {
            rounds += 1;
            fill_slots(&mut net.world, &mut dice, &large, 25);
            let numbers = net.world.slot_numbers(&large);
            for index in 0..20 {
                net.world.set_slot(&large, &numbers[(index * 397 + rounds as usize) % numbers.len()], &mock::word(rounds));
            }
            for index in 0..5 {
                net.world.set_slot(&large, &numbers[(index * 811 + 7 * rounds as usize) % numbers.len()], &[0u8; 32]);
            }
            net.world.seal(None);
            net.pivot();
        }
    });
    assert!(rounds >= 3, "{}", rounds);
    assert!(net.engine.stats.refetches >= 3, "{:?}", net.engine.stats);
    assert_eq!(net.dropped.len(), 0, "{:?}", net.dropped);
    assert_eq!(net.engine.stats.lies, 0);
    let last = settle(&mut net);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
    let checked = check_all_cells(&net.shelf, &net.world, last);
    assert!(checked > 50, "{}", checked);
}

#[test]
fn an_open_contract_that_is_destroyed_ends_empty() {
    let mut dice = Dice::new(15);
    let mut world = World::new(8, 10);
    let homes = town(&mut world, &mut dice, 200, 30, 0, 1, 9000);
    let large = homes.larges[0];
    let mut config = small_config();
    config.most_bytes = 4096;
    config.stale_blocks = 6;
    let mut net = Net::new(world, vec![fair(1, 60)], config);
    let mut gone = false;
    net.run(900, |net| {
        if !gone && net.shelf.larges.len() == 1 && net.shelf.larges[0].closed.iter().filter(|closed| **closed).count() >= 3 {
            gone = true;
            net.world.destroy(&large);
            net.world.seal(None);
            net.pivot();
        }
    });
    assert!(gone);
    assert!(net.engine.stats.refetches >= 1);
    assert_eq!(net.dropped.len(), 0);
    let last = settle(&mut net);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
}

#[test]
fn a_killed_sync_goes_on_from_its_sealed_shards() {
    let mut dice = Dice::new(23);
    let mut world = World::new(8, 10);
    let mut homes = town(&mut world, &mut dice, 1500, 300, 2, 1, 5000);
    let config = small_config();
    let mut net = Net::new(world, vec![fair(1, 20), fair(2, 30)], config);
    let mut ticks = 0u64;
    while net.shelf.sealed.iter().filter(|sealed| **sealed).count() < 5 || net.shelf.larges.len() == 0 || net.shelf.larges[0].closed.iter().filter(|closed| **closed).count() < 4 {
        ticks += 1;
        assert!(ticks < 60_000 && !net.engine.finished());
        net.step();
    }
    let plan = net.shelf.plan.unwrap();
    let mut shelf = Shelf::new();
    core::mem::swap(&mut shelf, &mut net.shelf);
    let sealed: Vec<u64> = (0..16u64).filter(|shard| shelf.sealed[*shard as usize]).collect();
    assert!(sealed.len() >= 5 && sealed.len() < 16);
    let mut larges: Vec<LargeResume> = Vec::new();
    for book in shelf.larges.iter_mut() {
        let account = book.start.account;
        let bits = book.start.part_bits;
        let closed = book.closed.clone();
        shelf.slots.retain(|place, _| place.0 != account || closed[lane_of(&place.1, bits) as usize]);
        let mut slots = 0u64;
        let mut bytes = 0u64;
        for part in 0..closed.len() {
            if closed[part] {
                slots += book.part_slots[part];
                bytes += book.part_bytes[part];
            } else {
                book.cells[part].clear();
                book.last_key[part] = None;
                book.part_slots[part] = 0;
                book.part_bytes[part] = 0;
            }
        }
        larges.push(LargeResume { start: book.start, done: closed, slots: slots, bytes: bytes });
    }
    let large_keys: Vec<[u8; 32]> = shelf.larges.iter().map(|book| book.start.account).collect();
    let kept = |key: &[u8; 32]| sealed.contains(&lane_of(key, plan.shard_bits));
    shelf.accounts.retain(|key, _| kept(key));
    shelf.slots.retain(|place, _| kept(&place.0) || large_keys.contains(&place.0));
    shelf.storage_cells.retain(|key, _| kept(key));
    for shard in 0..16usize {
        if !shelf.sealed[shard] {
            shelf.shard_cells[shard].clear();
            shelf.shard_last[shard] = None;
        }
    }
    let codes: Vec<[u8; 32]> = shelf.codes.keys().copied().collect();
    let owed = shelf.owed.clone();
    for round in 0..3 {
        busy_block(&mut net.world, &mut dice, &mut homes, 100 + round);
    }
    let reached = *shelf.pivots_used.iter().max().unwrap();
    let resume = Resume { plan: plan, sealed: sealed.clone(), owed: owed, codes: codes, larges: larges, reached: reached };
    let mut engine = Engine::resumed(config, resume);
    engine.peer_ready(1, 2, 71);
    engine.peer_ready(2, 2, 71);
    net.engine = engine;
    net.shelf = shelf;
    net.waiting.clear();
    net.pivot();
    let requests_before = net.peers[0].replies + net.peers[1].replies;
    net.run(900, |_| {});
    let last = settle(&mut net);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
    assert!(last >= plan.first.number + 3);
    let checked = check_all_cells(&net.shelf, &net.world, last);
    assert!(checked > 100, "{}", checked);
    assert!(net.peers[0].replies + net.peers[1].replies > requests_before);
    assert_eq!(net.dropped.len(), 0, "{:?}", net.dropped);
}

#[test]
fn a_sync_killed_with_nothing_left_to_fetch_still_needs_the_lists_up_to_its_newest_pivot() {
    let mut dice = Dice::new(57);
    let mut world = World::new(6, 100);
    let mut homes = town(&mut world, &mut dice, 1500, 300, 2, 1, 5000);
    let config = small_config();
    let mut net = Net::new(world, vec![fair(1, 20), fair(2, 30)], config);
    let mut ticks = 0u64;
    let mut rounds = 0u64;
    net.run(900, |net| {
        ticks += 1;
        if ticks % 15 == 0 && rounds < 30 {
            rounds += 1;
            busy_block(&mut net.world, &mut dice, &mut homes, rounds);
            net.pivot();
        }
    });
    let plan = net.shelf.plan.unwrap();
    let reached = *net.shelf.pivots_used.iter().max().unwrap();
    assert!(reached > plan.first.number, "{} {}", reached, plan.first.number);
    let mut larges: Vec<LargeResume> = Vec::new();
    for book in net.shelf.larges.iter() {
        assert!(book.closed.iter().all(|closed| *closed));
        larges.push(LargeResume { start: book.start, done: book.closed.clone(), slots: book.part_slots.iter().sum(), bytes: book.part_bytes.iter().sum() });
    }
    assert!(larges.len() >= 1);
    let codes: Vec<[u8; 32]> = net.shelf.codes.keys().copied().collect();
    net.shelf.lists.clear();
    net.shelf.headers.clear();
    let resume = Resume { plan: plan, sealed: (0..16u64).collect(), owed: Vec::new(), codes: codes, larges: larges, reached: reached };
    let mut engine = Engine::resumed(config, resume);
    engine.peer_ready(1, 2, 71);
    engine.peer_ready(2, 2, 71);
    net.engine = engine;
    net.waiting.clear();
    for _ in 0..400 {
        net.step();
        assert!(!net.engine.finished());
    }
    assert!(net.engine.head().unwrap().0.number == plan.first.number);
    busy_block(&mut net.world, &mut dice, &mut homes, 200);
    net.pivot();
    net.run(900, |_| {});
    let last = settle(&mut net);
    assert!(last > reached);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
    assert_eq!(net.dropped.len(), 0, "{:?}", net.dropped);
}

#[test]
fn a_chain_faster_than_its_peers_answer_does_not_keep_the_sync_from_ending() {
    let mut dice = Dice::new(63);
    let mut world = World::new(400, 100);
    let mut homes = town(&mut world, &mut dice, 600, 120, 1, 0, 0);
    let mut config = small_config();
    config.stale_blocks = 96;
    let mut net = Net::new(world, vec![fair(1, 150)], config);
    let mut ticks = 0u64;
    net.run(120, |net| {
        ticks += 1;
        if ticks % 5 == 0 {
            busy_block(&mut net.world, &mut dice, &mut homes, ticks);
            net.pivot();
        }
    });
    let last = settle(&mut net);
    assert!(last + 1 < net.world.head().number, "{} {}", last, net.world.head().number);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
}

#[test]
fn a_contract_that_takes_longer_than_its_state_is_served_is_fetched_in_parts() {
    let mut dice = Dice::new(64);
    let mut world = World::new(30, 100);
    let mut homes = town(&mut world, &mut dice, 300, 40, 0, 1, 2000);
    let mut config = small_config();
    config.stale_blocks = 20;
    config.most_bytes = 4096;
    let mut net = Net::new(world, vec![fair(1, 150)], config);
    let mut ticks = 0u64;
    net.run(40, |net| {
        ticks += 1;
        if ticks % 10 == 0 {
            busy_block(&mut net.world, &mut dice, &mut homes, ticks);
        }
        if ticks % 40 == 0 {
            net.pivot();
        }
    });
    assert!(net.engine.stats.stale_batches > 0 && net.shelf.larges.len() > 0, "{:?}", net.engine.stats);
    let last = settle(&mut net);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
}

#[test]
fn batches_that_go_stale_are_asked_for_in_smaller_pieces() {
    let mut dice = Dice::new(65);
    let mut world = World::new(30, 100);
    let mut homes = town(&mut world, &mut dice, 300, 900, 0, 0, 0);
    let mut config = small_config();
    config.stale_blocks = 12;
    config.first_bytes = 16_384;
    config.storage_run = 4;
    let mut net = Net::new(world, vec![fair(1, 150)], config);
    let mut ticks = 0u64;
    net.run(60, |net| {
        ticks += 1;
        if ticks % 10 == 0 {
            busy_block(&mut net.world, &mut dice, &mut homes, ticks);
        }
        if ticks % 40 == 0 {
            net.pivot();
        }
    });
    assert!(net.engine.stats.stale_batches > 0, "{:?}", net.engine.stats);
    let last = settle(&mut net);
    assert_eq!(net.shelf.differences(&net.world, last), 0);
}

#[test]
fn an_answer_that_ends_with_its_range_does_not_make_the_next_one_smaller() {
    let mut dice = Dice::new(66);
    let mut world = World::new(6, 100);
    town(&mut world, &mut dice, 900, 0, 0, 1, 2900);
    let mut config = small_config();
    config.first_bytes = 16_384;
    let mut net = Net::new(world, vec![fair(1, 20)], config);
    net.run(60, |_| {});
    assert!(net.engine.stats.requests < 30, "{:?}", net.engine.stats);
}

#[test]
fn a_head_that_does_not_descend_from_the_first_stops_the_sync() {
    let mut dice = Dice::new(3);
    let mut world = World::new(8, 10);
    let mut homes = town(&mut world, &mut dice, 100, 10, 0, 0, 0);
    for round in 0..4 {
        busy_block(&mut world, &mut dice, &mut homes, round);
    }
    let first = Pivot { number: world.block(12).number, hash: world.block(12).hash };
    let mut net = Net::new(world, vec![fair(1, 20)], small_config());
    net.engine = Engine::new(small_config(), first);
    net.engine.peer_ready(1, 2, 71);
    let wrong = net.world.block(11).hash;
    net.engine.pivot(Pivot { number: 14, hash: wrong });
    let mut ticks = 0;
    while net.engine.fault().is_none() {
        ticks += 1;
        assert!(ticks < 5000 && !net.engine.finished());
        net.step();
    }
    assert_eq!(net.engine.fault(), Some(Fault::Fork { number: 12 }));
}

#[test]
fn an_empty_answer_is_only_true_of_an_empty_trie() {
    let pairs = make_trie(40, RANDOM, true, 77);
    let (root, _) = prove(pairs.as_slice(), &[pairs[0].0]);
    let mut cells = Vec::new();
    let origin = [0u8; 32];
    assert_eq!(Verifier::new().verify(&root, &origin, &Leaves::new(), &[], 2, &mut cells).err(), Some(Error::Root));
    assert!(cells.is_empty());
    assert_eq!(account::EMPTY_ROOT, trie::EMPTY_ROOT);
    assert_eq!(account::EMPTY_ROOT, keccak::keccak256(&[0x80]));
    let outcome = Verifier::new().verify(&account::EMPTY_ROOT, &origin, &Leaves::new(), &[], 2, &mut cells).unwrap();
    assert!(!outcome.more && cells.is_empty());
}

#[test]
fn a_key_hidden_beside_an_extension_is_refused() {
    let mut near = [0u8; 32];
    near[0] = 0x11;
    let mut first = near;
    first[31] = 1;
    let mut second = near;
    second[31] = 2;
    let mut hidden = near;
    hidden[2] = 0x40;
    let mut third = [0x30u8; 32];
    third[5] = 9;
    let fourth = [0x52u8; 32];
    let mut dice = Dice::new(5);
    let pairs = vec![(first, account_value(&mut dice)), (second, account_value(&mut dice)), (third, account_value(&mut dice)), (fourth, account_value(&mut dice))];
    let mut case = honest(pairs.as_slice(), &first, 4);
    let mut cells = Vec::new();
    assert!(check(&case, 2, &mut cells).is_ok());
    let lied = vec![pairs[0].clone(), pairs[1].clone(), (hidden, account_value(&mut dice)), pairs[2].clone(), pairs[3].clone()];
    case.leaves = leaves_of(lied.as_slice());
    assert_eq!(refuse(&case), Error::Stray);
    let mut low = near;
    low[1] = 0x01;
    let below = vec![pairs[0].clone(), pairs[1].clone(), (low, account_value(&mut dice)), pairs[2].clone(), pairs[3].clone()];
    case.leaves = leaves_of(below.as_slice());
    refuse(&case);
}

fn compact_path(nibbles: &[u8], leaf: bool) -> Vec<u8> {
    let odd = nibbles.len() % 2 == 1;
    let flag: u8 = if leaf { 2 } else { 0 } + if odd { 1 } else { 0 };
    let mut out: Vec<u8> = Vec::new();
    let mut at: usize = 0;
    if odd {
        out.push((flag << 4) | nibbles[0]);
        at = 1;
    } else {
        out.push(flag << 4);
    }
    while at < nibbles.len() {
        out.push((nibbles[at] << 4) | nibbles[at + 1]);
        at += 2;
    }
    out
}

fn listed(payload: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

fn branch_of(children: &[(usize, [u8; 32])]) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    for index in 0..16 {
        match children.iter().find(|(at, _)| *at == index) {
            Some((_, hash)) => rlp::encode_bytes(&mut payload, hash),
            None => payload.push(0x80),
        }
    }
    payload.push(0x80);
    listed(payload.as_slice())
}

#[test]
fn nodes_no_state_trie_can_hold_are_refused_without_a_panic() {
    let origin = [0u8; 32];
    let mut cells = Vec::new();
    let mut payload: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut payload, compact_path(&[0u8; 64], true).as_slice());
    rlp::encode_bytes(&mut payload, &[7u8; 40]);
    let long_leaf = listed(payload.as_slice());
    let top = branch_of(&[(0, keccak::keccak256(long_leaf.as_slice())), (7, [0x77u8; 32])]);
    let root = keccak::keccak256(top.as_slice());
    let proof: Vec<&[u8]> = vec![top.as_slice(), long_leaf.as_slice()];
    assert_eq!(Verifier::new().verify(&root, &origin, &Leaves::new(), proof.as_slice(), 2, &mut cells).err(), Some(Error::BadNode));

    let deepest = branch_of(&[(1, [0x11u8; 32]), (2, [0x22u8; 32])]);
    let deep = branch_of(&[(0, keccak::keccak256(deepest.as_slice())), (5, [0x55u8; 32])]);
    let mut payload: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut payload, compact_path(&[0u8; 63], false).as_slice());
    rlp::encode_bytes(&mut payload, &keccak::keccak256(deep.as_slice()));
    let extension = listed(payload.as_slice());
    let root = keccak::keccak256(extension.as_slice());
    let proof: Vec<&[u8]> = vec![extension.as_slice(), deep.as_slice(), deepest.as_slice()];
    assert_eq!(Verifier::new().verify(&root, &origin, &Leaves::new(), proof.as_slice(), 2, &mut cells).err(), Some(Error::BadNode));
    assert!(cells.is_empty());
}

#[test]
fn the_key_after_a_key_is_the_next_one() {
    let mut key = [0u8; 32];
    let mut next = [0u8; 32];
    next[31] = 1;
    assert_eq!(crate::stream::successor(&key), Some(next));
    key[31] = 0xff;
    key[30] = 0xff;
    key[29] = 0x41;
    next = [0u8; 32];
    next[29] = 0x42;
    assert_eq!(crate::stream::successor(&key), Some(next));
    assert_eq!(crate::stream::successor(&[0xffu8; 32]), None);
}

fn verdict_of(data: Vec<u8>, task: crate::work::Task) -> crate::work::Verdict {
    let mut worker = Worker::new(small_config().rules);
    crate::work::Job { peer: 1, sent_at: 0, asked: 1, data: data, task: task }.run(&mut worker).verdict
}

#[test]
fn a_header_or_a_list_other_than_the_one_asked_for_is_a_lie() {
    let mut dice = Dice::new(31);
    let mut world = World::new(6, 100);
    let mut homes = town(&mut world, &mut dice, 30, 6, 0, 0, 0);
    for round in 0..3 {
        busy_block(&mut world, &mut dice, &mut homes, round);
    }
    let head = world.head().number;
    let (right, wrong, parent) = (world.block(head), world.block(head - 1), world.block(head - 2));
    let mut data: Vec<u8> = Vec::new();
    message::encode_headers(9, &[right.header.as_slice()], &mut data);
    assert!(matches!(verdict_of(data, crate::work::Task::Headers { mark: 0, expect: right.hash, count: 1 }), crate::work::Verdict::Good));
    let mut data: Vec<u8> = Vec::new();
    message::encode_headers(9, &[wrong.header.as_slice()], &mut data);
    assert!(matches!(verdict_of(data, crate::work::Task::Headers { mark: 0, expect: right.hash, count: 1 }), crate::work::Verdict::Lie(_)));
    let mut data: Vec<u8> = Vec::new();
    message::encode_headers(9, &[right.header.as_slice(), parent.header.as_slice()], &mut data);
    assert!(matches!(verdict_of(data, crate::work::Task::Headers { mark: 0, expect: right.hash, count: 2 }), crate::work::Verdict::Lie(_)));
    let mut data: Vec<u8> = Vec::new();
    message::encode_headers(9, &[right.header.as_slice(), wrong.header.as_slice()], &mut data);
    assert!(matches!(verdict_of(data, crate::work::Task::Headers { mark: 0, expect: right.hash, count: 2 }), crate::work::Verdict::Good));

    let list = listed(&[0x01, 0x02, 0x03]);
    let other = listed(&[0x01, 0x02, 0x04]);
    let wanted = vec![keccak::keccak256(list.as_slice())];
    let mut data: Vec<u8> = Vec::new();
    message::encode_block_access_lists(9, &[list.as_slice()], &mut data);
    assert!(matches!(verdict_of(data, crate::work::Task::Lists { first: 0, wanted: wanted.clone() }), crate::work::Verdict::Good));
    let mut data: Vec<u8> = Vec::new();
    message::encode_block_access_lists(9, &[other.as_slice()], &mut data);
    assert!(matches!(verdict_of(data, crate::work::Task::Lists { first: 0, wanted: wanted.clone() }), crate::work::Verdict::Lie(_)));
    let mut data: Vec<u8> = Vec::new();
    message::encode_block_access_lists(9, &[list.as_slice(), list.as_slice()], &mut data);
    assert!(matches!(verdict_of(data, crate::work::Task::Lists { first: 0, wanted: wanted }), crate::work::Verdict::Lie(_)));
}

#[test]
fn a_range_goes_on_exactly_while_leaves_may_remain_below_its_end() {
    let mut low = [0u8; 32];
    low[31] = 5;
    let mut high = [0u8; 32];
    high[31] = 9;
    let mut end = [0u8; 32];
    end[31] = 10;
    let mut past = [0u8; 32];
    past[31] = 12;
    let value = [1u8; 3];
    let mut leaves = Leaves::new();
    leaves.push(&low, &value);
    leaves.push(&high, &value);
    let done = crate::stream::progress(&leaves, false, &None);
    assert!(done.finished && done.kept == 2);
    let open = crate::stream::progress(&leaves, true, &None);
    assert!(!open.finished && open.kept == 2 && open.next == end);
    let bounded = crate::stream::progress(&leaves, true, &Some(past));
    assert!(!bounded.finished && bounded.kept == 2 && bounded.next == end);
    let at_end = crate::stream::progress(&leaves, true, &Some(end));
    assert!(at_end.finished && at_end.kept == 2);
    leaves.push(&past, &value);
    let over = crate::stream::progress(&leaves, true, &Some(end));
    assert!(over.finished && over.kept == 2);
    let empty = crate::stream::progress(&Leaves::new(), true, &None);
    assert!(empty.finished && empty.kept == 0);
}

#[test]
fn a_resume_record_with_absurd_bit_counts_is_a_fault_and_never_stops_the_process() {
    let first = Pivot { number: 12, hash: [7u8; 32] };
    let plan = Plan { first: first, accounts: 0, account_bytes: 0, depth: 2, shard_bits: 200 };
    let engine = Engine::resumed(small_config(), Resume { plan: plan, sealed: vec![3], owed: Vec::new(), codes: Vec::new(), larges: Vec::new(), reached: 0 });
    assert_eq!(engine.fault(), Some(Fault::Resume));
    let plan = Plan { first: first, accounts: 0, account_bytes: 0, depth: 2, shard_bits: 2 };
    let start = LargeStart { id: 0, shard: 0, account: [1u8; 32], slots: 0, bytes: 0, depth: 2, part_bits: 77 };
    let large = LargeResume { start: start, done: Vec::new(), slots: 0, bytes: 0 };
    let engine = Engine::resumed(small_config(), Resume { plan: plan, sealed: Vec::new(), owed: Vec::new(), codes: Vec::new(), larges: vec![large], reached: 0 });
    assert_eq!(engine.fault(), Some(Fault::Resume));
}

fn foreign_tasks() -> Vec<crate::work::Task> {
    use crate::work::Task;
    vec![
        Task::Survey { pivot: 5, root: [0; 32] },
        Task::Accounts { shard: 9, serial: 1, pivot: 5, root: [0; 32], origin: [0; 32], depth: 1 },
        Task::Storage { shard: 9, serial: 1, first: usize::MAX, keys: vec![[1; 32]], roots: vec![[2; 32]], large_slots: 1 },
        Task::Tail { shard: 9, serial: 1, want: 4, root: [0; 32], origin: [0; 32], slots: crate::range::Leaves::new() },
        Task::Part { large: 9, part: 3, pivot: 5, root: [0; 32], origin: [0; 32], depth: 1 },
        Task::Refetch { large: 9, pivot: 5, root: [0; 32], key: [0; 32] },
        Task::Codes { hashes: vec![[3; 32]] },
        Task::Headers { mark: 9, expect: [0; 32], count: 1 },
        Task::Lists { first: usize::MAX, wanted: vec![[4; 32]] },
    ]
}

fn torn_leaves() -> crate::range::Leaves {
    crate::range::Leaves { keys: vec![[1u8; 32], [2u8; 32]], bytes: vec![9, 9], ends: vec![5] }
}

fn foreign_out(task: &crate::work::Task) -> crate::work::Out {
    use crate::range::Outcome;
    use crate::work::{Opened, Out, Stored, Task};
    let outcome = || Outcome { more: true, head: 7, tail: 9 };
    match task {
        Task::Survey { .. } | Task::Accounts { .. } => Out::Accounts { leaves: torn_leaves(), accounts: Vec::new(), cells: Vec::new(), outcome: outcome(), depth: usize::MAX, estimate: u64::MAX },
        Task::Storage { .. } => Out::Storage {
            done: vec![Stored { slots: torn_leaves(), cells: Vec::new(), depth: 3 }],
            open: Some(Opened { slots: crate::range::Leaves::new(), estimate: u64::MAX, large: Some((Vec::new(), outcome(), 300)) }),
        },
        Task::Tail { .. } => Out::Tail { slots: torn_leaves(), added: 1, complete: None, next: [0; 32] },
        Task::Part { .. } => Out::Part { slots: torn_leaves(), cells: Vec::new(), outcome: outcome() },
        Task::Refetch { .. } => Out::Refetch { root: None },
        Task::Codes { .. } => Out::Codes { codes: vec![(usize::MAX, vec![1, 2, 3])] },
        Task::Headers { .. } => Out::Headers { headers: Vec::new() },
        Task::Lists { .. } => Out::Lists { lists: vec![vec![1], vec![2]] },
    }
}

#[test]
fn results_and_tickets_the_engine_never_issued_are_answered_and_never_stop_the_process() {
    use crate::work::{Done, Out, Verdict};
    let first = Pivot { number: 12, hash: [7u8; 32] };
    let mut lost = 0;
    for way in 0..3 {
        for (index, task) in foreign_tasks().into_iter().enumerate() {
            let plan = Plan { first: first, accounts: 0, account_bytes: 0, depth: 2, shard_bits: 2 };
            let resume = Resume { plan: plan, sealed: Vec::new(), owed: Vec::new(), codes: Vec::new(), larges: Vec::new(), reached: 0 };
            let mut engine = if index % 2 == 0 { Engine::new(small_config(), first) } else { Engine::resumed(small_config(), resume) };
            engine.peer_ready(1, 2, 71);
            let (verdict, out) = match way {
                0 => (Verdict::Good, foreign_out(&task)),
                1 => (Verdict::Empty, Out::Nothing),
                _ => (Verdict::Lie(Error::Root), Out::Nothing),
            };
            engine.done(Done { peer: 1, sent_at: 0, asked: u64::MAX, bytes: u64::MAX, task: task, verdict: verdict, out: out }, u64::MAX);
            engine.stored(77);
            engine.pivot(Pivot { number: u64::MAX, hash: [8u8; 32] });
            engine.poll(u64::MAX);
            assert!(!engine.finished());
            if engine.fault() == Some(Fault::Lost) {
                lost += 1;
            }
        }
    }
    assert!(lost > 0);
}

#[test]
fn leaves_whose_ends_do_not_fit_their_bytes_are_refused_by_every_reader() {
    use crate::range::Outcome;
    use crate::stream::Stream;
    let torn = torn_leaves();
    assert!(!torn.formed());
    assert!(torn.get(0).is_none() && torn.get(1).is_none() && torn.get(usize::MAX).is_none());
    let mut good = crate::range::Leaves::new();
    good.push(&[1u8; 32], &[5, 6, 7]);
    good.push(&[2u8; 32], &[8]);
    assert!(good.formed());
    assert_eq!(good.get(0), Some(&[5u8, 6, 7][..]));
    assert_eq!(good.get(1), Some(&[8u8][..]));
    assert!(good.get(2).is_none());
    let mut verifier = Verifier::new();
    let mut out: Vec<Cell> = Vec::new();
    let mut stream = Stream::new(2, None);
    let outcome = Outcome { more: false, head: 0, tail: 0 };
    assert!(stream.absorb(&mut verifier, &torn, &[], &outcome, &mut out).is_err());
    let mut deep = Stream::new(usize::MAX, None);
    assert!(deep.absorb(&mut verifier, &good, &[], &outcome, &mut out).is_err());
}
