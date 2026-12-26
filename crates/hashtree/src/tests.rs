use crate::{ByteColumn, Cell, Column, RootColumn, Shape, U64Column, hash_pair, mix_in_length, zero_root};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, end: usize) -> usize {
        (self.next() % end as u64) as usize
    }
}

fn balanced(chunks: &[[u8; 32]], depth: u32) -> [u8; 32] {
    match (chunks.len(), depth) {
        (0, _) => zero_root(depth),
        (_, 0) => chunks[0],
        _ => {
            let middle = (1usize << (depth - 1)).min(chunks.len());
            hash_pair(&balanced(&chunks[..middle], depth - 1), &balanced(&chunks[middle..], depth - 1))
        }
    }
}

fn progressive(chunks: &[[u8; 32]], leaves: usize) -> [u8; 32] {
    if chunks.is_empty() {
        return [0u8; 32];
    }
    let held = leaves.min(chunks.len());
    hash_pair(&balanced(&chunks[..held], leaves.trailing_zeros()), &progressive(&chunks[held..], leaves * 4))
}

fn plain_root(shape: Shape, chunks: &[[u8; 32]]) -> [u8; 32] {
    match shape {
        Shape::Fixed { depth } => balanced(chunks, depth),
        Shape::Progressive => progressive(chunks, 1),
    }
}

fn chunks_of(bytes: &[u8]) -> Vec<[u8; 32]> {
    bytes
        .chunks(32)
        .map(|part| {
            let mut chunk = [0u8; 32];
            chunk[..part.len()].copy_from_slice(part);
            chunk
        })
        .collect()
}

#[test]
fn zero_roots_are_the_hashes_of_two_zero_roots_below() {
    assert_eq!(zero_root(0), [0u8; 32]);
    let mut root = [0u8; 32];
    for depth in 1..64 {
        root = sha256::sha256([root, root].concat().as_slice());
        assert_eq!(zero_root(depth), root);
    }
}

fn walk<T: Cell + std::fmt::Debug>(shape: Shape, most: usize, seed: u64, steps: usize, value: impl Fn(&mut Rng) -> T, bytes: impl Fn(&[T]) -> Vec<u8>) {
    let mut rng = Rng(seed);
    let first: Vec<T> = (0..rng.below(most)).map(|_| value(&mut rng)).collect();
    let mut column: Column<T> = Column::new(shape, first.clone());
    let mut model = first;
    let mut swapped: Option<(Vec<T>, Vec<T>)> = None;
    for step in 0..steps {
        match rng.below(9) {
            0..=3 if !model.is_empty() => {
                for _ in 0..1 + rng.below(1 << (step % 8)) {
                    let (index, fresh) = (rng.below(model.len()), value(&mut rng));
                    assert!(column.set(index, fresh) == model[index]);
                    model[index] = fresh;
                }
            }
            4 | 5 => {
                for _ in 0..(1 + rng.below(40)).min(most - model.len()) {
                    let fresh = value(&mut rng);
                    column.push(fresh);
                    model.push(fresh);
                }
            }
            6 => {
                let len = if rng.below(3) == 0 { rng.below(model.len() + 1) } else { model.len().saturating_sub(rng.below(40)) };
                column.truncate(len);
                model.truncate(len);
            }
            7 => {
                let mut next = model.clone();
                let len = if rng.below(2) == 0 { next.len() } else { rng.below(most) };
                next.resize_with(len, || value(&mut rng));
                for _ in 0..rng.below(200).min(len) {
                    let index = rng.below(len);
                    next[index] = value(&mut rng);
                }
                let old = column.swap_all(next.clone());
                assert!(old == model);
                swapped = Some((old, std::mem::replace(&mut model, next)));
            }
            _ => {
                if let Some((old, plain)) = swapped.take() {
                    column.swap_all(old);
                    model = plain;
                }
            }
        }
        assert!(column.as_slice() == model.as_slice() && column.len() == model.len());
        let mut encoded = vec![7u8];
        column.write_ssz(&mut encoded);
        assert!(encoded[1..] == bytes(&model)[..]);
        if step % 3 == 0 {
            let root = plain_root(shape, &chunks_of(&bytes(&model)));
            assert_eq!(column.root([1, 2, 5, 8][step % 4]), root, "{:?} step {} len {}", shape, step, model.len());
            assert_eq!(column.list_root(1), mix_in_length(&root, model.len() as u64));
        }
    }
}

#[test]
fn a_column_has_the_root_of_its_plain_values_after_any_changes() {
    let words = |values: &[u64]| values.iter().flat_map(|value| value.to_le_bytes()).collect::<Vec<u8>>();
    let roots = |values: &[[u8; 32]]| values.concat();
    let root = |rng: &mut Rng| {
        let mut root = [0u8; 32];
        root[..8].copy_from_slice(&rng.next().to_le_bytes());
        root[24..].copy_from_slice(&rng.next().to_be_bytes());
        root
    };
    for (seed, most, steps) in [(1, 3, 200), (2, 70, 400), (3, 1200, 300), (4, 60_000, 60)] {
        for shape in [Shape::Fixed { depth: 38 }, Shape::Progressive] {
            walk(shape, most, seed * 77 + 1, steps, |rng| rng.next() >> (rng.next() % 64), words);
            walk(shape, most, seed * 77 + 2, steps, root, roots);
            walk(shape, 8 * most, seed * 77 + 3, steps, |rng| (rng.next() % 5) as u8, |values| values.to_vec());
        }
    }
    walk(Shape::Fixed { depth: 13 }, 1 << 13, 9, 100, root, roots);
    walk(Shape::Fixed { depth: 0 }, 1, 10, 60, root, roots);
}

#[test]
fn a_zeroed_column_is_settled_without_hashing_its_cells() {
    for shape in [Shape::Fixed { depth: 40 }, Shape::Progressive] {
        for len in [0usize, 1, 31, 32, 33, 4000, 300_001] {
            let mut column = ByteColumn::zeroed(shape, len);
            assert_eq!(column.root(1), plain_root(shape, &vec![[0u8; 32]; len.div_ceil(32)]), "{}", len);
            if len > 0 {
                column.set(len - 1, 3);
                let mut bytes = vec![0u8; len];
                bytes[len - 1] = 3;
                assert_eq!(column.root(1), plain_root(shape, &chunks_of(&bytes)), "{}", len);
            }
        }
    }
}

#[test]
fn a_branch_leads_from_its_chunk_to_the_root() {
    let mut rng = Rng(5);
    for len in [1usize, 2, 5, 6, 21, 22, 300, 1366] {
        let values: Vec<[u8; 32]> = (0..len).map(|_| [rng.next() as u8; 32]).collect();
        for index in [0, len / 3, len / 2, len - 1] {
            let mut fixed = RootColumn::new(Shape::Fixed { depth: 12 }, values.clone());
            let branch = fixed.branch(index);
            assert_eq!(branch.len(), 12);
            let mut node = values[index];
            for (level, sibling) in branch.iter().enumerate() {
                node = if index >> level & 1 == 1 { hash_pair(sibling, &node) } else { hash_pair(&node, sibling) };
            }
            assert_eq!(node, fixed.root(1));
            let mut grown = RootColumn::new(Shape::Progressive, values.clone());
            let branch = grown.branch(index);
            let (mut part, mut first) = (0usize, 0usize);
            while index >= first + (1 << (2 * part)) {
                first += 1 << (2 * part);
                part += 1;
            }
            assert_eq!(branch.len(), 3 * part + 1);
            let mut node = values[index];
            for (level, sibling) in branch.iter().enumerate() {
                let right = if level < 2 * part { (index - first) >> level & 1 == 1 } else { level > 2 * part };
                node = if right { hash_pair(sibling, &node) } else { hash_pair(&node, sibling) };
            }
            assert_eq!(node, grown.root(1), "{} of {}", index, len);
        }
    }
}

#[test]
fn a_fixed_tree_with_more_chunks_than_leaves_says_so_and_has_the_root_of_the_taller_tree() {
    let shape = Shape::Fixed { depth: 3 };
    let mut full = U64Column::new(shape, (0..32).collect());
    assert!(full.fits());
    let mut over = U64Column::new(shape, (0..33).collect());
    assert!(!over.fits());
    let mut taller = U64Column::new(Shape::Fixed { depth: 4 }, (0..33).collect());
    assert_eq!(over.root(1), taller.root(1));
    assert_ne!(over.root(1), full.root(1));
    full.push(32);
    assert!(!full.fits());
    assert_eq!(full.root(1), taller.root(1));
    assert_eq!(full.set(40, 7), 7);
    assert_eq!(full.root(1), taller.root(1));
    full.truncate(32);
    assert!(full.fits());
    assert_eq!(full.root(1), U64Column::new(shape, (0..32).collect()).root(1));
}

#[test]
fn zero_roots_go_on_above_the_table() {
    let mut node = zero_root(63);
    for depth in 64..70 {
        node = hash_pair(&node, &node);
        assert_eq!(zero_root(depth), node);
    }
}

#[test]
fn a_swap_compared_on_several_threads_marks_the_same_chunks() {
    let mut rng = Rng(77);
    for (len, next_len, threads) in [(100_000usize, 100_000usize, 8usize), (100_000, 100_000, 3), (100_000, 70_001, 8), (70_001, 100_000, 5), (20_000, 20_000, 8), (100_000, 100_000, 1)] {
        for shape in [Shape::Fixed { depth: 38 }, Shape::Progressive] {
            let first: Vec<u64> = (0..len).map(|_| rng.next()).collect();
            let mut next: Vec<u64> = first.iter().copied().chain((len..next_len).map(|index| index as u64)).take(next_len).collect();
            for _ in 0..300 {
                let index = rng.below(next_len);
                next[index] = rng.next();
            }
            let last = next_len - 1;
            next[last] ^= 1;
            next[0] ^= 1;
            let mut column: Column<u64> = Column::new(shape, first.clone());
            column.root(4);
            let old = column.swap_all_on(next.clone(), threads);
            assert!(old == first);
            let mut plain: Column<u64> = Column::new(shape, next.clone());
            assert_eq!(column.root(threads), plain.root(1), "{:?} {} to {} on {}", shape, len, next_len, threads);
            let back = column.swap_all_on(old, threads);
            assert!(back == next);
            let mut plain: Column<u64> = Column::new(shape, first);
            assert_eq!(column.root(2), plain.root(1));
        }
    }
}
