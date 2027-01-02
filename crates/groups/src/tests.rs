use crate::cuts::{Entry, cut, even};
use crate::range::{BITS, LEVELS, Span, WAYS, below, between, middle, slot, sound, span};
use crate::words::{Leaf, border_at, depth, encode, filter, find, many, page_at};

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }
}

fn leaves(dice: &mut Dice, count: usize, start: u64, shift: u32) -> Vec<Leaf> {
    let mut border = start;
    (0..count)
        .map(|at| {
            let leaf = Leaf { border, page: at as u32 * 7 + 1 };
            border += (1 + dice.roll(1 << 20)) << shift;
            leaf
        })
        .collect()
}

#[test]
fn a_group_gives_back_what_it_was_made_of() {
    let mut dice = Dice(7);
    for (shift, words_a_page) in [(32, 2), (3, 3)] {
        for count in [1usize, 2, 31, 64] {
            let wanted = leaves(&mut dice, count, 0x30 << 56, shift);
            let words = encode(4, 99, &wanted).unwrap();
            let size = if count == 1 { 4 } else { 2 + words_a_page * count };
            assert_eq!((words.len(), many(&words), depth(&words), filter(&words)), (size, count, 4, 99));
            let found: Vec<Leaf> = (0..count).map(|at| Leaf { border: border_at(&words, at), page: page_at(&words, at) }).collect();
            assert_eq!(found, wanted);
        }
    }
}

#[test]
fn a_list_out_of_order_makes_no_group() {
    let twice = [Leaf { border: 5, page: 1 }, Leaf { border: 5, page: 2 }];
    assert_eq!((encode(0, 0, &twice), encode(0, 0, &[])), (None, None));
}

#[test]
fn a_head_is_found_in_the_last_page_that_starts_at_or_below_it() {
    let mut dice = Dice(11);
    for round in 0..400u32 {
        let depth = round % 30;
        let start = dice.roll(1 << 20) % (1u64 << depth) << (63 - depth) << 1;
        let count = 1 + dice.roll(64) as usize;
        let mut wanted = leaves(&mut dice, count, start, round % 24);
        wanted[0].border = start;
        let mut words = encode(depth, 0, &wanted).unwrap();
        if round % 2 == 0 {
            words.resize(196, 0);
        }
        for leaf in &wanted {
            for head in [leaf.border, leaf.border.saturating_sub(1), leaf.border + 1, start, u64::MAX] {
                let linear = wanted.iter().rposition(|leaf| leaf.border <= head).unwrap_or(0);
                assert_eq!(find(&words, head), linear, "round {round}, head {head:x}");
            }
        }
    }
}

fn entries(dice: &mut Dice, count: u64) -> Vec<Entry> {
    let mut head = 0;
    (0..count)
        .map(|_| {
            head += dice.roll(4) / 2;
            Entry { head, bytes: 30 + dice.roll(40) as u32 }
        })
        .collect()
}

fn weights(entries: &[Entry], ends: &[usize]) -> Vec<u32> {
    let starts = [0].into_iter().chain(ends.iter().copied());
    starts.zip(ends).map(|(from, end)| entries[from..*end].iter().map(|entry| entry.bytes).sum()).collect()
}

#[test]
fn a_cut_fills_every_page_as_far_as_equal_heads_allow() {
    let mut dice = Dice(23);
    for _ in 0..200 {
        let count = 1 + dice.roll(300);
        let entries = entries(&mut dice, count);
        let ends = cut(&entries, 1000).unwrap();
        assert_eq!(ends.last(), Some(&entries.len()));
        let weights = weights(&entries, &ends);
        for (at, end) in ends.iter().enumerate() {
            assert!(weights[at] <= 1000);
            if let Some(next) = entries.get(*end) {
                assert_ne!(next.head, entries[end - 1].head);
                let run: u32 = entries[*end..].iter().take_while(|entry| entry.head == next.head).map(|entry| entry.bytes).sum();
                assert!(weights[at] + run > 1000);
            }
        }
    }
}

#[test]
fn equal_heads_above_a_page_cannot_be_cut() {
    let same = [Entry { head: 3, bytes: 600 }; 2];
    assert_eq!((cut(&same, 1000), even(&same, 2, 1000)), (None, None));
    assert_eq!(cut(&same, 1200), Some(vec![2]));
}

#[test]
fn an_even_cut_leaves_pages_of_nearly_one_size() {
    let mut dice = Dice(5);
    for _ in 0..200 {
        let entries: Vec<Entry> = (0..60 + dice.roll(40)).map(|head| Entry { head, bytes: 30 + dice.roll(40) as u32 }).collect();
        let ends = even(&entries, 5, 4056).unwrap();
        let weights = weights(&entries, &ends);
        let mean = weights.iter().sum::<u32>() / 5;
        assert_eq!(weights.len(), 5);
        assert!(weights.iter().all(|weight| *weight < mean + 32 + 70), "{weights:?}");
    }
    assert_eq!(even(&entries(&mut dice, 400), 2, 4056), None);
}

#[test]
fn the_slots_of_a_group_hold_its_heads_and_no_others() {
    let mut dice = Dice(41);
    for round in 0..4000u32 {
        let level = round % LEVELS;
        let depth = BITS * level + round / 16 % 5;
        let any = dice.roll(u64::MAX);
        let start = if depth == 0 { 0 } else { any >> (64 - depth) << (64 - depth) };
        let Span { first, many } = span(start, depth, level).unwrap();
        assert!(first + many <= WAYS);
        let last = start + (u64::MAX >> depth.min(63) >> (depth / 64));
        assert_eq!((slot(start, level), slot(last, level)), (first, first + many - 1));
    }
    assert_eq!((span(0, 9, 1), span(0, 3, 1), span(0, 64, 16)), (None, None, None));
}

#[test]
fn a_middle_halves_the_range() {
    assert_eq!((middle(0, 0), middle(0x40 << 56, 2), middle(6, 63), middle(6, 64)), (Some(1 << 63), Some(0x60 << 56), Some(7), None));
}

#[test]
fn a_border_between_two_heads_is_the_shortest() {
    assert_eq!(between(0x1234_5678_0000_0000, 0x1234_9abc_def0_0000), 0x1234_8000_0000_0000);
    assert_eq!((between(4, 5), between(0, 1), between(0, u64::MAX)), (5, 1, 1 << 63));
    let mut dice = Dice(3);
    for _ in 0..1000 {
        let (last, gap) = (dice.roll(1 << 50), 1 + dice.roll(1 << 20));
        let border = between(last, last + gap);
        assert!(last < border && border <= last + gap);
    }
}

#[test]
fn leaves_below_a_head_are_counted() {
    let wanted = leaves(&mut Dice(9), 20, 0, 8);
    let counted: Vec<usize> = wanted.iter().map(|leaf| below(&wanted, leaf.border)).collect();
    assert_eq!((counted, below(&wanted, u64::MAX)), ((0..20).collect(), 20));
}

#[test]
fn a_group_read_from_disk_is_checked() {
    let wanted = leaves(&mut Dice(13), 9, 0x40 << 56, 20);
    let good = encode(2, 0, &wanted).unwrap();
    assert!(sound(&good, 0x40 << 56, 2));
    assert!(!sound(&good, 0x40 << 56, 3) && !sound(&good, 0, 2) && !sound(&good[..good.len() - 1], 0x40 << 56, 2));
    let mut bad = good.clone();
    bad[4] |= 1 << 31;
    assert!(!sound(&bad, 0x40 << 56, 2));
    let crooked = encode(2, 0, &[Leaf { border: 1, page: 1 }]).unwrap();
    assert!(!sound(&crooked, 1, 2));
}
