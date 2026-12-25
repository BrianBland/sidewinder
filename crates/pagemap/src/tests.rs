use crate::free::FreeMap;
use crate::number::{BASE_BIT, own_slot, padded};
use crate::place::{assign, grant};
use crate::record::{Body, HEAD, Head, WHOLE, decode_head, finish, push_drop, push_pair, push_run};
use crate::replay::{apply, clear_dropped, fix, name};
use crate::table::{TableHead, decode_table_head, dir_sound, encode_table_head, push_fix, sum_of};

struct Dice(u64);

impl Dice {
    fn roll(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.roll() % limit
    }
}

fn after(model: &[bool], from: u64) -> Option<u64> {
    (from..model.len() as u64).find(|slot| model[*slot as usize])
}

fn before(model: &[bool], from: u64) -> Option<u64> {
    (0..from.min(model.len() as u64)).rev().find(|slot| model[*slot as usize])
}

fn nearest(model: &[bool], hint: u64) -> Option<u64> {
    match (after(model, hint), before(model, hint)) {
        (Some(up), Some(down)) => Some(if up - hint <= hint - down { up } else { down }),
        (Some(up), None) => Some(up),
        (None, down) => down,
    }
}

fn run(model: &[bool], count: u64, from: u64) -> Option<u64> {
    (from..model.len() as u64).find(|start| (*start..*start + count).all(|slot| slot < model.len() as u64 && model[slot as usize]))
}

#[test]
fn the_free_map_answers_as_a_list_of_flags_does() {
    for seed in 1..9u64 {
        let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let slots = [70u64, 4096, 262_144 + 77, 700_000][seed as usize % 4];
        let mut map = FreeMap::new();
        map.extend(slots);
        let mut model = vec![false; slots as usize];
        let dense = seed % 2 == 0;
        for step in 0..6000u64 {
            let slot = if dense { dice.below(slots) } else { dice.below(64) * (slots / 64) + dice.below(3) };
            let slot = slot.min(slots - 1);
            if dice.below(3) > 0 {
                assert_eq!(map.release(slot), slot != 0 && !model[slot as usize]);
                if slot != 0 {
                    model[slot as usize] = true;
                }
            } else {
                assert_eq!(map.take(slot), model[slot as usize]);
                model[slot as usize] = false;
            }
            if step % 7 == 0 {
                let from = dice.below(slots + 130);
                assert_eq!(map.after(from), after(&model, from));
                assert_eq!(map.before(from), before(&model, from));
                assert_eq!(map.nearest(from), nearest(&model, from));
                assert_eq!(map.is_free(from), from < slots && model[from as usize]);
                let count = 1 + dice.below(5);
                assert_eq!(map.run(count, from, u32::MAX), run(&model, count, from));
            }
        }
        let free = model.iter().filter(|flag| **flag).count() as u64;
        assert_eq!(map.free(), free);
        assert_eq!(map.counted(), free);
        assert!(!map.is_free(0));
        let mut left = free;
        let mut at = 0u64;
        while let Some(slot) = map.after(at) {
            assert!(map.take(slot));
            left -= 1;
            at = slot;
        }
        assert_eq!(left, 0);
        assert_eq!(map.free(), 0);
        assert_eq!(map.before(slots), None);
    }
}

#[test]
fn a_longer_map_keeps_what_was_free_and_adds_nothing() {
    let mut map = FreeMap::new();
    map.extend(100);
    assert!(map.release(99));
    assert!(!map.release(100));
    map.extend(300_000);
    assert_eq!(map.free(), 1);
    assert_eq!(map.after(0), Some(99));
    assert!(map.release(299_999));
    assert_eq!(map.after(100), Some(299_999));
    assert_eq!(map.before(299_999), Some(99));
    map.extend(50);
    assert_eq!(map.slots(), 300_000);
}

#[test]
fn runs_are_found_across_words_and_taken_whole_or_not_at_all() {
    let mut map = FreeMap::new();
    map.extend(1000);
    assert_eq!(map.release_run(60, 200), 200);
    assert_eq!(map.release_run(400, 10), 10);
    assert_eq!(map.run_from(60, 500), 200);
    assert_eq!(map.run_from(61, 64), 64);
    assert_eq!(map.run(200, 1, 8), Some(60));
    assert_eq!(map.run(201, 1, 8), None);
    assert_eq!(map.run(10, 261, 8), Some(400));
    assert!(!map.take_run(255, 6));
    assert_eq!(map.free(), 210);
    assert!(map.take_run(100, 160));
    assert_eq!(map.free(), 50);
    assert_eq!(map.run(41, 1, 8), None);
    assert_eq!(map.run(40, 1, 8), Some(60));
    assert_eq!(map.run(3, 1, 0), Some(60));
    assert_eq!(map.run(41, 1, 0), None);
}

fn scattered(dice: &mut Dice, slots: u64, share: u64) -> (FreeMap, Vec<bool>) {
    let mut map = FreeMap::new();
    map.extend(slots);
    let mut model = vec![false; slots as usize];
    for slot in 1..slots {
        if dice.below(100) < share {
            map.release(slot);
            model[slot as usize] = true;
        }
    }
    (map, model)
}

#[test]
fn every_assigned_slot_was_free_or_lies_behind_the_old_end_and_none_is_given_twice() {
    for seed in 1..40u64 {
        let mut dice = Dice(seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
        let slots = 2000 + dice.below(3000);
        let share = dice.below(30);
        let (mut map, model) = scattered(&mut dice, slots, share);
        let count = 1 + dice.below(900) as usize;
        let mut pages = Vec::new();
        let mut old = Vec::new();
        let mut neighbours = Vec::new();
        let mut page = 10u32;
        for _ in 0..count {
            page += 1 + (dice.below(4) == 0) as u32 * dice.below(50) as u32;
            pages.push(page);
            old.push(match dice.below(4) {
                0 => 0,
                1 => BASE_BIT | dice.below(1000) as u32,
                _ => 1 + dice.below(slots - 1) as u32,
            });
            neighbours.push(if dice.below(2) == 0 { 0 } else { 1 + dice.below(slots - 1) as u32 });
        }
        let floor = dice.below(200);
        let free = map.free();
        let returning = old.iter().filter(|word| own_slot(**word) != 0).count() as u64;
        let mut out = Vec::new();
        let placed = assign(&mut map, &pages, &old, &neighbours, floor, &mut out).unwrap();
        assert_eq!(out.len(), count);
        assert_eq!(placed.reused + placed.appended, count as u64);
        assert_eq!(map.free(), free - placed.reused);
        assert_eq!(map.slots(), slots + placed.appended);
        let mut seen = vec![false; map.slots() as usize];
        let mut appended = 0u64;
        for word in out.iter() {
            let slot = *word as u64;
            assert!(slot != 0 && slot < map.slots() && !seen[slot as usize]);
            seen[slot as usize] = true;
            assert!(!map.is_free(slot));
            if slot >= slots {
                assert_eq!(slot, slots + appended);
                appended += 1;
            } else {
                assert!(model[slot as usize]);
            }
        }
        assert_eq!(appended, placed.appended);
        if free >= returning {
            for (word, was) in out.iter().zip(old.iter()) {
                assert!(own_slot(*was) == 0 || (*word as u64) < slots);
            }
        }
        if placed.appended > 0 && free > returning {
            assert!(map.free() <= floor + returning);
        }
        if free > count as u64 + floor {
            assert_eq!(placed.appended, 0);
        }
    }
}

#[test]
fn a_page_lands_beside_the_page_before_it_when_that_place_is_free() {
    let mut map = FreeMap::new();
    map.extend(1000);
    map.release_run(1, 999);
    let mut out = Vec::new();
    assign(&mut map, &[7, 8, 9, 40, 41], &[500, 0, 0, 0, 900], &[0, 0, 0, 300, 0], 0, &mut out).unwrap();
    assert_eq!(out, vec![500, 501, 502, 301, 302]);
    let mut out = Vec::new();
    assign(&mut map, &[100], &[0], &[BASE_BIT | 5], 0, &mut out).unwrap();
    assert_eq!(out, vec![1]);
}

#[test]
fn a_granted_run_is_whole_free_or_new_and_respects_the_floor() {
    let mut map = FreeMap::new();
    map.extend(1);
    assert_eq!(grant(&mut map, 10, 1, 0, 8), Some(1));
    assert_eq!(map.slots(), 11);
    assert_eq!(map.free(), 0);
    map.release_run(3, 6);
    assert_eq!(grant(&mut map, 4, 1, 3, 8), Some(11));
    assert_eq!(grant(&mut map, 4, 1, 2, 8), Some(3));
    assert_eq!(map.free(), 2);
    assert_eq!(grant(&mut map, 3, 1, 0, 8), Some(15));
    assert_eq!(grant(&mut map, 2, 100, 0, 8), Some(7));
    assert_eq!(map.free(), 0);
    assert_eq!(grant(&mut map, 0, 1, 0, 8), None);
}

fn sample(dice: &mut Dice, pairs: u32, runs: u32, drops: u32, meta: usize) -> (Head, Vec<u8>) {
    let mut record = vec![0u8; HEAD];
    for _ in 0..pairs {
        push_pair(&mut record, dice.roll() as u32, 1 + dice.below(1 << 20) as u32, dice.roll());
    }
    for _ in 0..runs {
        push_run(&mut record, dice.roll() as u32, 1 + dice.below(1 << 20) as u32, dice.below(4000) as u32, dice.roll() as u32);
    }
    for _ in 0..drops {
        push_drop(&mut record, dice.roll() as u32, dice.below(20) as u32);
    }
    for _ in 0..meta {
        record.push(dice.roll() as u8);
    }
    let mut head = Head {
        store: dice.roll(),
        epoch: dice.below(9),
        seq: dice.roll(),
        lsn: dice.roll(),
        pairs,
        runs,
        drops,
        flags: WHOLE,
        meta_len: meta as u64,
        slots: dice.roll(),
        body_len: 0,
        body_sum: 0,
    };
    finish(&mut head, &mut record);
    (head, record)
}

#[test]
fn a_record_reads_back_and_any_damage_or_cut_is_refused() {
    let mut dice = Dice(77);
    for (pairs, runs, drops, meta) in [(0u32, 0u32, 0u32, 0usize), (1, 0, 0, 3), (300, 7, 5, 4000), (2, 2, 2, 1)] {
        let (head, record) = sample(&mut dice, pairs, runs, drops, meta);
        assert_eq!(record.len() as u64 % 4096, 0);
        assert_eq!(record.len() as u64, padded(HEAD as u64 + head.body_len));
        let read = decode_head(&record).unwrap();
        assert_eq!(read, head);
        let end = HEAD + read.body_len as usize;
        let body = Body::of(&read, &record[HEAD..end]).unwrap();
        let mut again = vec![0u8; HEAD];
        for index in 0..body.pairs {
            let (page, word, sum) = body.pair(index);
            push_pair(&mut again, page, word, sum);
        }
        for index in 0..body.runs {
            let (page, word, count, lsn) = body.run(index);
            push_run(&mut again, page, word, count, lsn);
        }
        for index in 0..body.drops {
            let (page, order) = body.dropped(index);
            push_drop(&mut again, page, order);
        }
        again.extend_from_slice(body.meta());
        assert_eq!(&again[HEAD..], &record[HEAD..end]);
        assert_eq!(body.meta().len(), meta);
        for at in 0..end {
            let mut damaged = record.clone();
            damaged[at] ^= 1 << (at % 8);
            let sound = match decode_head(&damaged) {
                Some(head) => (head.body_len as usize) <= damaged.len() - HEAD && Body::of(&head, &damaged[HEAD..HEAD + head.body_len as usize]).is_some(),
                None => false,
            };
            assert!(!sound, "byte {at}");
        }
        for cut in [0usize, 1, 50, HEAD - 1] {
            assert!(decode_head(&record[0..cut]).is_none());
        }
        if end > HEAD {
            assert!(Body::of(&read, &record[HEAD..end - 1]).is_none());
        }
    }
}

#[test]
fn a_table_head_reads_back_and_a_directory_must_count_its_chunks_in_order() {
    let head = TableHead { store: 9, epoch: 3, seq: 41, lsn: 1000, granules: 6, chunks: 3, fixes: 2, dir_sum: 0, sums_sum: 5, fixes_sum: 6 };
    let mut dir = Vec::new();
    for entry in [0u32, 1, 2, 0, 0, 3] {
        dir.extend_from_slice(&entry.to_le_bytes());
    }
    let head = TableHead { dir_sum: sum_of(&dir), ..head };
    let mut block = vec![0u8; 4096];
    encode_table_head(&head, &mut block);
    assert_eq!(decode_table_head(&block), Some(head));
    assert_eq!(head.chunks_at(), 8192);
    assert_eq!(head.sums_at(), 8192 + 3 * 4096);
    assert_eq!(head.fixes_at(), head.sums_at() + 4096);
    assert_eq!(head.end(), head.fixes_at() + 4096);
    assert!(dir_sound(&dir, &head));
    for at in 0..96 {
        let mut damaged = block.clone();
        damaged[at] ^= 4;
        assert!(decode_table_head(&damaged).is_none());
    }
    for wrong in [[0u32, 2, 1, 0, 0, 3], [0, 1, 2, 0, 0, 0], [1, 2, 3, 4, 0, 0], [0, 1, 1, 0, 0, 2]] {
        let mut dir = Vec::new();
        for entry in wrong {
            dir.extend_from_slice(&entry.to_le_bytes());
        }
        let head = TableHead { dir_sum: sum_of(&dir), ..head };
        assert!(!dir_sound(&dir, &head));
    }
    assert!(!dir_sound(&dir[0..20], &head));
}

fn body_of<'a>(record: &'a [u8]) -> (Head, Body<'a>) {
    let head = decode_head(record).unwrap();
    let body = Body::of(&head, &record[HEAD..HEAD + head.body_len as usize]).unwrap();
    (head, body)
}

#[test]
fn records_applied_in_order_give_the_table_a_plain_model_gives() {
    for seed in 1..12u64 {
        let mut dice = Dice(seed.wrapping_mul(0x1234_5678_9abc_def1));
        let pages = 5000usize;
        let mut table = vec![0u32; pages];
        let mut model = vec![0u32; pages];
        let mut next_slot = 1u32;
        let mut dropped: Vec<(u32, u32)> = Vec::new();
        for _ in 0..30 {
            let mut record = vec![0u8; HEAD];
            let mut expected_gone: Vec<u32> = Vec::new();
            for (page, order) in dropped.iter() {
                for at in *page..*page + (1 << *order) {
                    model[at as usize] = 0;
                }
            }
            let pairs = dice.below(60) as u32;
            let mut touched = vec![false; pages];
            let mut written = 0u32;
            for _ in 0..pairs {
                let page = dice.below(pages as u64) as u32;
                if touched[page as usize] {
                    continue;
                }
                touched[page as usize] = true;
                push_pair(&mut record, page, next_slot, dice.roll());
                if own_slot(model[page as usize]) != 0 {
                    expected_gone.push(model[page as usize]);
                }
                model[page as usize] = next_slot;
                next_slot += 1;
                written += 1;
            }
            let runs = dice.below(3) as u32;
            let mut run_count = 0u32;
            for _ in 0..runs {
                let count = 1 + dice.below(40) as u32;
                let page = dice.below((pages as u64) - count as u64) as u32;
                if (page..page + count).any(|at| touched[at as usize]) {
                    continue;
                }
                push_run(&mut record, page, next_slot, count, 0);
                for step in 0..count {
                    touched[(page + step) as usize] = true;
                    if own_slot(model[(page + step) as usize]) != 0 {
                        expected_gone.push(model[(page + step) as usize]);
                    }
                    model[(page + step) as usize] = next_slot + step;
                }
                next_slot += count;
                run_count += 1;
            }
            let mut fresh: Vec<(u32, u32)> = Vec::new();
            for _ in 0..dice.below(3) {
                let order = dice.below(5) as u32;
                let page = dice.below((pages as u64) - 32) as u32;
                push_drop(&mut record, page, order);
                fresh.push((page, order));
            }
            let mut head = Head { store: 1, epoch: 0, seq: 1, lsn: 1, pairs: written, runs: run_count, drops: fresh.len() as u32, flags: 0, meta_len: 0, slots: next_slot as u64, body_len: 0, body_sum: 0 };
            finish(&mut head, &mut record);
            let (_, body) = body_of(&record);
            let mut before_record = vec![0u8; HEAD];
            for (page, order) in dropped.iter() {
                push_drop(&mut before_record, *page, *order);
            }
            let mut before_head = Head { drops: dropped.len() as u32, pairs: 0, runs: 0, ..head };
            finish(&mut before_head, &mut before_record);
            let (_, before_body) = body_of(&before_record);
            assert!(clear_dropped(&mut table, &before_body));
            let mut gone = Vec::new();
            assert!(apply(&mut table, &body, next_slot as u64, &mut gone));
            assert_eq!(table, model);
            gone.sort_unstable();
            expected_gone.sort_unstable();
            assert_eq!(gone, expected_gone);
            dropped = fresh;
        }
        let mut map = FreeMap::new();
        map.extend(next_slot as u64);
        map.release_run(1, next_slot as u64 - 1);
        assert!(name(&mut map, &table));
        let named = table.iter().filter(|word| own_slot(**word) != 0).count() as u64;
        assert_eq!(map.free() + named + 1, next_slot as u64);
        let twice = table.iter().position(|word| *word != 0).unwrap();
        let mut again = FreeMap::new();
        again.extend(next_slot as u64);
        again.release_run(1, next_slot as u64 - 1);
        let mut doubled = table.clone();
        let spare = doubled.iter().position(|word| *word == 0).unwrap();
        doubled[spare] = doubled[twice];
        assert!(!name(&mut again, &doubled));
    }
}

#[test]
fn a_record_that_points_outside_the_file_or_the_table_is_refused() {
    let mut table = vec![0u32; 100];
    for (pairs, runs) in [(vec![(100u32, 5u32)], vec![]), (vec![(5, 0)], vec![]), (vec![(5, 50)], vec![]), (vec![(5, BASE_BIT | 3)], vec![]), (vec![], vec![(90u32, 5u32, 11u32)]), (vec![], vec![(10, 45, 6)]), (vec![], vec![(10, 0, 1)])] {
        let mut record = vec![0u8; HEAD];
        for (page, word) in pairs.iter() {
            push_pair(&mut record, *page, *word, 0);
        }
        for (page, word, count) in runs.iter() {
            push_run(&mut record, *page, *word, *count, 0);
        }
        let mut head = Head { store: 1, epoch: 0, seq: 1, lsn: 1, pairs: pairs.len() as u32, runs: runs.len() as u32, drops: 0, flags: 0, meta_len: 0, slots: 50, body_len: 0, body_sum: 0 };
        finish(&mut head, &mut record);
        let (_, body) = body_of(&record);
        let mut gone = Vec::new();
        assert!(!apply(&mut table, &body, 50, &mut gone));
    }
    let mut record = vec![0u8; HEAD];
    push_drop(&mut record, 90, 4);
    let mut head = Head { store: 1, epoch: 0, seq: 1, lsn: 1, pairs: 0, runs: 0, drops: 1, flags: 0, meta_len: 0, slots: 50, body_len: 0, body_sum: 0 };
    finish(&mut head, &mut record);
    let (_, body) = body_of(&record);
    assert!(!clear_dropped(&mut table, &body));
}

#[test]
fn fixes_put_back_the_words_of_the_base_generation() {
    let mut table = vec![7u32; 50];
    let mut fixes = Vec::new();
    push_fix(&mut fixes, 3, 0);
    push_fix(&mut fixes, 49, 12);
    assert!(fix(&mut table, &fixes, 2));
    assert_eq!((table[3], table[49], table[4]), (0, 12, 7));
    let mut outside = Vec::new();
    push_fix(&mut outside, 50, 1);
    assert!(!fix(&mut table, &outside, 1));
}
