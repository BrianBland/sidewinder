use std::collections::BTreeMap;
use std::sync::Arc;

use seglog::bytes::put_u64;
use seglog::file::{named, open as open_file, File};
use sys::numbers::{O_CREAT, O_RDONLY, O_RDWR, O_TRUNC};

use crate::{entries, open, Annals, Chart, Error, Flaw, Gate, Limits, Opened, Settings, Step, Word, Writer, ACCOUNTS};

const LOOSE: &[u8] = b".state";
const DENSE: &[u8] = b".olds";
const HEAD: usize = 88;
const CHAIN: u64 = 8453;

struct Dice {
    state: u64,
}

impl Dice {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }

    fn word(&mut self) -> Word {
        let mut out = [0u8; 32];
        for byte in out.iter_mut() {
            *byte = self.next() as u8;
        }
        out
    }

    fn bytes(&mut self, len: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while (out.len() as u64) < len {
            out.push(self.next() as u8);
        }
        out
    }
}

fn worded(head: u64, tail: u64) -> Word {
    let mut out = [0u8; 32];
    put_u64(out.as_mut_slice(), 0, head.swap_bytes());
    put_u64(out.as_mut_slice(), 12, tail.swap_bytes());
    out
}

const TWIN: u64 = 8;

fn account_key(account: u64) -> Word {
    let mut word = worded(7 + account / 3, account + 1);
    word[11] = account.min(TWIN) as u8;
    word[15] = account.min(TWIN - 1) as u8;
    word
}

fn slot_key(slot: u64) -> Word {
    let mut word = worded(slot / 4, slot);
    word[11] = slot.min(TWIN) as u8;
    word
}

fn prefix_for(name: &str, at: u64) -> Vec<u8> {
    format!("/tmp/sw-annals-{}-{}-{}-", sys::thread::getpid(), name, at).into_bytes()
}

fn to_read(prefix: &[u8], seq: u64) -> Result<(File, &'static [u8]), Error> {
    let read = |suffix: &'static [u8]| open_file(named(prefix, seq, suffix).as_slice(), O_RDONLY).map(|file| (file, suffix));
    read(DENSE).or_else(|_| read(LOOSE))
}

fn present(prefix: &[u8]) -> Vec<u64> {
    (1..400).filter(|seq| to_read(prefix, *seq).is_ok()).collect()
}

fn finished(prefix: &[u8]) -> Vec<u64> {
    (1..400).filter(|seq| to_read(prefix, *seq).is_ok_and(|(_, suffix)| suffix == DENSE)).collect()
}

fn contents(prefix: &[u8], seq: u64) -> Vec<u8> {
    let (file, _) = to_read(prefix, seq).unwrap();
    let mut bytes = Vec::new();
    loop {
        let have = bytes.len();
        bytes.resize(have + 65_536, 0);
        let got = file.read_some(&mut bytes[have..], have as u64).unwrap();
        bytes.truncate(have + got);
        if got < 65_536 {
            return bytes;
        }
    }
}

fn overwrite(prefix: &[u8], seq: u64, bytes: &[u8]) {
    let (_, suffix) = to_read(prefix, seq).unwrap();
    open_file(named(prefix, seq, suffix).as_slice(), O_RDWR | O_CREAT | O_TRUNC).unwrap().write_all(bytes, 0).unwrap();
}

fn take_away(prefix: &[u8], seq: u64) {
    seglog::file::remove(prefix, seq, LOOSE);
    seglog::file::remove(prefix, seq, DENSE);
}

fn clear(prefix: &[u8]) {
    for seq in present(prefix) {
        take_away(prefix, seq);
    }
}

type Values = BTreeMap<(Word, Word), Vec<u8>>;

struct Block {
    number: u64,
    skipped: u64,
    hash: Word,
    parent: Word,
    olds: Vec<((Word, Word), Vec<u8>)>,
    after: Values,
}

struct World {
    dice: Dice,
    start: (u64, Word),
    before: Values,
    blocks: Vec<Block>,
    log: usize,
    twins: bool,
    pressed: u64,
}

impl World {
    fn new(seed: u64) -> World {
        let mut dice = Dice { state: seed };
        let start = (100 + dice.below(50), dice.word());
        World { dice, start, before: BTreeMap::new(), blocks: Vec::new(), log: 0, twins: seed % 3 == 0, pressed: 0 }
    }

    fn head(&self) -> (u64, Word) {
        self.blocks.last().map_or(self.start, |block| (block.number, block.hash))
    }

    fn state(&self) -> &Values {
        self.blocks.last().map_or(&self.before, |block| &block.after)
    }

    fn value(&mut self, most: u64) -> Vec<u8> {
        let len = 1 + self.dice.below(most);
        let mut value = self.dice.bytes(len);
        value[0] |= 0xf0;
        value
    }

    fn grow(&mut self) -> Step {
        let (number, parent) = self.head();
        let mut after = self.state().clone();
        let mut touched: Vec<(Word, Word)> = vec![(account_key(1), slot_key(5)), (ACCOUNTS, account_key(1))];
        after.insert(touched[0], number.to_be_bytes().to_vec());
        after.insert(touched[1], self.value(70));
        for _ in 0..self.dice.below(12) {
            let account = self.dice.below(TWIN + self.twins as u64);
            let name = (ACCOUNTS, account_key(account));
            touched.push(name);
            let exists = after.contains_key(&name);
            if exists && account != 1 && self.dice.below(4) == 0 {
                after.remove(&name);
                let slots: Vec<(Word, Word)> = after.keys().filter(|key| key.0 == name.1).copied().collect();
                for slot in slots {
                    after.remove(&slot);
                    touched.push(slot);
                }
                if self.dice.below(2) == 0 {
                    continue;
                }
            }
            after.insert(name, self.value(70));
            for _ in 0..self.dice.below(4) {
                let slot = (name.1, slot_key(self.dice.below(TWIN + 2)));
                touched.push(slot);
                if self.dice.below(3) == 0 {
                    after.remove(&slot);
                } else {
                    after.insert(slot, self.value(32));
                }
            }
        }
        if self.dice.below(3) != 0 {
            touched.reverse();
        }
        let before = self.state();
        let mut olds: Vec<((Word, Word), Vec<u8>)> = Vec::new();
        for (trie, path) in touched {
            let key = (trie, path);
            if before.get(&(trie, path)) != after.get(&(trie, path)) && !olds.iter().any(|old| old.0 == key) {
                olds.push((key, before.get(&(trie, path)).cloned().unwrap_or_default()));
            }
        }
        let skipped = if self.dice.below(12) == 0 { self.dice.below(31) } else { 0 };
        self.blocks.push(Block { number: number + 1 + skipped, skipped, hash: self.dice.word(), parent, olds, after });
        self.log += 1;
        self.step(self.blocks.len() - 1)
    }

    fn step(&self, at: usize) -> Step {
        let block = &self.blocks[at];
        let mut step = Step::new(block.number, block.skipped, block.hash, block.parent);
        for (key, old) in block.olds.iter() {
            step.keep(&key.0, &key.1, old.as_slice());
        }
        step
    }

    fn shrink(&mut self, count: usize) {
        let left = self.blocks.len() - count.min(self.blocks.len()).min(self.log);
        self.log -= self.blocks.len() - left;
        self.blocks.truncate(left);
    }

    fn open(&self, prefix: &[u8], limits: Limits) -> Opened {
        let (number, hash) = self.head();
        let settings = Settings { prefix: prefix.to_vec(), chain: CHAIN, limits };
        let mut back = 0;
        open(settings, present(prefix).as_slice(), number, &hash, || {
            back += 1;
            if back <= self.log.min(self.blocks.len()) { Some(self.step(self.blocks.len() - back)) } else { None }
        })
    }

    fn known(&self) -> Vec<(u64, Word, &Values)> {
        let mut known = vec![(self.start.0, self.start.1, &self.before)];
        known.extend(self.blocks.iter().map(|block| (block.number, block.hash, &block.after)));
        known
    }

    fn compare(&self, chart: &Chart, oldest: u64) {
        self.compare_some(chart, oldest, 0, 1);
    }

    fn compare_range(&self, chart: &Chart, number: u64, values: &Values, draw: &[u8]) {
        let accounts = draw[0] % 3 == 0;
        let trie = if accounts { ACCOUNTS } else { account_key(draw[0] as u64 % 10) };
        let name = |at: u8| if accounts { account_key(at as u64 % 10) } else { slot_key(at as u64 % 10) };
        let (from, to) = (name(draw[1]).min(name(draw[2])), name(draw[1]).max(name(draw[2])));
        let enough = if draw[3] < 200 { 100 } else { 1 + draw[3] as usize % 4 };
        let found = match chart.range(&trie, &from, &to, number, enough) {
            Err(Error::Gone) if number < self.pressed => return,
            found => found.unwrap(),
        };
        assert!(found.is_sorted_by(|left, right| left.0 < right.0));
        let found: BTreeMap<Word, Vec<u8>> = found.into_iter().collect();
        assert!(found.len() <= enough && found.keys().all(|path| *path >= from && *path <= to));
        let alike = [name(8), name(9)];
        let sure = |path: &Word| from > alike[0] || to < alike[1] || !alike.contains(path);
        for path in (0..10).map(name) {
            let alone = if path < from || path > to { None } else { chart.find(&trie, &path, number).unwrap() };
            if (found.len() < enough && sure(&path)) || found.contains_key(&path) {
                assert_eq!(found.get(&path), alone.as_ref(), "{} at {}", path[19], number);
            }
        }
        if found.len() < enough {
            let mut then: BTreeMap<Word, Vec<u8>> = self.state().range((trie, from)..=(trie, to)).map(|(key, value)| (key.1, value.clone())).collect();
            then.extend(found);
            then.retain(|path, value| !value.is_empty() && sure(path));
            let wanted: BTreeMap<Word, Vec<u8>> = values.range((trie, from)..=(trie, to)).map(|(key, value)| (key.1, value.clone())).filter(|(path, _)| sure(path)).collect();
            assert_eq!(then, wanted);
        }
    }

    fn compare_some(&self, chart: &Chart, oldest: u64, from: u64, each: u64) {
        assert_eq!((chart.number(), chart.hash()), self.head());
        assert_eq!(chart.oldest(), Ok(oldest));
        let head = self.state();
        let mut previous = 0;
        for (number, hash, values) in self.known() {
            let before = std::mem::replace(&mut previous, number);
            if (number + from) % each != 0 && number != oldest {
                continue;
            }
            for missing in (before + 1).max(oldest)..number {
                assert!(!chart.has(missing) && chart.hash_of(missing) == Ok(None), "{}", missing);
            }
            assert_eq!(chart.has(number), number >= oldest, "{}", number);
            if number < oldest {
                continue;
            }
            assert_eq!(chart.hash_of(number), Ok(Some(hash)));
            for account in 0..10 {
                let mut names = vec![(ACCOUNTS, account_key(account))];
                names.extend((0..10).map(|slot| (account_key(account), slot_key(slot))));
                for (trie, path) in names {
                    let now = head.get(&(trie, path)).cloned().unwrap_or_default();
                    let said = chart.find(&trie, &path, number).unwrap().unwrap_or(now);
                    assert_eq!(said, values.get(&(trie, path)).cloned().unwrap_or_default(), "{} {} at {}", account, path[19], number);
                }
            }
            for draw in hash.chunks(4) {
                self.compare_range(chart, number, values, draw);
            }
        }
        assert!(!chart.has(previous + 1));
    }
}

struct Calm;

impl Gate for Calm {
    fn wait(&self) {}
    fn written(&self, _fd: i32, _offset: u64, _len: u64) {}
}

fn limits() -> Limits {
    Limits { budget: u64::MAX, segment: 12_000, rows: 40, keys: 200, gap: 20, loose: 50 }
}

fn live(seed: u64, budget: bool) -> (u64, u64) {
    let mut world = World::new(seed);
    let prefix = prefix_for(if budget { "budget" } else { "model" }, seed);
    let limits = if budget { Limits { budget: 60_000 + world.dice.below(60_000), ..limits() } } else { limits() };
    let mut oldest = world.start.0;
    let Opened { mut annals, mut writer, .. } = world.open(&prefix, limits);
    let (mut files, mut shortened, mut unsaved) = (0, 0, 0);
    for _ in 0..160 {
        match world.dice.below(20) {
            0 | 1 => {
                let deep = if world.dice.below(3) == 0 { 40 } else { 3 };
                let count = 1 + world.dice.below(deep) as usize;
                world.shrink(count);
                unsaved = unsaved.max(1);
                let (number, hash) = world.head();
                annals.rewind(number, &hash);
                oldest = oldest.min(number);
            }
            2 => {
                let count = world.dice.below(4) as usize;
                world.shrink(count);
                let (head, whole) = (world.head().0, world.log);
                world.log = whole.min(world.dice.below(60) as usize);
                let opened = world.open(&prefix, limits);
                assert!(opened.refused.is_empty() && opened.recovered <= world.log);
                let believed = opened.annals.chart().oldest().unwrap();
                assert!(believed <= head && (believed <= oldest.min(head) || budget || unsaved > world.log), "{} {}", believed, oldest);
                files += (opened.recovered < world.blocks.len() && believed < head) as u64;
                world.log = whole;
                oldest = believed;
                (annals, writer) = (opened.annals, opened.writer);
            }
            _ => {
                for _ in 0..1 + world.dice.below(6) {
                    let step = world.grow();
                    assert!(annals.follows(&step));
                    annals.push(step);
                    unsaved += 1;
                }
            }
        }
        if world.dice.below(3) == 0 {
            writer.flush(&Calm).unwrap();
            while world.dice.below(4) > 0 && annals.presser().press(&Calm).unwrap() {}
            world.pressed = world.pressed.max(world.head().0);
            unsaved = 0;
            assert!(annals.waiting() == 0 && annals.disk_bytes() <= limits.budget);
            let left = annals.chart().oldest().unwrap();
            assert!(left == oldest || (budget && left > oldest));
            shortened += (left != oldest) as u64;
            oldest = left;
        }
        if world.dice.below(3) == 0 {
            let (from, each) = (world.dice.next() >> 1, 1 + world.blocks.len() as u64 / 3);
            world.compare_some(&annals.chart(), oldest, from, each);
        }
    }
    world.compare_some(&annals.chart(), oldest, seed, 3);
    clear(&prefix);
    (files, shortened)
}

#[test]
fn every_block_reads_as_it_was() {
    let files: u64 = (0..9).map(|seed| live(seed, false).0).sum();
    assert!(files > 10, "{}", files);
}

#[test]
fn a_budget_takes_the_oldest_blocks() {
    let shortened: u64 = (0..10).map(|seed| live(1000 + seed, true).1).sum();
    assert!(shortened > 20, "{}", shortened);
}

fn filled(name: &str, seed: u64, blocks: u64) -> (World, Vec<u8>, Arc<Annals>, Writer) {
    let mut world = World::new(seed);
    let prefix = prefix_for(name, seed);
    let Opened { annals, mut writer, .. } = world.open(&prefix, limits());
    for _ in 0..blocks {
        annals.push(world.grow());
        writer.flush(&Calm).unwrap();
        while annals.presser().press(&Calm).unwrap() {}
    }
    world.pressed = world.head().0;
    (world, prefix, annals, writer)
}

#[test]
fn no_damaged_byte_gives_a_wrong_value() {
    let (mut world, prefix, _, _) = filled("damage", 7, 150);
    let seqs = finished(&prefix);
    assert!(seqs.len() > 2);
    let names: Vec<(Word, Word)> = (0..10).flat_map(|account| (0..11).map(move |slot| if slot == 10 { (ACCOUNTS, account_key(account)) } else { (account_key(account), slot_key(slot)) })).collect();
    let (mut refused, mut cut) = (0, 0);
    for round in 0..100 {
        let seq = seqs[world.dice.below(seqs.len() as u64) as usize];
        let whole = contents(&prefix, seq);
        let mut bad = whole.clone();
        match world.dice.below(5) {
            0 => bad.truncate(1 + world.dice.below(whole.len() as u64 - 1) as usize),
            1 => {
                let from = world.dice.below(whole.len() as u64) as usize;
                let to = whole.len().min(from + 200);
                bad[from..to].fill(0);
            }
            2 => bad[world.dice.below(HEAD as u64) as usize] ^= 1 << world.dice.below(8),
            _ => bad[world.dice.below(whole.len() as u64) as usize] ^= 1 << world.dice.below(8),
        }
        if bad == whole {
            continue;
        }
        overwrite(&prefix, seq, bad.as_slice());
        let others: Vec<(u64, Vec<u8>)> = seqs.iter().filter(|other| **other != seq).map(|other| (*other, contents(&prefix, *other))).collect();
        world.log = 0;
        let opened = world.open(&prefix, limits());
        refused += opened.refused.len();
        assert!(opened.refused.iter().all(|flaw| flaw.0 == seq));
        let chart = opened.annals.chart();
        let mut failed = false;
        for (number, hash, values) in world.known().into_iter().filter(|known| known.0 % 8 == round % 8) {
            match chart.hash_of(number) {
                Ok(None) => continue,
                Ok(found) => assert_eq!(found, Some(hash)),
                Err(error) => {
                    assert_eq!(error, Error::Damaged);
                    failed = true;
                }
            }
            for name in names.iter().skip(number as usize % 3).step_by(3) {
                match chart.find(&name.0, &name.1, number) {
                    Ok(found) => assert_eq!(found.or(world.state().get(name).cloned()).unwrap_or_default(), values.get(name).cloned().unwrap_or_default()),
                    Err(error) => {
                        assert_eq!(error, Error::Damaged);
                        failed = true;
                    }
                }
            }
        }
        if failed {
            cut += 1;
            assert_eq!(opened.annals.broken(), Some(seq));
            opened.annals.give_up(seq);
            let chart = opened.annals.chart();
            assert!(opened.annals.broken().is_none());
            world.compare(&chart, chart.oldest().unwrap());
        }
        for (other, bytes) in others {
            overwrite(&prefix, other, bytes.as_slice());
        }
        overwrite(&prefix, seq, whole.as_slice());
    }
    assert!(refused > 8 && cut > 15, "{} {}", refused, cut);
    clear(&prefix);
}

#[test]
fn a_hole_in_the_files_ends_the_window() {
    let (world, prefix, _, _) = filled("hole", 8, 90);
    let seqs = present(&prefix);
    take_away(&prefix, seqs[seqs.len() / 2]);
    let mut opened = world.open(&prefix, limits());
    let oldest = opened.annals.chart().oldest().unwrap();
    assert!(oldest > world.start.0 && oldest < world.head().0);
    world.compare(&opened.annals.chart(), oldest);
    opened.writer.flush(&Calm).unwrap();
    assert_eq!(present(&prefix), seqs[seqs.len() / 2 + 1..]);
    clear(&prefix);
}

#[test]
fn a_chart_keeps_its_answers_until_its_blocks_are_undone() {
    let (mut world, prefix, annals, _) = filled("reader", 10, 80);
    let chart = annals.chart();
    let name = (account_key(1), slot_key(5));
    let old: Vec<Word> = world.known().iter().map(|known| known.1).collect();
    let answers = |chart: &Chart| world.known().iter().take(old.len()).map(|(number, _, _)| chart.find(&name.0, &name.1, *number)).collect::<Vec<Result<Option<Vec<u8>>, Error>>>();
    let before = answers(&chart);
    assert!(before.iter().all(|answer| answer.is_ok()) && before.last() == Some(&Ok(None)));
    let step = world.grow();
    annals.push(step);
    let (number, hash) = (world.blocks[70].number, world.blocks[70].hash);
    let answers = |chart: &Chart| world.known().iter().take(old.len()).map(|(number, _, _)| chart.find(&name.0, &name.1, *number)).collect::<Vec<Result<Option<Vec<u8>>, Error>>>();
    assert_eq!(answers(&chart), before);
    annals.rewind(number, &hash);
    assert!(answers(&chart).iter().take(old.len() - 1).all(|answer| *answer == Err(Error::Gone)));
    assert_eq!(chart.range(&name.0, &name.1, &name.1, number, 1), Err(Error::Gone));
    assert_eq!(annals.chart().find(&name.0, &name.1, number), Ok(None));
    clear(&prefix);
}

#[test]
fn what_the_writer_makes_is_read_back_and_nothing_else_is() {
    let mut dice = Dice { state: 13 };
    let mut taken = 0;
    for _ in 0..3000 {
        let mut step = Step::new(9, 1, dice.word(), dice.word());
        for _ in 0..dice.below(9) {
            let len = dice.below(20);
            let (trie, path) = (worded(dice.below(3), 1), slot_key(dice.below(40)));
            step.keep(&trie, &path, dice.bytes(len).as_slice());
        }
        assert_eq!(entries(step.payload()).as_ref(), Some(&step.tags));
        let mut bad = step.payload().to_vec();
        for _ in 0..1 + dice.below(3) {
            let at = dice.below(bad.len() as u64) as usize;
            bad[at] = if dice.below(2) == 0 { bad[at] ^ 1 << dice.below(8) } else { dice.next() as u8 };
        }
        if dice.below(4) == 0 {
            bad.truncate(dice.below(bad.len() as u64) as usize);
        }
        taken += entries(bad.as_slice()).is_some() as u64;
    }
    assert!(taken > 0 && taken < 2500, "{}", taken);
}

#[test]
fn a_range_reads_little_of_a_key_that_changes_in_every_block() {
    const BLOCKS: u64 = 3000;
    let prefix = prefix_for("hot", 0);
    let settings = Settings { prefix: prefix.clone(), chain: CHAIN, limits: Limits { budget: u64::MAX, segment: 1 << 30, rows: 1700, keys: 1 << 30, gap: 1, loose: 1 << 30 } };
    let Opened { annals, mut writer, .. } = open(settings, &[], 0, &[0; 32], || None);
    let value = |path: u64, number: u64| (path << 32 | number).to_be_bytes().to_vec();
    let rare = |number: u64| number == 700 || number == 2100;
    let mut places = Vec::new();
    let mut at = [HEAD, HEAD];
    for number in 1..=BLOCKS {
        let mut step = Step::new(number, 0, worded(1, number), if number == 1 { [0; 32] } else { worded(1, number - 1) });
        for path in 0..5 {
            if path % 2 == 0 || rare(number) {
                step.keep(&ACCOUNTS, &slot_key(path), value(path, number).as_slice());
            }
        }
        let seq = if number <= 1700 { 1 } else { 2 };
        places.extend(step.tags.iter().map(|(_, place)| (seq, at[seq - 1] + 24 + *place as usize, number)));
        at[seq - 1] += 24 + step.payload().len().div_ceil(8) * 8;
        annals.push(step);
    }
    writer.flush(&Calm).unwrap();
    assert_eq!(present(&prefix), [1, 2]);
    let files = [contents(&prefix, 1), contents(&prefix, 2)];
    let chart = annals.chart();
    for number in [0, 1, 299, 700, 1500, 1699, 1700, 2099, 2100, 2998, 2999] {
        let next = |path: u64| if path % 2 == 0 { Some(number + 1) } else { (number + 1..=BLOCKS).find(|number| rare(*number)) };
        let wanted: BTreeMap<Word, Vec<u8>> = (0..5).filter_map(|path| Some((slot_key(path), value(path, next(path)?)))).collect();
        let mut torn = files.clone();
        for (seq, at, block) in places.iter() {
            if !rare(*block) && *block != number + 1 {
                torn[seq - 1][*at + 9] ^= 1;
            }
        }
        overwrite(&prefix, 1, torn[0].as_slice());
        overwrite(&prefix, 2, torn[1].as_slice());
        for enough in [3, 5, 9] {
            let found = chart.range(&ACCOUNTS, &slot_key(0), &slot_key(9), number, enough).unwrap();
            assert_eq!(found.len(), enough.min(wanted.len()));
            assert!(found.iter().all(|(path, value)| wanted.get(path) == Some(value)), "at {}", number);
        }
    }
    clear(&prefix);
}

#[test]
fn only_steps_that_follow_each_other_are_joined() {
    let hash = |fork: u64, number: u64| worded(fork, number);
    let key = account_key(1);
    let step = |fork: u64, number: u64, parent: Word, old: u8| {
        let mut step = Step::new(number, 0, hash(fork, number), parent);
        step.keep(&ACCOUNTS, &key, &[old]);
        step
    };
    let prefix = prefix_for("joined", 0);
    let settings = || Settings { prefix: prefix.clone(), chain: CHAIN, limits: limits() };
    let mut forks = [1, 1, 1, 2, 2].iter();
    let mut number = 10;
    let Opened { annals, recovered, .. } = open(settings(), &[], 10, &hash(1, 10), || {
        let fork = *forks.next()?;
        number -= 1;
        Some(step(fork, number + 1, hash(1, number), number as u8))
    });
    assert_eq!((recovered, annals.chart().oldest()), (3, Ok(7)));
    let held = |annals: &Arc<Annals>| {
        let chart = annals.chart();
        (chart.oldest().unwrap()..=chart.number()).map(|number| chart.find(&ACCOUNTS, &key, number).unwrap().map(|value| value[0])).collect::<Vec<Option<u8>>>()
    };
    assert_eq!(held(&annals), [Some(7), Some(8), Some(9), None]);
    annals.push(step(1, 11, hash(1, 10), 10));
    assert_eq!(held(&annals), [Some(7), Some(8), Some(9), Some(10), None]);
    annals.push(step(1, 13, hash(1, 12), 12));
    assert_eq!((annals.chart().oldest(), held(&annals)), (Ok(12), vec![Some(12), None]));
    annals.push(step(1, 14, hash(2, 13), 13));
    assert_eq!((annals.chart().oldest(), annals.chart().hash_of(13)), (Ok(13), Ok(Some(hash(2, 13)))));
    assert_eq!(held(&annals), [Some(13), None]);
    clear(&prefix);
}

#[test]
fn an_account_in_a_finished_file_keeps_all_but_its_storage_root() {
    use record::account::{decode_account, encode_account, AccountValue, Locator, ACCOUNT_MAX, EMPTY_STORAGE_ROOT};
    let prefix = prefix_for("accounts", 0);
    clear(&prefix);
    let settings = Settings { prefix: prefix.clone(), chain: CHAIN, limits: Limits { rows: 30, loose: 5, ..limits() } };
    let Opened { annals, mut writer, .. } = open(settings, &[], 0, &[0; 32], || None);
    let account = |number: u64| AccountValue { nonce: number / 7, storage_root: worded(9, number), code_hash: worded(3, 3), ..AccountValue::empty() };
    for number in 1..100 {
        let (mut step, mut value) = (Step::new(number, 0, worded(1, number), if number == 1 { [0; 32] } else { worded(1, number - 1) }), [0u8; ACCOUNT_MAX]);
        let len = encode_account(&account(number), &Locator::none(), &mut value);
        step.keep(&ACCOUNTS, &account_key(1), &value[..len]);
        annals.push(step);
    }
    writer.flush(&Calm).unwrap();
    while annals.presser().press(&Calm).unwrap() {}
    assert!(finished(&prefix).len() >= 2);
    let chart = annals.chart();
    let mut bare = 0;
    for number in 0..98 {
        let (found, _) = decode_account(&chart.find(&ACCOUNTS, &account_key(1), number).unwrap().unwrap()).unwrap();
        let wanted = account(number + 1);
        assert!(found.nonce == wanted.nonce && found.code_hash == wanted.code_hash);
        assert!(found.storage_root == wanted.storage_root || found.storage_root == EMPTY_STORAGE_ROOT);
        bare += (found.storage_root == EMPTY_STORAGE_ROOT) as u64;
    }
    assert!(bare > 50);
    clear(&prefix);
}
