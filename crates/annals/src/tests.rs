use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;

use ledger::bytes::{get_u64, put_u64, sum};
use ledger::file::{named, open as open_file, File};
use sys::numbers::{O_CREAT, O_RDONLY, O_RDWR, O_TRUNC};

use crate::chart::{Annals, Chart};
use crate::chunk::{check_chunk, Pen};
use crate::error::{Error, Flaw};
use crate::key::{Key, Word, ACCOUNTS};
use crate::open::{open, Opened, Settings};
use crate::press::{Free, Gate};
use crate::run::{check_index, seed_of, Index, Run, Step, SUFFIX};
use crate::writer::{Did, Limits, Why, Writer};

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
    put_u64(out.as_mut_slice(), 24, tail.swap_bytes());
    out
}

const TWIN: u64 = 8;

fn account_key(account: u64) -> Word {
    let mut word = worded(7 + account / 3, account + 1);
    word[15] = account.min(TWIN - 1) as u8;
    word
}

fn slot_key(slot: u64) -> Word {
    worded(slot / 4, slot)
}

fn prefix_for(name: &str, at: u64) -> Vec<u8> {
    format!("/tmp/sw-annals-{}-{}-{}-", sys::thread::getpid(), name, at).into_bytes()
}

fn to_read(prefix: &[u8], seq: u64) -> Result<File, ledger::Error> {
    open_file(named(prefix, seq, SUFFIX).as_slice(), O_RDONLY)
}

fn present_below(prefix: &[u8], end: u64) -> Vec<u64> {
    (1..end).filter(|seq| to_read(prefix, *seq).is_ok()).collect()
}

fn present(prefix: &[u8]) -> Vec<u64> {
    present_below(prefix, 400)
}

fn contents(prefix: &[u8], seq: u64) -> Vec<u8> {
    let file = to_read(prefix, seq).unwrap();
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
    open_file(named(prefix, seq, SUFFIX).as_slice(), O_RDWR | O_CREAT | O_TRUNC).unwrap().write_all(bytes, 0).unwrap();
}

fn clear(prefix: &[u8]) {
    for seq in present(prefix) {
        crate::writer::remove(prefix, seq);
    }
}

type Values = BTreeMap<(Word, Word), Vec<u8>>;

struct Block {
    number: u64,
    skipped: u64,
    hash: Word,
    parent: Word,
    olds: Vec<(Key, Vec<u8>)>,
    after: Values,
}

struct World {
    dice: Dice,
    start: (u64, Word),
    before: Values,
    blocks: Vec<Block>,
    log: usize,
    calm: bool,
    twins: bool,
    top: u64,
}

impl World {
    fn new(seed: u64) -> World {
        let mut dice = Dice { state: seed };
        let start = (100 + dice.below(50), dice.word());
        World { dice, start, before: BTreeMap::new(), blocks: Vec::new(), log: 0, calm: false, twins: seed % 3 == 0, top: 200 }
    }

    fn head(&self) -> (u64, Word) {
        self.blocks.last().map_or(self.start, |block| (block.number, block.hash))
    }

    fn state(&self) -> &Values {
        self.blocks.last().map_or(&self.before, |block| &block.after)
    }

    fn grow(&mut self) -> Step {
        let (number, parent) = self.head();
        let mut after = self.state().clone();
        let mut touched: Vec<(Word, Word)> = vec![(account_key(1), slot_key(5)), (ACCOUNTS, account_key(1))];
        after.insert(touched[0], number.to_be_bytes().to_vec());
        let len = 1 + self.dice.below(70);
        after.insert(touched[1], self.dice.bytes(len));
        for _ in 0..self.dice.below(if self.calm { 3 } else { 12 }) {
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
            let len = 1 + self.dice.below(70);
            after.insert(name, self.dice.bytes(len));
            for _ in 0..self.dice.below(4) {
                let slot = (name.1, slot_key(self.dice.below(9)));
                touched.push(slot);
                if self.dice.below(3) == 0 {
                    after.remove(&slot);
                } else {
                    let len = 1 + self.dice.below(32);
                    after.insert(slot, self.dice.bytes(len));
                }
            }
        }
        if self.dice.below(3) != 0 {
            touched.reverse();
        }
        let before = self.state();
        let mut olds: Vec<(Key, Vec<u8>)> = Vec::new();
        for (trie, path) in touched {
            let key = Key { trie, path };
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
            step.keep(&key.trie, &key.path, old.as_slice());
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
        open(settings, present_below(prefix, self.top).as_slice(), number, &hash, || {
            back += 1;
            if back <= self.log.min(self.blocks.len()) { Some(self.step(self.blocks.len() - back)) } else { None }
        })
        .unwrap()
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
        let found = chart.range(&trie, &from, &to, number, enough).unwrap();
        assert!(found.is_sorted_by(|left, right| left.0 < right.0));
        let found: BTreeMap<Word, Vec<u8>> = found.into_iter().collect();
        assert!(found.len() <= enough && found.keys().all(|path| *path >= from && *path <= to));
        let mut scratch = Vec::new();
        for path in (0..10).map(name) {
            let alone = if path < from || path > to { None } else { chart.find(&trie, &path, number, &mut scratch).unwrap() };
            if found.len() < enough || found.contains_key(&path) {
                assert_eq!(found.get(&path), alone.as_ref(), "{} at {}", path[31], number);
            }
        }
        if found.len() < enough {
            let mut then: BTreeMap<Word, Vec<u8>> = self.state().range((trie, from)..=(trie, to)).map(|(key, value)| (key.1, value.clone())).collect();
            then.extend(found);
            then.retain(|_, value| !value.is_empty());
            let wanted: BTreeMap<Word, Vec<u8>> = values.range((trie, from)..=(trie, to)).map(|(key, value)| (key.1, value.clone())).collect();
            assert_eq!(then, wanted);
        }
    }

    fn compare_some(&self, chart: &Chart, oldest: u64, from: u64, each: u64) {
        assert_eq!((chart.number(), chart.hash()), self.head());
        assert_eq!(chart.oldest(), oldest);
        let head = self.state();
        let mut scratch = Vec::new();
        let mut previous = 0;
        for (number, hash, values) in self.known() {
            for missing in (previous + 1).max(oldest)..number {
                assert!(!chart.has(missing) && chart.hash_of(missing) == Ok(None), "{}", missing);
            }
            previous = number;
            assert_eq!(chart.has(number), number >= oldest, "{}", number);
            if number < oldest {
                continue;
            }
            if (number + from) % each != 0 && number != oldest {
                continue;
            }
            assert_eq!(chart.hash_of(number), Ok(Some(hash)));
            for account in 0..10 {
                let mut names = vec![(ACCOUNTS, account_key(account))];
                names.extend((0..10).map(|slot| (account_key(account), slot_key(slot))));
                for (trie, path) in names {
                    let now = head.get(&(trie, path)).cloned().unwrap_or_default();
                    let said = chart.find(&trie, &path, number, &mut scratch).unwrap().unwrap_or(now);
                    assert_eq!(said, values.get(&(trie, path)).cloned().unwrap_or_default(), "{} {} at {}", account, path[31], number);
                }
            }
            for draw in hash.chunks(4) {
                self.compare_range(chart, number, values, draw);
            }
        }
        assert!(!chart.has(previous + 1));
    }
}

fn tight(dice: &mut Dice) -> Limits {
    Limits { budget: u64::MAX, memory: u64::MAX, flush_bytes: 2000 + dice.below(6000), flush_steps: 4 + dice.below(20), file: 1 << 20, fan: 2 + dice.below(4) as usize, chunk: 60 + dice.below(900) as usize }
}

fn turns(writer: &mut Writer, most: u64, oldest: &mut u64) {
    for _ in 0..most {
        match writer.turn(true, &Free).unwrap() {
            Did::Nothing => return,
            Did::Work => {}
            Did::Shortened(_, upto) => *oldest = upto,
        }
    }
}

fn unsaved(chart: &Chart) -> usize {
    chart.held.iter().filter(|held| held.run.seq().is_none()).map(|held| held.run.index.steps as usize).sum()
}

fn live(seed: u64, budget: bool) -> (u64, u64) {
    let mut world = World::new(seed);
    let prefix = prefix_for(if budget { "budget" } else { "model" }, seed);
    let mut limits = tight(&mut world.dice);
    if budget {
        limits.budget = 20_000 + world.dice.below(40_000);
        limits.file = limits.budget / 4;
    }
    let mut oldest = world.start.0;
    let Opened { mut annals, mut writer, .. } = world.open(&prefix, limits);
    let (mut merged, mut shortened) = (0, 0);
    for _ in 0..160 {
        match world.dice.below(20) {
            0 | 1 => {
                let deep = if world.dice.below(3) == 0 { 40 } else { 3 };
                let count = 1 + world.dice.below(deep) as usize;
                world.shrink(count);
                let (number, hash) = world.head();
                annals.rewind(number, &hash);
                if number < oldest {
                    oldest = number;
                }
            }
            2 => {
                let count = world.dice.below(4) as usize;
                let kept: Vec<(u64, Vec<u8>)> = present_below(&prefix, writer.next).into_iter().map(|seq| (seq, contents(&prefix, seq))).collect();
                turns(&mut writer, 3, &mut oldest);
                if world.dice.below(3) == 0 {
                    writer.finish(&Free).unwrap();
                    assert_eq!(unsaved(&annals.chart()), 0);
                }
                let left = unsaved(&annals.chart());
                let reach = world.log;
                let mut again = Vec::new();
                let here = present_below(&prefix, writer.next);
                for (seq, bytes) in kept {
                    if world.dice.below(2) == 0 && !here.contains(&seq) {
                        overwrite(&prefix, seq, bytes.as_slice());
                        again.push(seq);
                    }
                }
                if let Some(seq) = here.last() {
                    let whole = contents(&prefix, *seq);
                    let mut torn = whole[..world.dice.below(whole.len() as u64) as usize].to_vec();
                    let gone = torn.len().min(64);
                    torn[..gone].fill(0);
                    overwrite(&prefix, writer.next, torn.as_slice());
                }
                let held = annals.chart().held.iter().map(|held| (held.run.index.base, held.last, held.run.seq().is_some())).collect::<Vec<(u64, u64, bool)>>();
                world.shrink(count);
                let head = world.head().0;
                let covered = held.iter().any(|(base, last, disk)| *disk && *base < head && head <= *last);
                world.top = writer.next + 1;
                let opened = world.open(&prefix, limits);
                assert!(opened.refused.is_empty(), "{:?}", opened.refused);
                assert!(opened.unfinished > 0 || here.is_empty());
                let believed = opened.annals.chart().oldest();
                if covered || left <= reach {
                    assert!(believed <= oldest.min(head), "{} {}", believed, oldest);
                    assert!(believed == oldest.min(head) || budget || !again.is_empty(), "{} {}", believed, oldest);
                }
                oldest = believed;
                (annals, writer) = (opened.annals, opened.writer);
            }
            _ => {
                for _ in 0..1 + world.dice.below(6) {
                    let step = world.grow();
                    assert!(annals.follows(&step));
                    annals.push(step);
                }
            }
        }
        let most = world.dice.below(4);
        let before = present_below(&prefix, writer.next).len();
        let was = oldest;
        turns(&mut writer, most, &mut oldest);
        shortened += (oldest != was) as u64;
        merged += (present_below(&prefix, writer.next).len() < before) as u64;
        let (from, each) = (world.dice.next() >> 1, 1 + world.blocks.len() as u64 / 6);
        world.compare_some(&annals.chart(), oldest, from, each);
        if budget {
            turns(&mut writer, 100, &mut oldest);
            assert!(annals.chart().disk_bytes() <= limits.budget);
            world.compare_some(&annals.chart(), oldest, from, each);
        }
    }
    world.compare(&annals.chart(), oldest);
    for seq in present_below(&prefix, writer.next) {
        crate::writer::remove(&prefix, seq);
    }
    (merged, shortened)
}

#[test]
fn every_block_reads_as_it_was() {
    let mut merged = 0;
    for seed in 0..40 {
        merged += live(seed, false).0;
    }
    assert!(merged > 40, "{}", merged);
}

#[test]
fn a_budget_takes_the_oldest_blocks() {
    let mut shortened = 0;
    for seed in 0..20 {
        shortened += live(1000 + seed, true).1;
    }
    assert!(shortened > 40, "{}", shortened);
}

fn filled(name: &str, seed: u64, blocks: u64, limits: Limits) -> (World, Vec<u8>, Arc<Annals>, Writer) {
    let mut world = World::new(seed);
    let prefix = prefix_for(name, seed);
    let Opened { annals, mut writer, .. } = world.open(&prefix, limits);
    for _ in 0..blocks {
        annals.push(world.grow());
        turns(&mut writer, 9, &mut 0);
    }
    (world, prefix, annals, writer)
}

fn limits() -> Limits {
    Limits { budget: u64::MAX, memory: u64::MAX, flush_bytes: 6000, flush_steps: 50, file: 1 << 20, fan: 4, chunk: 300 }
}

#[test]
fn no_damaged_byte_gives_a_wrong_value() {
    let (mut world, prefix, _, mut writer) = filled("damage", 7, 90, limits());
    writer.finish(&Free).unwrap();
    let seqs = present(&prefix);
    assert!(seqs.len() > 2);
    let names: Vec<(Word, Word)> = (0..10).flat_map(|account| (0..11).map(move |slot| if slot == 10 { (ACCOUNTS, account_key(account)) } else { (account_key(account), slot_key(slot)) })).collect();
    let (mut refused, mut cut) = (0, 0);
    for _ in 0..300 {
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
            _ => bad[world.dice.below(whole.len() as u64) as usize] ^= 1 << world.dice.below(8),
        }
        if bad == whole {
            continue;
        }
        let gone = bad[..64.min(bad.len())].iter().all(|byte| *byte == 0);
        overwrite(&prefix, seq, bad.as_slice());
        let others: Vec<(u64, Vec<u8>)> = seqs.iter().map(|other| (*other, contents(&prefix, *other))).collect();
        world.log = 0;
        let opened = world.open(&prefix, limits());
        refused += opened.refused.len();
        assert!(opened.refused.iter().all(|flaw| flaw.0 == seq && !gone));
        let chart = opened.annals.chart();
        let mut scratch = Vec::new();
        let mut failed = false;
        for (number, hash, values) in world.known() {
            if !chart.has(number) {
                continue;
            }
            match chart.hash_of(number) {
                Ok(found) => assert_eq!(found, Some(hash)),
                Err(error) => {
                    assert_eq!(error, Error::Damaged);
                    failed = true;
                }
            }
            for name in names.iter() {
                match chart.find(&name.0, &name.1, number, &mut scratch) {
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
            let mut writer = opened.writer;
            let last = chart.held.iter().find(|held| held.run.seq() == Some(seq)).unwrap().last;
            assert_eq!(writer.turn(true, &Free), Ok(Did::Shortened(Why::Damage(Some(seq)), last)));
            world.compare(&opened.annals.chart(), last);
        }
        for (other, bytes) in others {
            overwrite(&prefix, other, bytes.as_slice());
        }
        overwrite(&prefix, seq, whole.as_slice());
    }
    assert!(refused > 40 && cut > 40, "{} {}", refused, cut);
    clear(&prefix);
}

#[test]
fn files_of_others_are_refused() {
    let (world, prefix, _, mut writer) = filled("foreign", 8, 60, limits());
    writer.finish(&Free).unwrap();
    let seq = present(&prefix)[0];
    let whole = contents(&prefix, seq);
    let changed = |at: usize, value: u64| {
        let mut bytes = whole.clone();
        put_u64(bytes.as_mut_slice(), at, value);
        let seal = sum(0, &bytes[..56]);
        put_u64(bytes.as_mut_slice(), 56, seal);
        bytes
    };
    for (bytes, flaw) in [(changed(0, 5), Flaw::Foreign), (changed(8, 9), Flaw::Version(9)), (changed(16, 10), Flaw::Chain(10)), (changed(24, seq + 1), Flaw::Damaged), (vec![1; 40], Flaw::Foreign)] {
        overwrite(&prefix, seq, bytes.as_slice());
        assert_eq!(Run::load(&prefix, seq, CHAIN).err(), Some(flaw));
    }
    overwrite(&prefix, seq, whole.as_slice());
    assert_eq!(seed_of(CHAIN, seq), Run::load(&prefix, seq, CHAIN).ok().unwrap().unwrap().seed);
    drop(world);
    clear(&prefix);
}

struct Failing {
    left: Cell<u64>,
}

impl Gate for Failing {
    fn wait(&self) -> bool {
        let left = self.left.get();
        self.left.set(left.saturating_sub(1));
        left > 0
    }

    fn written(&self, _fd: i32, _offset: u64, _len: u64) {}
}

#[test]
fn a_write_given_up_changes_nothing() {
    let (mut world, prefix, annals, mut writer) = filled("stopped", 9, 40, limits());
    for _ in 0..6 {
        annals.push(world.grow());
    }
    let (before, runs) = (present(&prefix), annals.chart().runs());
    assert_eq!(writer.finish(&Failing { left: Cell::new(1) }), Err(Error::Stopped));
    assert_eq!((present(&prefix), annals.chart().runs()), (before, runs));
    world.compare(&annals.chart(), world.start.0);
    writer.finish(&Free).unwrap();
    assert_eq!(unsaved(&annals.chart()), 0);
    world.compare(&annals.chart(), world.start.0);
    clear(&prefix);
}

#[test]
fn a_chart_in_use_outlives_its_files() {
    let (mut world, prefix, annals, mut writer) = filled("reader", 10, 80, limits());
    let chart = annals.chart();
    let (number, hash) = world.head();
    let known: Vec<(u64, Vec<u8>)> = world.known().iter().map(|(number, _, values)| (*number, values.get(&(account_key(1), slot_key(5))).cloned().unwrap_or_default())).filter(|(number, _)| *number > world.start.0).collect::<Vec<(u64, Vec<u8>)>>();
    annals.restart(5, &[9; 32]);
    turns(&mut writer, 5, &mut 0);
    assert!(present(&prefix).is_empty());
    assert_eq!((chart.number(), chart.hash()), (number, hash));
    let mut scratch = Vec::new();
    for (at, value) in known {
        assert_eq!(chart.find(&account_key(1), &slot_key(5), at, &mut scratch).unwrap().or(world.state().get(&(account_key(1), slot_key(5))).cloned()).unwrap_or_default(), value);
    }
    assert!(!annals.follows(&world.grow()));
    clear(&prefix);
}

#[test]
fn a_replaced_run_keeps_a_cut_made_meanwhile() {
    let (mut world, prefix, annals, _) = filled("race", 11, 3, Limits { flush_steps: 1000, flush_bytes: 1 << 30, ..limits() });
    while world.blocks.len() < 12 {
        annals.push(world.grow());
    }
    let chart = annals.chart();
    let parts: Vec<crate::merge::Part> = chart.held.iter().map(|held| crate::merge::Part { run: Arc::clone(&held.run), last: held.last }).collect();
    let runs: Vec<Arc<Run>> = chart.held.iter().map(|held| Arc::clone(&held.run)).collect();
    let merged = Arc::new(crate::merge::in_memory(&parts).unwrap());
    world.shrink(4);
    let (number, hash) = world.head();
    annals.rewind(number, &hash);
    annals.push(world.grow());
    assert!(annals.replace(&runs, &merged));
    assert_eq!(annals.chart().runs(), 2);
    world.compare(&annals.chart(), world.start.0);
    annals.restart(3, &[3; 32]);
    assert!(!annals.replace(&runs, &merged));
    clear(&prefix);
}

#[test]
fn memory_has_a_limit() {
    let mut world = World::new(12);
    world.calm = true;
    let prefix = prefix_for("memory", 12);
    let Opened { annals, mut writer, .. } = world.open(&prefix, Limits { memory: 12_000, ..limits() });
    let mut oldest = world.start.0;
    for _ in 0..200 {
        annals.push(world.grow());
        loop {
            match writer.turn(false, &Free).unwrap() {
                Did::Nothing => break,
                Did::Work => {}
                Did::Shortened(why, upto) => {
                    assert_eq!(why, Why::Memory);
                    oldest = upto;
                }
            }
        }
        assert!(annals.chart().memory_bytes() <= 12_000);
    }
    assert!(oldest > world.start.0);
    assert!(present(&prefix).is_empty());
    world.compare(&annals.chart(), oldest);
}

#[test]
fn decoders_take_only_what_the_writer_makes() {
    let mut dice = Dice { state: 13 };
    let mut taken = 0;
    for round in 0..3000 {
        let mut pen = Pen::new();
        for account in 0..1 + dice.below(4) {
            for slot in 0..1 + dice.below(4) {
                let mut block = 0;
                for _ in 0..1 + dice.below(3) {
                    block += 1 + dice.below(300);
                    let len = dice.below(20);
                    let value = dice.bytes(len);
                    pen.put(&Key { trie: worded(account, 1), path: slot_key(slot) }, block, value.as_slice()).unwrap();
                }
            }
        }
        assert!(check_chunk(pen.body.as_slice()).unwrap().unwrap() > 0);
        let mut bad = pen.body.clone();
        for _ in 0..1 + dice.below(3) {
            let at = dice.below(bad.len() as u64) as usize;
            bad[at] = if dice.below(2) == 0 { bad[at] ^ 1 << dice.below(8) } else { dice.next() as u8 };
        }
        if dice.below(4) == 0 {
            bad.truncate(dice.below(pen.body.len() as u64) as usize);
        }
        taken += check_chunk(bad.as_slice()).unwrap().is_some() as u64;
        assert!(round < 10 || taken > 0);
    }
    assert!(taken < 3000);
}

#[test]
fn indexes_are_checked() {
    let (_, prefix, annals, _) = filled("index", 14, 60, limits());
    let mut dice = Dice { state: 15 };
    let mut taken = 0;
    for held in annals.chart().held.iter() {
        let mut bytes = Vec::new();
        held.run.index.write(&mut bytes);
        assert!(check_index(bytes.as_slice()).unwrap());
        for _ in 0..2000 {
            let mut bad = bytes.clone();
            let at = dice.below(bad.len().min(400) as u64 / 8) as usize * 8;
            let old = get_u64(bad.as_slice(), at);
            put_u64(bad.as_mut_slice(), at, [old ^ 1 << dice.below(64), old.wrapping_add(1), old.wrapping_sub(1), u64::MAX, dice.next()][dice.below(5) as usize]);
            taken += check_index(bad.as_slice()).unwrap() as u64;
        }
        assert!(!check_index(&bytes[..bytes.len() - 8]).unwrap());
        assert!(Index::read(&bytes[8..]).is_none());
    }
    assert!(taken > 0);
    clear(&prefix);
}

#[test]
fn a_range_reads_little_of_a_key_that_changes_in_every_block() {
    let prefix = prefix_for("hot", 0);
    let settings = Settings { prefix: prefix.clone(), chain: CHAIN, limits: Limits { flush_bytes: 1 << 30, flush_steps: 1 << 30, ..limits() } };
    let Opened { annals, mut writer, .. } = open(settings, &[], 0, &[0; 32], || None).unwrap();
    const BLOCKS: u64 = 3000;
    let value = |path: u64, number: u64| (path << 32 | number).to_be_bytes().to_vec();
    let rare = |number: u64| number == 700 || number == 2100;
    for number in 1..=BLOCKS {
        let mut step = Step::new(number, 0, worded(1, number), if number == 1 { [0; 32] } else { worded(1, number - 1) });
        for path in 0..5 {
            if path % 2 == 0 || rare(number) {
                step.keep(&ACCOUNTS, &worded(path / 4, path), value(path, number).as_slice());
            }
        }
        annals.push(step);
        while annals.chart().runs() > 16 && writer.turn(true, &Free).unwrap() == Did::Work {}
    }
    writer.finish(&Free).unwrap();
    let chart = annals.chart();
    assert_eq!((chart.runs(), chart.memory_bytes()), (1, 0));
    let whole = contents(&prefix, 1);
    let fences: Vec<(usize, u32)> = chart.held[0].run.index.fences.iter().map(|fence| (fence.at as usize, fence.block)).collect();
    assert!(fences.len() > 300);
    for number in [0, 1, 299, 700, 1500, 2099, 2100, 2998, 2999] {
        let wanted: BTreeMap<Word, Vec<u8>> = (0..5).filter_map(|path| Some((worded(path / 4, path), value(path, if path % 2 == 0 { number + 1 } else { (number + 1..=BLOCKS).find(|number| rare(*number))? })))).collect();
        let mut torn = whole.clone();
        for (at, block) in fences.iter() {
            if (*block as u64).abs_diff(number) > 40 && *block > 40 && (*block as u64) < BLOCKS - 40 && !rare(*block as u64) {
                torn[*at + 9] ^= 1;
            }
        }
        for enough in [3, 5, 9] {
            overwrite(&prefix, 1, torn.as_slice());
            let found = chart.range(&ACCOUNTS, &worded(0, 0), &worded(2, 0), number, enough).unwrap();
            assert_eq!(found, wanted.iter().take(enough).map(|(path, value)| (*path, value.clone())).collect::<Vec<(Word, Vec<u8>)>>(), "at {}", number);
        }
        overwrite(&prefix, 1, whole.as_slice());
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
    })
    .unwrap();
    assert_eq!((recovered, annals.chart().oldest()), (3, 7));
    let held = |annals: &Annals| {
        let chart = annals.chart();
        (chart.oldest()..=chart.number()).map(|number| chart.find(&ACCOUNTS, &key, number, &mut Vec::new()).unwrap().map(|value| value[0])).collect::<Vec<Option<u8>>>()
    };
    assert_eq!(held(&annals), [Some(7), Some(8), Some(9), None]);
    annals.push(step(1, 11, hash(1, 10), 10));
    assert_eq!(held(&annals), [Some(7), Some(8), Some(9), Some(10), None]);
    annals.push(step(1, 13, hash(1, 12), 12));
    assert_eq!((annals.chart().oldest(), held(&annals)), (12, vec![Some(12), None]));
    annals.push(step(1, 14, hash(2, 13), 13));
    assert_eq!((annals.chart().oldest(), annals.chart().hash_of(13)), (13, Ok(Some(hash(2, 13)))));
    assert_eq!(held(&annals), [Some(13), None]);
    clear(&prefix);
}
