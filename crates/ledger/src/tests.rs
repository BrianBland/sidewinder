use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use evm::Log;

use crate::error::{Error, Flaw};
use crate::file::{remove, File};
use crate::record::{append_block, decode, list_of, seal, Block, Depth, Draft, Receipt};
use crate::writer::{open, Gate, Limits, Opened, Settings, Writer};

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

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            out.push(self.next() as u8);
        }
        out
    }

    fn word(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.bytes(32).as_slice());
        out
    }

    fn maybe(&mut self) -> Option<u64> {
        if self.below(2) == 0 { None } else { Some(self.next()) }
    }
}

fn header_with(dice: &mut Dice) -> Vec<u8> {
    let mut header = vec![0xf9, 0x02, 0x20];
    header.extend_from_slice(dice.bytes(186).as_slice());
    header.extend_from_slice(&[0xb9, 1, 0]);
    header.extend_from_slice(dice.bytes(256).as_slice());
    let more = dice.below(90) as usize;
    header.extend_from_slice(dice.bytes(more).as_slice());
    header
}

fn invented(dice: &mut Dice, number: u64) -> Block {
    let count = dice.below(6) as usize;
    let mut block = Block { number, hash: dice.word(), header: header_with(dice), timestamp_millis: dice.maybe(), transactions: Vec::new(), tx_hashes: Vec::new(), senders: Vec::new(), receipts: Vec::new(), withdrawals: Vec::new() };
    while block.transactions.len() < count {
        let len = dice.below(400) as usize;
        block.transactions.push(dice.bytes(len));
        block.tx_hashes.push(dice.word());
        let mut sender = [0u8; 20];
        sender.copy_from_slice(dice.bytes(20).as_slice());
        block.senders.push(sender);
        let mut logs = Vec::new();
        while dice.below(3) > 0 {
            let topic_count = dice.below(5) as usize;
            let mut topics = [[0u8; 32]; 4];
            for topic in topics[..topic_count].iter_mut() {
                *topic = dice.word();
            }
            let len = dice.below(100) as usize;
            logs.push(Log { address: sender, topics, topic_count, data: dice.bytes(len) });
        }
        block.receipts.push(Receipt {
            type_byte: dice.next() as u8,
            success: dice.below(2) == 0,
            gas_used: dice.next(),
            cumulative_gas_used: dice.next(),
            logs,
            deposit_nonce: dice.maybe(),
            deposit_receipt_version: dice.maybe(),
        });
    }
    if block.timestamp_millis.is_none() {
        let len = dice.below(120) as usize;
        block.withdrawals = dice.bytes(len);
    }
    block
}

fn list_for(block: &Block) -> &[u8] {
    let len = if block.timestamp_millis.is_some() || block.hash[1] % 3 == 0 { 0 } else { block.hash[2] as usize };
    &block.header[..len.min(block.header.len())]
}

fn without_list(dice: &mut Dice) -> [u8; 32] {
    let mut hash = dice.word();
    hash[1] = 0;
    hash
}

fn draft_of(block: &Block) -> Draft<'_> {
    Draft {
        number: block.number,
        hash: &block.hash,
        header: block.header.as_slice(),
        timestamp_millis: block.timestamp_millis,
        transactions: block.transactions.iter().map(|raw| raw.as_slice()).collect(),
        tx_hashes: block.tx_hashes.as_slice(),
        senders: block.senders.as_slice(),
        receipts: block.receipts.as_slice(),
        withdrawals: block.withdrawals.as_slice(),
        access_list: list_for(block),
    }
}

fn encoded(block: &Block) -> Vec<u8> {
    let mut out = Vec::new();
    append_block(&mut out, 0, &draft_of(block));
    out
}

fn encoded_without_list(block: &Block) -> Vec<u8> {
    let mut out = Vec::new();
    append_block(&mut out, 0, &Draft { access_list: &[], ..draft_of(block) });
    out
}

fn prefix_for(name: &str, at: u64) -> Vec<u8> {
    format!("/tmp/sw-ledger-{}-{}-{}-", sys::thread::getpid(), name, at).into_bytes()
}

fn present(prefix: &[u8]) -> Vec<u64> {
    let mut found = Vec::new();
    for seq in 1..400 {
        if File::to_read(prefix, seq).is_ok() {
            found.push(seq);
        }
    }
    found
}

fn clear(prefix: &[u8]) {
    for seq in present(prefix) {
        remove(prefix, seq);
    }
}

fn contents(prefix: &[u8], seq: u64) -> Vec<u8> {
    let file = File::to_read(prefix, seq).unwrap();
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

fn replace(prefix: &[u8], seq: u64, bytes: &[u8]) {
    remove(prefix, seq);
    File::create(prefix, seq).unwrap().write_all(bytes, 0).unwrap();
}

struct Calm;

impl Gate for Calm {
    fn wait(&self) {}
    fn written(&self, _fd: i32, _offset: u64, _len: u64) {}
}

fn small() -> Limits {
    Limits { budget: 1 << 40, segment: 60_000, rows: 40, keys: 120, gap: 5 }
}

fn start(prefix: &[u8], limits: Limits) -> Opened {
    open(Settings { prefix: prefix.to_vec(), chain: CHAIN, limits }, present(prefix).as_slice(), &Calm).unwrap()
}

type Chain = BTreeMap<u64, Rc<Block>>;

fn cut_chain(chain: &mut Chain, from: u64) {
    while let Some((number, _)) = chain.iter().next_back() {
        if *number < from {
            return;
        }
        let number = *number;
        chain.remove(&number);
    }
}

fn same_as(opened: &Opened, chain: &Chain, all: &[Rc<Block>]) {
    let ledger = &opened.ledger;
    let oldest = ledger.oldest().unwrap_or(u64::MAX);
    let last = chain.iter().next_back().map_or(0, |(number, _)| *number);
    for block in all {
        let live = block.number >= oldest && chain.get(&block.number).is_some_and(|kept| kept.hash == block.hash);
        let found = ledger.by_hash(&block.hash, u64::MAX).unwrap();
        assert_eq!(found.is_some(), live);
        for (index, hash) in block.tx_hashes.iter().enumerate() {
            let named = ledger.by_hash(hash, u64::MAX).unwrap();
            assert_eq!(named.is_some(), live);
            if let Some((place, at)) = named {
                assert!(place.hash == block.hash && at == Some(index));
                assert!(ledger.by_hash(hash, block.number - 1).unwrap().is_none());
            }
        }
        if let Some((place, at)) = found {
            assert!(at.is_none() && place.number == block.number && place.transactions() == block.transactions.len());
            assert!(encoded(&ledger.read(&place, Depth::Whole).unwrap()) == encoded(block));
            let logs = ledger.read(&place, Depth::Logs).unwrap();
            assert!(logs.transactions.is_empty() && logs.tx_hashes == block.tx_hashes && logs.receipts.len() == block.receipts.len() && logs.header == block.header);
            assert!(ledger.read(&place, Depth::Header).unwrap().header == block.header);
            assert!(ledger.access_list(&place).unwrap().unwrap_or_default() == list_for(block));
        }
    }
    let mut expected = Vec::new();
    for number in 0..last + 10 {
        let wanted = chain.get(&number).filter(|_| number >= oldest).map(|block| block.hash);
        assert_eq!(ledger.by_number(number).unwrap().map(|place| place.hash), wanted);
        if let Some(hash) = wanted {
            expected.push((number, hash));
        }
    }
    let middle = last / 2;
    let odd = |bloom: &[u8; 256]| bloom[0] & 1 == 1;
    for (from, to) in [(0, last + 10), (middle, middle + 30), (last, last)] {
        let inside: Vec<&(u64, [u8; 32])> = expected.iter().filter(|(number, _)| *number >= from && *number <= to).collect();
        let (count, places) = ledger.survey(from, to, |_| true).unwrap();
        assert_eq!(count, inside.len() as u64);
        assert!(places.iter().map(|place| (place.number, place.hash)).eq(inside.iter().map(|item| **item)));
        let (count, some) = ledger.survey(from, to, odd).unwrap();
        assert_eq!(count, inside.len() as u64);
        assert!(some.iter().map(|place| place.number).eq(inside.iter().map(|item| item.0).filter(|number| chain[number].header[192] & 1 == 1)));
    }
}

struct Play {
    chain: Chain,
    all: Vec<Rc<Block>>,
}

impl Play {
    fn new() -> Play {
        Play { chain: BTreeMap::new(), all: Vec::new() }
    }

    fn step(&mut self, dice: &mut Dice, writer: &mut Writer, gate: &impl Gate) {
        let next = self.chain.iter().next_back().map_or(1000, |(number, _)| *number + 1);
        let number = match dice.below(40) {
            0 => next.saturating_sub(1 + dice.below(60)).max(1),
            1 | 2 => next.saturating_sub(1 + dice.below(4)).max(1),
            3 => next + 1 + dice.below(5),
            4 => next + 20,
            _ => next,
        };
        cut_chain(&mut self.chain, number);
        if dice.below(30) == 0 {
            return writer.cut(number);
        }
        let block = Rc::new(invented(dice, number));
        assert!(writer.put(&draft_of(&block), gate).unwrap());
        self.chain.insert(number, Rc::clone(&block));
        self.all.push(block);
    }
}

#[test]
fn agrees_with_a_map_through_reorgs_gaps_and_restarts() {
    for seed in 0..6 {
        let mut dice = Dice { state: seed };
        let prefix = prefix_for("model", seed);
        clear(prefix.as_slice());
        let mut opened = start(prefix.as_slice(), small());
        let mut play = Play::new();
        for turn in 0..500 {
            play.step(&mut dice, &mut opened.writer, &Calm);
            if dice.below(4) == 0 {
                opened.writer.flush(&Calm).unwrap();
            }
            if turn % 60 == 59 {
                opened.writer.flush(&Calm).unwrap();
                same_as(&opened, &play.chain, play.all.as_slice());
                drop(opened);
                opened = start(prefix.as_slice(), small());
                assert!(opened.torn.is_empty() && opened.refused.is_empty() && opened.scanned.len() <= 1);
                same_as(&opened, &play.chain, play.all.as_slice());
            }
        }
        clear(prefix.as_slice());
    }
}

#[test]
fn stays_within_its_budget_and_gives_up_the_oldest_first() {
    let mut dice = Dice { state: 77 };
    let prefix = prefix_for("budget", 0);
    clear(prefix.as_slice());
    let limits = Limits { budget: 600_000, ..small() };
    let mut opened = start(prefix.as_slice(), limits);
    let mut play = Play::new();
    let mut fullest = 0;
    for turn in 0..900 {
        play.step(&mut dice, &mut opened.writer, &Calm);
        opened.writer.flush(&Calm).unwrap();
        let held: u64 = if turn % 50 == 49 { present(prefix.as_slice()).iter().map(|seq| contents(prefix.as_slice(), *seq).len() as u64).sum() } else { 0 };
        assert!(held <= limits.budget);
        assert!(opened.ledger.size() <= limits.budget);
        fullest = fullest.max(held);
        if turn % 300 == 299 {
            same_as(&opened, &play.chain, play.all.as_slice());
            drop(opened);
            opened = start(prefix.as_slice(), limits);
            same_as(&opened, &play.chain, play.all.as_slice());
        }
    }
    assert!(fullest > limits.budget * 3 / 4);
    assert!(opened.ledger.oldest().unwrap() > *play.chain.iter().next().unwrap().0);
    clear(prefix.as_slice());
}

type Image = Vec<(u64, Vec<u8>)>;

struct Camera {
    prefix: Vec<u8>,
    left: Cell<u64>,
    shot: RefCell<Option<Image>>,
}

impl Camera {
    fn click(&self) {
        let left = self.left.get();
        self.left.set(left.wrapping_sub(1));
        if left == 0 {
            let prefix = self.prefix.as_slice();
            *self.shot.borrow_mut() = Some(present(prefix).into_iter().map(|seq| (seq, contents(prefix, seq))).collect());
        }
    }
}

impl Gate for Camera {
    fn wait(&self) {
        self.click();
    }

    fn written(&self, _fd: i32, _offset: u64, _len: u64) {
        self.click();
    }
}

fn restore(prefix: &[u8], image: &Image) {
    clear(prefix);
    for (seq, bytes) in image {
        replace(prefix, *seq, bytes.as_slice());
    }
}

#[test]
fn a_crash_at_any_moment_leaves_a_state_that_was() {
    let mut inside_seals = 0;
    for seed in 0..60 {
        let mut dice = Dice { state: 1000 + seed };
        let prefix = prefix_for("crash", seed);
        let ruin = prefix_for("ruin", seed);
        clear(prefix.as_slice());
        let mut opened = start(prefix.as_slice(), small());
        let camera = Camera { prefix: prefix.clone(), left: Cell::new(dice.below(200)), shot: RefCell::new(None) };
        let mut play = Play::new();
        let mut before = play.chain.clone();
        while camera.shot.borrow().is_none() {
            before = play.chain.clone();
            play.step(&mut dice, &mut opened.writer, &camera);
            opened.writer.flush(&camera).unwrap();
        }
        let image = camera.shot.borrow_mut().take().unwrap();
        restore(ruin.as_slice(), &image);
        let mut again = start(ruin.as_slice(), small());
        assert!(again.refused.is_empty());
        inside_seals += again.torn.len();
        let reached = if again.writer.reach() == play.chain.iter().next_back().map_or(0, |(number, _)| *number + 1) && play.chain.iter().next_back().is_some_and(|(number, block)| again.ledger.by_number(*number).unwrap().is_some_and(|place| place.hash == block.hash)) { &play.chain } else { &before };
        same_as(&again, reached, play.all.as_slice());
        let mut goes_on = Play { chain: reached.clone(), all: play.all.clone() };
        for _ in 0..60 {
            goes_on.step(&mut dice, &mut again.writer, &Calm);
        }
        again.writer.flush(&Calm).unwrap();
        same_as(&again, &goes_on.chain, goes_on.all.as_slice());
        clear(prefix.as_slice());
        clear(ruin.as_slice());
    }
    assert!(inside_seals > 0);
}

#[test]
fn a_file_cut_at_any_byte_gives_the_state_at_that_byte() {
    let mut dice = Dice { state: 5 };
    let prefix = prefix_for("cut", 0);
    clear(prefix.as_slice());
    let mut opened = start(prefix.as_slice(), small());
    let mut play = Play::new();
    let mut states = vec![(0u64, 0usize, play.chain.clone())];
    for _ in 0..150 {
        play.step(&mut dice, &mut opened.writer, &Calm);
        opened.writer.flush(&Calm).unwrap();
        let seq = *present(prefix.as_slice()).last().unwrap();
        states.push((seq, contents(prefix.as_slice(), seq).len(), play.chain.clone()));
    }
    let image: Image = present(prefix.as_slice()).into_iter().map(|seq| (seq, contents(prefix.as_slice(), seq))).collect();
    let (last, whole) = image.last().unwrap().clone();
    let ruin = prefix_for("cut", 1);
    for turn in 0..60 {
        let mut broken = image.clone();
        let at = if turn < 4 { [0, 63, 64, 4096][turn] } else { dice.below(whole.len() as u64) as usize };
        let bytes = &mut broken.last_mut().unwrap().1;
        match turn % 3 {
            0 => bytes.truncate(at),
            1 if at >= 4096 => bytes[at] ^= 1 << dice.below(8),
            _ => {
                bytes.truncate(at);
                let garbage = dice.below(5000) as usize;
                if at >= 64 {
                    bytes.extend_from_slice(dice.bytes(garbage).as_slice());
                }
            }
        }
        restore(ruin.as_slice(), &broken);
        let again = start(ruin.as_slice(), small());
        let state = states.iter().rev().find(|(seq, len, _)| *seq < last || (*seq == last && *len <= at)).unwrap();
        same_as(&again, &state.2, play.all.as_slice());
    }
    clear(prefix.as_slice());
    clear(ruin.as_slice());
}

#[test]
fn a_flipped_bit_in_a_finished_file_is_never_an_answer() {
    let mut dice = Dice { state: 9 };
    let prefix = prefix_for("flip", 0);
    clear(prefix.as_slice());
    let mut opened = start(prefix.as_slice(), small());
    let mut play = Play::new();
    for _ in 0..250 {
        play.step(&mut dice, &mut opened.writer, &Calm);
        opened.writer.flush(&Calm).unwrap();
    }
    let image: Image = present(prefix.as_slice()).into_iter().map(|seq| (seq, contents(prefix.as_slice(), seq))).collect();
    let ruin = prefix_for("flip", 1);
    let (mut refusals, mut errors, mut lists) = (0, 0, 0);
    for turn in 0..400 {
        let mut broken = image.clone();
        let victim = dice.below(image.len() as u64 - 1) as usize;
        let bytes = &mut broken[victim].1;
        let at = if turn % 4 == 0 { dice.below(136) } else { dice.below(bytes.len() as u64) } as usize;
        bytes[at] ^= 1 << dice.below(8);
        restore(ruin.as_slice(), &broken);
        let again = start(ruin.as_slice(), small());
        refusals += again.refused.len();
        let mut blooms = Vec::new();
        let seen = again.ledger.survey(0, 1 << 40, |bloom| {
            blooms.push(*bloom);
            true
        });
        match seen {
            Ok((_, places)) => {
                assert!(places.iter().all(|place| play.all.iter().any(|block| (block.number, block.hash) == (place.number, place.hash))));
                assert!(blooms.iter().all(|bloom| play.all.iter().any(|block| block.header[192..448] == bloom[..])));
            }
            Err(error) => assert_eq!(error, Error::Damaged),
        }
        for block in play.all.iter() {
            let live = play.chain.get(&block.number).is_some_and(|kept| kept.hash == block.hash);
            match again.ledger.by_hash(&block.hash, u64::MAX) {
                Ok(Some((place, _))) => match again.ledger.read(&place, Depth::Whole) {
                    Ok(found) => {
                        assert!(encoded(&found) == encoded(block) && (live || !again.refused.is_empty()));
                        match again.ledger.access_list(&place) {
                            Ok(list) => assert!(list.unwrap_or_default() == list_for(block)),
                            Err(error) => {
                                assert_eq!(error, Error::Damaged);
                                lists += 1;
                            }
                        }
                    }
                    Err(error) => {
                        assert_eq!(error, Error::Damaged);
                        errors += 1;
                    }
                },
                Ok(None) => {}
                Err(error) => {
                    assert_eq!(error, Error::Damaged);
                    errors += 1;
                }
            }
        }
    }
    assert!(refusals > 0 && errors > 0 && lists > 0);
    clear(prefix.as_slice());
    clear(ruin.as_slice());
}

#[test]
fn a_row_that_points_past_the_last_byte_there_can_be_is_an_error_and_not_a_crash() {
    use crate::book::{close_page, seed_of, PAGE, ROW, ROWS};
    use crate::bytes::{get_u32, get_u64, put_u64};
    let mut dice = Dice { state: 23 };
    let prefix = prefix_for("far", 0);
    clear(prefix.as_slice());
    let mut opened = start(prefix.as_slice(), small());
    let mut play = Play::new();
    for _ in 0..250 {
        play.step(&mut dice, &mut opened.writer, &Calm);
        opened.writer.flush(&Calm).unwrap();
    }
    let mut image: Image = present(prefix.as_slice()).into_iter().map(|seq| (seq, contents(prefix.as_slice(), seq))).collect();
    let sealed = image.len() - 1;
    let mut bent = 0;
    for (seq, bytes) in image[..sealed].iter_mut() {
        let (index_at, rows) = (get_u64(bytes, 64) as usize, get_u64(bytes, 80));
        for number in 0..rows.div_ceil(ROWS) {
            let page = &mut bytes[index_at + number as usize * PAGE..][..PAGE];
            for slot in 0..ROWS.min(rows - number * ROWS) as usize {
                let row = &mut page[slot * ROW..][..ROW];
                if get_u32(row, 16) != 0 && get_u32(row, 20) != 0 {
                    put_u64(row, 0, u64::MAX - 40);
                    bent += 1;
                }
            }
            close_page(page, seed_of(CHAIN, *seq), number);
        }
    }
    assert!(bent > 20, "{bent} rows");
    let ruin = prefix_for("far", 1);
    restore(ruin.as_slice(), &image);
    let again = start(ruin.as_slice(), small());
    assert!(again.refused.is_empty());
    let (mut errors, mut found) = (0, 0);
    for block in play.all.iter() {
        for hash in block.tx_hashes.iter() {
            match again.ledger.by_hash(hash, u64::MAX) {
                Ok(Some((place, _))) => {
                    found += 1;
                    assert!(again.ledger.read(&place, Depth::Whole).is_ok());
                }
                Ok(None) => {}
                Err(error) => {
                    assert!(matches!(error, Error::Io(_)), "{error:?}");
                    errors += 1;
                }
            }
        }
    }
    assert!(errors > 20 && found > 0, "{errors} errors, {found} found");
    clear(prefix.as_slice());
    clear(ruin.as_slice());
}

#[test]
fn blocks_behind_a_damaged_one_do_not_return() {
    let mut dice = Dice { state: 12 };
    let prefix = prefix_for("behind", 0);
    clear(prefix.as_slice());
    let first = invented(&mut dice, 1);
    let mut alike = Vec::new();
    for number in 1..=6 {
        alike.push(Block { number, hash: without_list(&mut dice), header: first.header.clone(), timestamp_millis: None, transactions: Vec::new(), tx_hashes: Vec::new(), senders: Vec::new(), receipts: Vec::new(), withdrawals: Vec::new() });
    }
    let mut opened = start(prefix.as_slice(), small());
    for block in alike.iter() {
        opened.writer.put(&draft_of(block), &Calm).unwrap();
    }
    opened.writer.flush(&Calm).unwrap();
    drop(opened);
    let mut bytes = contents(prefix.as_slice(), 1);
    let size = (bytes.len() - 4096) / 6;
    bytes[4096 + 3 * size + 100] ^= 1;
    replace(prefix.as_slice(), 1, bytes.as_slice());
    let mut opened = start(prefix.as_slice(), small());
    assert_eq!((opened.torn.as_slice(), opened.ledger.reach()), ([1].as_slice(), 4));
    alike[3].hash = without_list(&mut dice);
    opened.writer.put(&draft_of(&alike[3]), &Calm).unwrap();
    opened.writer.flush(&Calm).unwrap();
    drop(opened);
    let opened = start(prefix.as_slice(), small());
    assert_eq!(opened.ledger.reach(), 5);
    assert!(opened.ledger.by_hash(&alike[3].hash, 9).unwrap().is_some() && opened.ledger.by_number(5).unwrap().is_none());
    clear(prefix.as_slice());
}

#[test]
fn foreign_files_are_refused_and_left_alone() {
    let mut dice = Dice { state: 3 };
    let prefix = prefix_for("foreign", 0);
    clear(prefix.as_slice());
    let noise = dice.bytes(5000);
    replace(prefix.as_slice(), 1, noise.as_slice());
    let other = Settings { prefix: prefix.clone(), chain: CHAIN + 1, limits: small() };
    let mut strange = open(other, &[1], &Calm).unwrap();
    assert_eq!(strange.refused, vec![(1, Flaw::Foreign)]);
    assert!(strange.writer.put(&draft_of(&invented(&mut dice, 7)), &Calm).unwrap());
    strange.writer.flush(&Calm).unwrap();
    drop(strange);
    let opened = start(prefix.as_slice(), small());
    assert_eq!(opened.refused, vec![(1, Flaw::Foreign), (2, Flaw::Chain(CHAIN + 1))]);
    assert!(opened.ledger.by_number(7).unwrap().is_none());
    assert!(contents(prefix.as_slice(), 1) == noise);
    clear(prefix.as_slice());
}

#[test]
fn a_failed_write_leaves_a_hole_and_no_replaced_block() {
    let mut dice = Dice { state: 4 };
    let prefix = prefix_for("fail", 0);
    clear(prefix.as_slice());
    let mut opened = start(prefix.as_slice(), small());
    let mut play = Play::new();
    let mut put = |play: &mut Play, writer: &mut Writer, number: u64| {
        let block = Rc::new(invented(&mut dice, number));
        cut_chain(&mut play.chain, number);
        play.all.push(Rc::clone(&block));
        play.chain.insert(number, Rc::clone(&block));
        writer.put(&draft_of(&block), &Calm).unwrap();
    };
    for number in 1..=10 {
        put(&mut play, &mut opened.writer, number);
    }
    opened.writer.flush(&Calm).unwrap();
    let working = std::mem::replace(&mut opened.writer.file, File::to_read(prefix.as_slice(), 1).unwrap());
    put(&mut play, &mut opened.writer, 8);
    put(&mut play, &mut opened.writer, 9);
    assert!(matches!(opened.writer.flush(&Calm), Err(Error::Io(_))));
    assert_eq!(opened.writer.take_lost(), Some((8, 9)));
    cut_chain(&mut play.chain, 8);
    same_as(&opened, &play.chain, play.all.as_slice());
    opened.writer.file = working;
    put(&mut play, &mut opened.writer, 10);
    opened.writer.flush(&Calm).unwrap();
    same_as(&opened, &play.chain, play.all.as_slice());
    drop(opened);
    let opened = start(prefix.as_slice(), small());
    same_as(&opened, &play.chain, play.all.as_slice());
    clear(prefix.as_slice());
}

#[test]
fn what_decodes_encodes_back_to_the_same_bytes() {
    let mut dice = Dice { state: 6 };
    let mut survivors = 0;
    for _ in 0..3000 {
        let mut record = encoded_without_list(&invented(&mut dice, 5));
        let whole = record.clone();
        for _ in 0..dice.below(3) + 1 {
            let at = dice.below(record.len() as u64) as usize;
            record[at] = if dice.below(2) == 0 { dice.next() as u8 } else { record[at] ^ 1 };
        }
        assert!(record == whole || decode(record.as_slice(), 0, Depth::Whole).is_none() || record[..record.len() - 7] == whole[..whole.len() - 7]);
        seal(record.as_mut_slice(), 0);
        if list_of(record.as_slice(), 0).is_some_and(|(_, len)| len != 0) {
            continue;
        }
        if let Some(block) = decode(record.as_slice(), 0, Depth::Whole) {
            let back = encoded_without_list(&block);
            let same = back.len() - 7;
            assert!(back[..same] == record[..same]);
            survivors += 1;
        }
    }
    assert!(survivors > 500 && survivors < 3000);
}

#[test]
fn positional_postings_agree_with_a_full_scan_through_rewrites() {
    use crate::{address_tag, topic_tag, SearchError, Work};
    let mut dice = Dice { state: 12_956 };
    let prefix = prefix_for("postings", 0);
    clear(prefix.as_slice());
    let limits = Limits { budget: 1_100_000, segment: 340_000, rows: 53, keys: 900, gap: 32 };
    let mut opened = start(prefix.as_slice(), limits);
    let mut chain = Chain::new();
    for turn in 0..660 {
        let next = chain.keys().next_back().map_or(1000, |&last| last + 1);
        let number = match turn % 89 {
            88 => next - 11,
            26 => next + 2,
            _ => next,
        };
        cut_chain(&mut chain, number);
        let mut block = invented(&mut dice, number);
        for receipt in &mut block.receipts {
            for log in &mut receipt.logs {
                if dice.below(4) != 0 {
                    log.address = [dice.below(9) as u8; 20];
                }
                for topic in &mut log.topics[..log.topic_count] {
                    if dice.below(3) == 0 {
                        *topic = [dice.below(16) as u8; 32];
                    }
                }
            }
        }
        opened.writer.put(&draft_of(&block), &Calm).unwrap();
        chain.insert(number, Rc::new(block));
        if turn % 44 != 43 {
            continue;
        }
        opened.writer.flush(&Calm).unwrap();
        let oldest = opened.ledger.oldest().unwrap();
        let last = *chain.keys().next_back().unwrap();
        for query in 0..66 {
            let mut from = oldest.saturating_sub(6) + dice.below(last - oldest + 7);
            let mut to = from + dice.below(last - from + 1);
            if query % 5 == 0 {
                from = oldest - 1;
                to = last;
            }
            let a = [dice.below(12) as u8; 20];
            let b = [dice.below(12) as u8; 20];
            let topic = [dice.below(20) as u8; 32];
            let position = dice.below(4) as usize;
            let by_address = query % 3 != 0;
            let by_topic = query % 3 != 1;
            let mut groups = Vec::new();
            if by_address {
                groups.push(vec![address_tag(&a), address_tag(&b)]);
            }
            if by_topic {
                groups.push(vec![topic_tag(position, &topic)]);
            }
            let matching = |log: &Log| {
                (!by_address || log.address == a || log.address == b)
                    && (!by_topic || (position < log.topic_count && log.topics[position] == topic))
            };
            let mut expected = Vec::new();
            let mut total = 0;
            for (&number, block) in chain.range(from..=to) {
                if number >= oldest {
                    total += 1;
                    for (index, log) in block.receipts.iter().flat_map(|receipt| &receipt.logs).enumerate() {
                        if matching(log) {
                            expected.push((number, block.hash, index));
                        }
                    }
                }
            }
            let (count, places) = opened.ledger.survey_logs(from, to, &groups, &mut Work::new(1 << 30), |_| true).unwrap();
            assert_eq!(count, total);
            let mut actual = Vec::new();
            for place in places {
                let block = opened.ledger.read(&place, Depth::Logs).unwrap();
                for (index, log) in block.receipts.iter().flat_map(|receipt| &receipt.logs).enumerate() {
                    if matching(log) {
                        actual.push((block.number, block.hash, index));
                    }
                }
            }
            assert_eq!(actual, expected, "turn={turn} query={query}");
        }
        let groups = vec![vec![address_tag(&[3; 20])]];
        assert!(matches!(opened.ledger.survey_logs(oldest, last, &groups, &mut Work::new(0), |_| true), Err(SearchError::Limit)));
        if turn % 88 == 87 {
            drop(opened);
            opened = start(prefix.as_slice(), limits);
            assert!(opened.refused.is_empty() && opened.torn.is_empty());
        }
    }
    assert!(opened.ledger.oldest().unwrap() > 1000);
    clear(prefix.as_slice());
}

#[test]
fn a_broken_piece_prefix_refuses_dependent_blocks() {
    let mut dice = Dice { state: 70 };
    let prefix = prefix_for("piece", 0);
    clear(prefix.as_slice());
    let mut opened = start(prefix.as_slice(), Limits { rows: 20, keys: 1000, ..small() });
    let first = invented(&mut dice, 1);
    for number in 1..=21 {
        let mut block = invented(&mut dice, number);
        block.transactions = first.transactions.clone();
        block.tx_hashes = first.tx_hashes.clone();
        block.senders = first.senders.clone();
        block.receipts = first.receipts.clone();
        opened.writer.put(&draft_of(&block), &Calm).unwrap();
    }
    opened.writer.flush(&Calm).unwrap();
    let file = File::to_write(prefix.as_slice(), 1).unwrap();
    let mut byte = [0u8; 1];
    let corrupt = 4096 + 96;
    file.read_exact(&mut byte, corrupt).unwrap();
    byte[0] ^= 2;
    file.write_all(&byte, corrupt).unwrap();
    let next = opened.ledger.by_number(2).unwrap().unwrap();
    assert!(opened.ledger.read(&next, Depth::Header).is_ok());
    assert_eq!(opened.ledger.read(&next, Depth::Logs).err(), Some(Error::Damaged));
    assert_eq!(opened.ledger.read(&next, Depth::Whole).err(), Some(Error::Damaged));
    clear(prefix.as_slice());
}

#[test]
fn the_piece_checksum_agrees_with_the_checksum_of_its_bytes() {
    let mut dice = Dice { state: 314 };
    for size in 0..257 {
        let input = dice.bytes(size);
        let seed = dice.next();
        let mut check = crate::bytes::Prefix::new(seed);
        let mut at = 0;
        while at < size {
            let end = (at + 1 + dice.below(70) as usize).min(size);
            check.append(&input[at..end]);
            assert_eq!(check.sum(), crate::bytes::sum(seed, &input[..end]));
            at = end;
        }
        assert_eq!(check.sum(), crate::bytes::sum(seed, &input));
    }
}
