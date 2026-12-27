use std::collections::BTreeMap;

use crate::Kind;
use crate::Reader;
use crate::Settings;
use crate::Store;
use crate::entry::Entry;
use crate::entry::MOST_BYTES;
use crate::entry::Mark;
use crate::snapshot;
use ledger::Error;
use ledger::file::named;
use ledger::file::open;
use sys::numbers::O_RDWR;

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

    fn root(&mut self) -> [u8; 32] {
        let mut root = [0u8; 32];
        let mut at: usize = 0;
        while at < 4 {
            root[at * 8..at * 8 + 8].copy_from_slice(&self.next().to_le_bytes());
            at += 1;
        }
        root
    }

    fn bytes(&mut self) -> Vec<u8> {
        let len = self.below(300) as usize;
        let mut out: Vec<u8> = Vec::new();
        while out.len() < len {
            out.push(self.next() as u8);
        }
        out
    }
}

fn prefix_of(name: &str) -> Vec<u8> {
    let mut seed = [0u8; 8];
    sys::file::fill_random(&mut seed).expect("random bytes");
    format!("/tmp/sw-beaconstore-{}-{:016x}-", name, u64::from_le_bytes(seed)).into_bytes()
}

fn settings(prefix: &[u8]) -> Settings<'_> {
    Settings { prefix: prefix, chain: 7, slots_per_file: 16 }
}

struct Kept {
    slot: u64,
    root: [u8; 32],
    kind: Kind,
    bytes: Vec<u8>,
}

fn rank(kind: Kind) -> u64 {
    match kind {
        Kind::Block => 0,
        Kind::Envelope => 1,
        Kind::Column(column) => 2 + column as u64,
    }
}

fn compare(prefix: &[u8], store: &Store, model: &Vec<Kept>, from: u64, count: u64, kind: Kind) {
    let mut wanted: Vec<(u64, [u8; 32])> = model.iter().filter(|kept| kept.kind == kind && kept.slot >= from && kept.slot < from + count).map(|kept| (kept.slot, kept.root)).collect();
    wanted.sort();
    let found = store.range(from, count, kind);
    let mut last: u64 = 0;
    let mut reader = Reader::new(prefix, 7);
    let mut held: Vec<u8> = Vec::new();
    for place in &found {
        assert!(place.slot >= last);
        last = place.slot;
        assert_eq!(reader.read(place, &mut held), Ok(true));
        assert!(model.iter().any(|kept| kept.root == place.root && kept.kind == kind && kept.bytes == held));
    }
    let mut got: Vec<(u64, [u8; 32])> = found.iter().map(|place| (place.slot, place.root)).collect();
    got.sort();
    assert_eq!(got, wanted);
}

#[test]
fn a_store_answers_like_a_list_across_restarts_orphans_and_drops() {
    let prefix = prefix_of("model");
    let mut dice = Dice { state: 5 };
    let mut model: Vec<Kept> = Vec::new();
    let mut files: BTreeMap<u64, ()> = BTreeMap::new();
    let mut store = Store::open(settings(&prefix), &[]).expect("empty");
    let mut low: u64 = 0;
    let mut out: Vec<u8> = Vec::new();
    for round in 0..3_000u64 {
        let slot = low + dice.below(80);
        match dice.below(20) {
            0 => {
                store.sync().expect("sync");
                let present: Vec<u64> = files.keys().copied().collect();
                store = Store::open(settings(&prefix), &present).expect("reopen");
            }
            1 if !model.is_empty() => {
                let at = dice.below(model.len() as u64) as usize;
                let (slot, root) = (model[at].slot, model[at].root);
                assert!(store.orphan(slot, &root).expect("orphan"));
                assert!(!store.orphan(slot, &root).expect("orphan twice"));
                model.retain(|kept| kept.root != root);
            }
            2 if round % 7 == 0 => {
                low += 16;
                let gone = files.range(..low / 16).count();
                assert_eq!(store.drop_before(low + 3), gone);
                files = files.split_off(&(low / 16));
                model.retain(|kept| kept.slot >= low);
            }
            pick => {
                let kind = match pick % 3 {
                    0 => Kind::Block,
                    1 => Kind::Envelope,
                    _ => Kind::Column(dice.below(3) as u8 * 100),
                };
                let twin = !model.is_empty() && dice.below(4) == 0;
                let (slot, root) = if twin {
                    let at = dice.below(model.len() as u64) as usize;
                    (model[at].slot, model[at].root)
                } else {
                    (slot, dice.root())
                };
                let there = model.iter().any(|kept| kept.root == root && kept.kind == kind);
                let bytes = dice.bytes();
                assert_eq!(store.put(slot, &root, kind, &bytes).expect("put"), !there);
                if !there {
                    model.push(Kept { slot, root, kind, bytes });
                    files.insert(slot / 16, ());
                }
            }
        }
        assert_eq!(store.find(&dice.root(), Kind::Block), None);
        if round % 10 == 0 {
            compare(&prefix, &store, &model, low + dice.below(40), dice.below(60), Kind::Block);
            compare(&prefix, &store, &model, low + dice.below(40), dice.below(60), Kind::Column(100));
        }
        if !model.is_empty() {
            let kept = &model[dice.below(model.len() as u64) as usize];
            let place = store.find(&kept.root, kept.kind).expect("a kept thing is found");
            assert_eq!((place.slot, rank(place.kind), place.len), (kept.slot, rank(kept.kind), kept.bytes.len()));
            assert!(store.read(&place, &mut out).expect("read"));
            assert_eq!(out, kept.bytes);
        }
        assert_eq!(store.len() >= model.len(), true);
    }
    assert!(low > 100 && model.len() > 50);
    store.drop_before(u64::MAX);
}

#[test]
fn what_a_crash_tore_is_not_there_and_never_wrong() {
    let prefix = prefix_of("torn");
    let mut dice = Dice { state: 9 };
    let kept: Vec<([u8; 32], Vec<u8>)> = (0..20).map(|_| (dice.root(), dice.bytes())).collect();
    let mut store = Store::open(settings(&prefix), &[]).expect("empty");
    for (slot, (root, bytes)) in kept.iter().enumerate() {
        assert!(store.put(slot as u64 % 16, root, Kind::Block, bytes).expect("put"));
    }
    store.sync().expect("sync");
    let mut whole: Vec<u8> = vec![0u8; 20 * 72];
    let index = open(named(&prefix, 0, b".index").as_slice(), O_RDWR).expect("index");
    index.read_exact(whole.as_mut_slice(), 0).expect("rows");
    let mut out: Vec<u8> = Vec::new();
    for cut in 0..=whole.len() {
        if cut % 72 > 3 && cut % 72 < 69 && cut % 7 != 0 {
            continue;
        }
        index.truncate(cut as u64).expect("cut");
        let store = Store::open(settings(&prefix), &[0]).expect("open");
        assert_eq!(store.len(), cut / 72);
        for (at, (root, bytes)) in kept.iter().enumerate() {
            match store.find(root, Kind::Block) {
                Some(place) => {
                    assert!(at < cut / 72);
                    assert!(store.read(&place, &mut out).expect("read") && out == *bytes);
                }
                None => assert!(at >= cut / 72),
            }
        }
        index.write_all(whole.as_slice(), 0).expect("restore");
    }
    let data = open(named(&prefix, 0, b".data").as_slice(), O_RDWR).expect("data");
    let store = Store::open(settings(&prefix), &[0]).expect("open");
    let end = kept.iter().map(|(_, bytes)| bytes.len()).sum::<usize>();
    data.truncate(end as u64 / 2).expect("cut");
    let mut right: usize = 0;
    for (root, bytes) in &kept {
        let place = store.find(root, Kind::Block).expect("row");
        if store.read(&place, &mut out).expect("read") {
            assert_eq!(out, *bytes);
            right += 1;
        }
    }
    assert!(right > 5 && right < 15);
    let mut store = Store::open(settings(&prefix), &[0]).expect("open");
    store.drop_before(u64::MAX);
}

#[test]
fn what_a_crash_cut_from_the_data_can_be_put_again_and_stays() {
    let prefix = prefix_of("cut");
    let mut dice = Dice { state: 11 };
    let kept: Vec<([u8; 32], Vec<u8>)> = (0..12).map(|at| (dice.root(), [dice.bytes(), vec![at as u8]].concat())).collect();
    let mut store = Store::open(settings(&prefix), &[]).expect("empty");
    for (slot, (root, bytes)) in kept.iter().enumerate() {
        assert!(store.put(slot as u64, root, Kind::Block, bytes).expect("put"));
    }
    store.sync().expect("sync");
    drop(store);
    let whole = kept[..9].iter().map(|(_, bytes)| bytes.len()).sum::<usize>();
    open(named(&prefix, 0, b".data").as_slice(), O_RDWR).expect("data").truncate(whole as u64 + 1).expect("cut");
    let mut store = Store::open(settings(&prefix), &[0]).expect("open");
    assert_eq!(store.len(), 9);
    for (at, (root, _)) in kept.iter().enumerate() {
        assert_eq!(store.find(root, Kind::Block).is_some(), at < 9);
    }
    assert!(store.put(11, &kept[11].0, Kind::Block, &kept[11].1).expect("put"));
    store.sync().expect("sync");
    drop(store);
    let mut store = Store::open(settings(&prefix), &[0]).expect("open");
    assert_eq!(store.len(), 10);
    let mut out: Vec<u8> = Vec::new();
    for (at, (root, bytes)) in kept.iter().enumerate() {
        match store.find(root, Kind::Block) {
            Some(place) => {
                assert!(at < 9 || at == 11);
                assert!(store.read(&place, &mut out).expect("read") && out == *bytes);
            }
            None => assert!(at == 9 || at == 10),
        }
    }
    store.drop_before(u64::MAX);
}

#[test]
fn a_flipped_bit_or_another_chain_is_noticed() {
    let prefix = prefix_of("flip");
    let mut dice = Dice { state: 11 };
    let (root, bytes) = (dice.root(), vec![7u8; 100]);
    let mut store = Store::open(settings(&prefix), &[]).expect("empty");
    store.put(3, &root, Kind::Column(127), &bytes).expect("put");
    store.sync().expect("sync");
    let foreign = Store::open(Settings { prefix: &prefix, chain: 8, slots_per_file: 16 }, &[0]).expect("open");
    assert!(foreign.is_empty());
    for (suffix, len) in [(b".index".as_slice(), 72u64), (b".data".as_slice(), 100u64)] {
        let file = open(named(&prefix, 0, suffix).as_slice(), O_RDWR).expect("file");
        for at in 0..len {
            let mut byte = [0u8; 1];
            file.read_exact(&mut byte, at).expect("read");
            file.write_all(&[byte[0] ^ (1 << (at % 8))], at).expect("flip");
            let store = Store::open(settings(&prefix), &[0]).expect("open");
            let mut out: Vec<u8> = Vec::new();
            let fine = match store.find(&root, Kind::Column(127)) {
                Some(place) => store.read(&place, &mut out).expect("read"),
                None => false,
            };
            assert!(!fine);
            file.write_all(&byte, at).expect("restore");
        }
    }
    store.drop_before(u64::MAX);
}

#[test]
fn a_snapshot_comes_back_whole_or_not_at_all() {
    let prefix = prefix_of("state");
    let mut dice = Dice { state: 13 };
    let root = dice.root();
    let mut bytes: Vec<u8> = vec![0u8; (1 << 22) + 12_345];
    for at in 0..bytes.len() / 64 {
        bytes[at * 64] = dice.next() as u8;
    }
    snapshot::write(&prefix, 1, 99, &root, &bytes).expect("write");
    let back = snapshot::read(&prefix, 1, 99).expect("read");
    assert!(back.slot == 99 && back.root == root && back.bytes == bytes);
    assert!(matches!(snapshot::read(&prefix, 2, 99), Err(Error::Damaged)));
    assert!(matches!(snapshot::read(&prefix, 1, 98), Err(Error::Gone)));
    let file = open(named(&prefix, 99, snapshot::SUFFIX).as_slice(), O_RDWR).expect("file");
    for at in [0u64, 8, 20, 50, 60, 70, 79, 80, 5_000_000, (1 << 22) + 79, (1 << 22) + 80] {
        let mut byte = [0u8; 1];
        let place = at.min(80 + bytes.len() as u64 - 1);
        file.read_exact(&mut byte, place).expect("read");
        file.write_all(&[byte[0] ^ 16], place).expect("flip");
        assert!(matches!(snapshot::read(&prefix, 1, 99), Err(Error::Damaged)));
        file.write_all(&byte, place).expect("restore");
    }
    file.truncate(1_000_000).expect("cut");
    assert!(matches!(snapshot::read(&prefix, 1, 99), Err(Error::Damaged)));
    snapshot::write(&prefix, 1, 99, &root, &[]).expect("empty");
    assert!(snapshot::read(&prefix, 1, 99).expect("read").bytes.is_empty());
    snapshot::remove(&prefix, 99);
    assert!(matches!(snapshot::read(&prefix, 1, 99), Err(Error::Gone)));
}

#[test]
fn an_index_row_that_claims_more_bytes_than_a_piece_may_have_is_not_read() {
    let mut entry = Entry { slot: 7, root: [3u8; 32], at: 40, len: MOST_BYTES as u32, mark: Mark::Kept(Kind::Block), sum: 9 };
    assert_eq!(Entry::read(&entry.write(5), 5), Some(entry));
    assert_eq!(Entry::read(&entry.write(5), 6), None);
    entry.len += 1;
    assert_eq!(Entry::read(&entry.write(5), 5), None);
    entry.len = u32::MAX;
    assert_eq!(Entry::read(&entry.write(5), 5), None);
}
