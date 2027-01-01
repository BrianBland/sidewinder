use std::collections::BTreeMap;
use std::sync::Arc;

use crate::bytes::{fold, get_u64, push_u64, Reader};
use crate::error::Error;
use crate::file::{remove, File};
use crate::dense::{read_piece, Pieces};
use crate::keys::{Key, Tag, MARK};
use crate::log::{Limits, Log, Row, Segment};
use crate::press::{Loose, Presser};
use crate::writer::{open, Gate, Opened, Settings, Writer};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Mark(u64);

fn tags_of(seed: u64) -> Vec<(Tag, u32)> {
    let some = (0..seed % 9).map(|at| fold(seed ^ at, 0x9e37_79b9_7f4a_7c15));
    some.map(|draw| (Tag { high: draw % 5, low: draw >> 8 & 3 }, if draw >> 16 & 7 == 0 { MARK } else { (draw >> 20 & 15) as u32 })).collect()
}

fn payload_of(seed: u64) -> Vec<u8> {
    let mut out = seed.to_le_bytes().to_vec();
    out.resize(8 + (seed >> 8) as usize % 900, seed as u8);
    out
}

impl Row for Mark {
    const LOOSE: &'static [u8] = b".marks";
    const DENSE: &'static [u8] = b".done";
    type Index = Vec<(u64, u64)>;

    fn index(_chain: u64, _offset: u64, payload: &[u8]) -> Option<(Mark, Vec<(Tag, u32)>)> {
        let seed = get_u64(payload, 0);
        Some((Mark(seed), tags_of(seed)))
    }

    fn press<G: Gate>(loose: &Loose<Mark>, pieces: &mut Pieces<'_, G>) -> Result<Vec<u8>, Error> {
        let mut index = Vec::new();
        for slot in loose.slots.iter() {
            let (place, len) = match slot.row {
                Some(Mark(seed)) => {
                    let payload = loose.payload(slot)?;
                    if payload != payload_of(seed) {
                        return Err(Error::Damaged);
                    }
                    (pieces.add(payload.as_slice())?, slot.len as u64)
                }
                None => (0, 0),
            };
            push_u64(&mut index, place);
            push_u64(&mut index, len);
        }
        Ok(index)
    }

    fn load(index: &[u8]) -> Option<Vec<(u64, u64)>> {
        let mut reader = Reader::new(index);
        (0..index.len() / 16).map(|_| Some((reader.u64()?, reader.u64()?))).collect()
    }
}

fn payloads(log: &Log<Mark>, segment: &Segment<Mark>) -> Vec<(u64, Vec<u8>)> {
    let numbers = segment.first..segment.end;
    if let Some(dense) = &segment.dense {
        let file = log.dense_file(segment.seq).unwrap();
        let some = numbers.zip(dense.index.iter()).filter(|(_, (_, len))| *len > 0);
        return some.map(|(number, (place, len))| (number, read_piece(&file, dense.seed, *place, *len).unwrap())).collect();
    }
    let (mut file, mut found) = (None, Vec::new());
    for number in numbers {
        let Some(slot) = log.slot(segment, number).unwrap() else { continue };
        let mut payload = vec![0u8; slot.len as usize];
        log.read(&mut file, segment.seq, slot.offset, payload.as_mut_slice()).unwrap();
        found.push((number, payload));
    }
    assert_eq!(log.count(segment, segment.first, segment.end), Ok(found.len() as u64));
    found
}

struct Calm;

impl Gate for Calm {
    fn wait(&self) {}
    fn written(&self, _fd: i32, _offset: u64, _len: u64) {}
}

struct Play {
    prefix: Vec<u8>,
    draw: u64,
    rows: BTreeMap<u64, u64>,
}

impl Play {
    fn new(name: &str) -> Play {
        let play = Play { prefix: format!("/tmp/sw-seglog-{}-{}-", sys::thread::getpid(), name).into_bytes(), draw: 1, rows: BTreeMap::new() };
        play.clear();
        play
    }

    fn present(&self) -> Vec<u64> {
        (1..300).filter(|seq| [Mark::LOOSE, Mark::DENSE].iter().any(|suffix| File::to_read(&self.prefix, *seq, suffix).is_ok())).collect()
    }

    fn clear(&self) {
        for seq in self.present() {
            remove(&self.prefix, seq, Mark::LOOSE);
            remove(&self.prefix, seq, Mark::DENSE);
        }
    }

    fn open(&self) -> Opened<Mark> {
        let limits = Limits { budget: 1 << 40, segment: 20_000, rows: 50, keys: 150, gap: 5, loose: 20 };
        let opened = open::<Mark>(Settings { prefix: self.prefix.clone(), chain: 7, limits }, self.present().as_slice());
        assert!(opened.refused.is_empty() && opened.torn.is_empty());
        opened
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.draw += 1;
        fold(self.draw ^ 0xd1b5_4a32_d192_ed03, 0xaef1_7502_108e_f2d9) % limit
    }

    fn end(&self) -> u64 {
        self.rows.last_key_value().map_or(100, |(number, _)| number + 1)
    }

    fn cut(&mut self, log: &Log<Mark>, from: u64) {
        self.rows.split_off(&from);
        log.cut(from);
    }

    fn put(&mut self, log: &Log<Mark>, number: u64) {
        let seed = self.below(1 << 40);
        self.rows.split_off(&number);
        self.rows.insert(number, seed);
        let (payload, tags) = (payload_of(seed), tags_of(seed));
        let at = log.reserve(number, payload.len(), tags.len() as u64);
        log.put(number, payload.as_slice(), Mark(seed), tags.as_slice());
        let newest = log.segments(number, number).pop().unwrap();
        assert_eq!((newest.seq, log.slot(&newest, number).unwrap().unwrap().offset), (at.seq, at.offset));
    }

    fn turn(&mut self, log: &Log<Mark>) {
        let end = self.end();
        match self.below(20) {
            0 => {
                let back = self.below(70);
                self.cut(log, end.saturating_sub(back))
            }
            1 => {
                let ahead = self.below(9);
                self.put(log, end + ahead)
            }
            2 => {
                let back = 1 + self.below(12);
                self.put(log, end.saturating_sub(back).max(1))
            }
            _ => self.put(log, end),
        }
    }

    fn compare(&self, log: &Log<Mark>) {
        let mut slots = BTreeMap::new();
        for segment in log.segments(0, u64::MAX) {
            for (number, payload) in payloads(log, &segment) {
                let seed = get_u64(&payload, 0);
                assert_eq!(payload, payload_of(seed));
                slots.insert(number, seed);
            }
            if segment.dense.is_some() {
                continue;
            }
            let mut wanted: Vec<Key> = Vec::new();
            for (number, seed) in self.rows.range(segment.first..segment.end) {
                let row = (*number - segment.first) as u32;
                wanted.extend(tags_of(*seed).into_iter().map(|(tag, place)| Key { tag, row, place }));
            }
            wanted.sort_by_key(|key| (key.tag.high, key.tag.low, key.row, key.place));
            wanted.dedup();
            let found = log.keys_between(&segment, Key { tag: Tag { high: 0, low: 0 }, row: 0, place: 0 }, &Key { tag: Tag { high: 9, low: 9 }, row: MARK, place: MARK }).unwrap();
            assert_eq!(found, wanted);
            for from in wanted.iter().step_by(7) {
                let to = Key { tag: from.tag, row: from.row + 9, place: 3 };
                let whole: Vec<Key> = found.iter().filter(|key| !key.is_before(from) && !to.is_before(key)).copied().collect();
                assert_eq!(log.keys_between(&segment, *from, &to).unwrap(), whole);
            }
        }
        assert_eq!(slots, self.rows);
        assert_eq!((log.oldest(), log.reach()), (self.rows.keys().next().copied(), if self.rows.is_empty() { 0 } else { self.end() }));
    }
}

#[test]
fn rows_and_keys_agree_with_a_map_through_cuts_gaps_and_restarts() {
    let mut play = Play::new("model");
    let mut opened = play.open();
    for turn in 0..2500 {
        play.turn(&opened.log);
        if play.below(5) == 0 {
            opened.writer.flush(&Calm).unwrap();
        }
        if play.below(9) == 0 {
            Presser::new(Arc::clone(&opened.log)).press(&Calm).unwrap();
        }
        if turn % 50 == 49 {
            play.compare(&opened.log);
        }
        if turn % 100 == 99 {
            opened.writer.flush(&Calm).unwrap();
            assert!(play.rows.keys().all(|number| opened.log.is_stored(*number)));
            opened = play.open();
            play.compare(&opened.log);
        }
    }
    play.clear();
}

#[test]
fn a_row_undone_below_a_gap_stays_undone() {
    let mut play = Play::new("gap");
    let Opened { log, mut writer, .. } = play.open();
    for number in 100..160 {
        play.put(&log, number);
    }
    play.cut(&log, 130);
    play.put(&log, 134);
    while log.segments(0, u64::MAX).last().unwrap().first <= 134 {
        let end = play.end();
        play.put(&log, end);
    }
    play.cut(&log, 134);
    writer.flush(&Calm).unwrap();
    play.compare(&log);
    play.compare(&play.open().log);
    play.clear();
}

#[test]
fn a_part_that_cannot_be_read_stays_as_it_is_and_holds_up_no_other() {
    let mut play = Play::new("rot");
    let Opened { log, mut writer, .. } = play.open();
    while log.segments(0, u64::MAX).len() < 4 {
        play.put(&log, play.end());
        writer.flush(&Calm).unwrap();
    }
    let seqs: Vec<u64> = log.segments(0, u64::MAX).iter().take(3).map(|segment| segment.seq).collect();
    File::to_write(&play.prefix, seqs[0], Mark::LOOSE).unwrap().write_all(&[0xff; 9], 300).unwrap();
    remove(&play.prefix, seqs[1], Mark::LOOSE);
    let presser = Presser::new(Arc::clone(&log));
    for _ in 0..60 {
        play.put(&log, play.end());
        writer.flush(&Calm).ok();
    }
    assert!((0..100).any(|_| matches!(presser.press(&Calm), Ok(false))));
    let segments = log.segments(0, u64::MAX);
    assert!(segments.iter().zip(&seqs).all(|(segment, seq)| segment.seq == *seq && segment.dense.is_some() == (*seq == seqs[2])));
    assert!(File::to_read(&play.prefix, seqs[0], Mark::DENSE).is_err());
    assert_eq!(log.waiting(), 0);
    play.clear();
}

#[test]
fn parts_close_to_the_newest_row_are_not_owed_to_the_presser() {
    let mut play = Play::new("close");
    let Opened { log, mut writer, .. } = play.open();
    for _ in 0..12 {
        let number = play.end();
        play.rows.insert(number, number);
        log.reserve(number, 15_000, 0);
        log.put(number, &[1; 15_000], Mark(number), &[]);
    }
    writer.flush(&Calm).unwrap();
    assert!(log.segments(0, u64::MAX).len() == 12 && log.unpressed() == 0);
    assert_eq!(Presser::new(Arc::clone(&log)).press(&Calm), Ok(false));
    play.clear();
}

fn blinded(play: &Play, writer: &mut Writer<Mark>, log: &Log<Mark>) {
    let newest = log.segments(0, u64::MAX).last().unwrap().seq;
    writer.file = Some((newest, File::to_read(b"/dev/", 0, b"").or_else(|_| crate::file::open(b"/dev/null\0", sys::numbers::O_RDONLY)).unwrap()));
}

#[test]
fn a_failed_write_loses_nothing() {
    let mut play = Play::new("fail");
    let Opened { log, mut writer, .. } = play.open();
    for round in 0..30 {
        for _ in 0..play.below(30) + 1 {
            play.turn(&log);
        }
        if round > 0 && !play.rows.is_empty() {
            blinded(&play, &mut writer, &log);
            play.put(&log, play.end());
            blinded(&play, &mut writer, &log);
            let newest = play.end() - 1;
            if log.segments(0, u64::MAX).len() == 1 {
                assert!(matches!(writer.flush(&Calm), Err(Error::Io(_))));
                assert!(!log.is_stored(newest) && log.waiting() > 0);
            }
            play.compare(&log);
            writer.file = None;
        }
        writer.flush(&Calm).unwrap();
        assert_eq!(log.waiting(), 0);
        play.compare(&log);
        play.compare(&play.open().log);
    }
    play.clear();
}

#[test]
fn a_smaller_budget_gives_room_back_without_a_write() {
    let mut play = Play::new("budget");
    let Opened { log, mut writer, .. } = play.open();
    for number in 100..400 {
        play.put(&log, number);
    }
    writer.flush(&Calm).unwrap();
    let (files, half) = (play.present().len(), log.size() / 2);
    writer.set_budget(half);
    assert!(log.size() <= half && play.present().len() < files);
    play.rows = play.rows.split_off(&log.oldest().unwrap());
    play.compare(&log);
    play.compare(&play.open().log);
    writer.set_budget(0);
    assert_eq!(play.present().len(), 1);
    play.clear();
}
