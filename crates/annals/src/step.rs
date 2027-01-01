use seglog::bytes::{push_u64, sum, Reader};
use seglog::{Error, Gate, Loose, Pieces, Row, Tag};

use crate::dense::{self, Index};

pub type Word = [u8; 32];

pub const ACCOUNTS: Word = [0u8; 32];
pub const FIXED: usize = 72;
const SEED: u64 = 0x71c2_94bd_05e8_3a6f;
pub const HEAD: usize = 6;
pub const MOST_ENTRY: usize = HEAD + 32 + 255 + 4;
const TRIE: usize = 36;

#[derive(Clone)]
pub struct StepRow {
    pub hash: Word,
    pub parent: Word,
    pub base: u64,
}

pub struct Step {
    pub number: u64,
    pub skipped: u64,
    pub hash: Word,
    pub parent: Word,
    pub(crate) bytes: Vec<u8>,
    pub(crate) tags: Vec<(Tag, u32)>,
    trie: Option<(Word, usize)>,
}

fn part(word: &Word, at: usize) -> u64 {
    match word.get(at..).and_then(|rest| rest.first_chunk::<8>()) {
        Some(bytes) => u64::from_be_bytes(*bytes),
        None => 0,
    }
}

pub fn tag_of(trie: &Word, path: &Word) -> Tag {
    let first = part(path, 0);
    Tag { high: part(trie, 0) & 0xffff_ffff_0000_0000 | first >> 32, low: first << 32 | part(path, 8) >> 32 }
}

fn check_of(trie: &Word, bytes: &[u8]) -> [u8; 4] {
    (sum(sum(SEED, trie.as_slice()), bytes) as u32).to_le_bytes()
}

impl Step {
    pub fn new(number: u64, skipped: u64, hash: Word, parent: Word) -> Step {
        let mut bytes = Vec::with_capacity(FIXED);
        bytes.extend_from_slice(hash.as_slice());
        bytes.extend_from_slice(parent.as_slice());
        push_u64(&mut bytes, number.saturating_sub(1).saturating_sub(skipped));
        Step { number, skipped, hash, parent, bytes, tags: Vec::new(), trie: None }
    }

    pub fn payload(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    pub fn base(&self) -> u64 {
        self.number.saturating_sub(1).saturating_sub(self.skipped)
    }

    pub(crate) fn row(&self) -> StepRow {
        StepRow { hash: self.hash, parent: self.parent, base: self.base() }
    }

    pub fn keep(&mut self, trie: &Word, path: &Word, value: &[u8]) {
        let trie_at = match &self.trie {
            Some((held, at)) if held == trie => *at,
            _ => {
                let at = self.bytes.len();
                self.bytes.extend_from_slice([0u8; 4].as_slice());
                self.bytes.extend_from_slice(trie.as_slice());
                self.trie = Some((*trie, at));
                at
            }
        };
        let at = self.bytes.len();
        let zeros = path.iter().rev().take_while(|byte| **byte == 0).count();
        let path_len = path.len().saturating_sub(zeros);
        let value = value.get(..255).unwrap_or(value);
        self.bytes.extend_from_slice((at.saturating_sub(trie_at) as u32).to_le_bytes().as_slice());
        self.bytes.push(path_len as u8);
        self.bytes.push(value.len() as u8);
        self.bytes.extend_from_slice(path.get(..path_len).unwrap_or(&[]));
        self.bytes.extend_from_slice(value);
        let check = check_of(trie, self.bytes.get(at..).unwrap_or(&[]));
        self.bytes.extend_from_slice(check.as_slice());
        self.tags.push((tag_of(trie, path), at as u32));
    }
}

pub struct Entry<'a> {
    pub back: usize,
    pub path: Word,
    pub value: &'a [u8],
    body: &'a [u8],
    check: &'a [u8],
}

impl Entry<'_> {
    pub fn is_of(&self, trie: &Word) -> bool {
        self.check == check_of(trie, self.body).as_slice()
    }

    fn len(&self) -> usize {
        self.body.len().saturating_add(self.check.len())
    }
}

pub fn entry_in(bytes: &[u8]) -> Option<Entry<'_>> {
    let mut reader = Reader::new(bytes);
    let back = reader.u32()? as usize;
    let (path_len, value_len) = (reader.byte()? as usize, reader.byte()? as usize);
    let short = reader.take(path_len)?;
    let mut path = [0u8; 32];
    let start = path.get_mut(..path_len)?;
    if start.len() != short.len() {
        return None;
    }
    start.copy_from_slice(short);
    let value = reader.take(value_len)?;
    let len = HEAD.saturating_add(path_len).saturating_add(value_len);
    let check = reader.take(4)?;
    if back < TRIE {
        return None;
    }
    Some(Entry { back, path, value, body: bytes.get(..len)?, check })
}

pub fn trie_in(bytes: &[u8]) -> Option<Word> {
    let (zero, rest) = bytes.split_first_chunk::<4>()?;
    if *zero == [0u8; 4] { rest.first_chunk::<32>().copied() } else { None }
}

pub fn each_entry<F: FnMut(&Word, &Entry<'_>, u32)>(payload: &[u8], mut visit: F) -> Option<()> {
    let mut at = FIXED;
    let mut held: Option<(Word, usize)> = None;
    while at < payload.len() {
        let rest = payload.get(at..)?;
        if let Some(trie) = trie_in(rest) {
            held = Some((trie, at));
            at = at.saturating_add(TRIE);
            continue;
        }
        let entry = entry_in(rest)?;
        let (trie, trie_at) = held.as_ref()?;
        if at.checked_sub(entry.back)? != *trie_at || !entry.is_of(trie) {
            return None;
        }
        visit(trie, &entry, at as u32);
        at = at.saturating_add(entry.len());
    }
    Some(())
}

pub fn entries(payload: &[u8]) -> Option<Vec<(Tag, u32)>> {
    let mut tags = Vec::new();
    each_entry(payload, |trie, entry, at| tags.push((tag_of(trie, &entry.path), at)))?;
    Some(tags)
}

pub fn placed(tags: &[(Tag, u32)], offset: u64) -> Vec<(Tag, u32)> {
    tags.iter().map(|(tag, at)| (*tag, offset.saturating_add(*at as u64) as u32)).collect()
}

impl Row for StepRow {
    const LOOSE: &'static [u8] = b".state";
    const DENSE: &'static [u8] = b".olds";
    type Index = Index;

    fn index(_chain: u64, offset: u64, payload: &[u8]) -> Option<(StepRow, Vec<(Tag, u32)>)> {
        let tags = entries(payload)?;
        Some((StepRow::read(payload)?, placed(tags.as_slice(), offset)))
    }

    fn press<G: Gate>(loose: &Loose<StepRow>, pieces: &mut Pieces<'_, G>) -> Result<Vec<u8>, Error> {
        dense::press(loose, pieces)
    }

    fn load(index: &[u8]) -> Option<Index> {
        dense::load(index)
    }
}

impl StepRow {
    fn read(bytes: &[u8]) -> Option<StepRow> {
        let mut reader = Reader::new(bytes);
        Some(StepRow { hash: reader.word()?, parent: reader.word()?, base: reader.u64()? })
    }
}
