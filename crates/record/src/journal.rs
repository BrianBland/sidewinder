use crate::blob::SlotIter;
use crate::codec::{get_u64, key32, put_u64};
pub use crate::frame::{
    BODY_FIXED, KIND_APPLY, KIND_UNWIND, MAX_BODY, RECORD_HEADER, RECORD_MAGIC, begin, block, body, code_count, finish, hash, header_body_len, kind,
    lsn, padded_len, parent, push_short, section_count, set_counts, set_skipped, skipped, valid, whole,
};
pub use crate::invert::{FLAG_ACCOUNT, FLAG_NEW, FLAG_OLD, invert};
pub use crate::read::Reader;

pub const ACCOUNT_TRIE: [u8; 32] = [0u8; 32];

pub const SEGMENT_MAGIC: u64 = 0x314c_4157_4c49_4f43;
pub const SEGMENT_HEADER: u64 = 16;

pub fn segment_header(seq: u64) -> [u8; 16] {
    let mut header = [0u8; 16];
    put_u64(header.as_mut_slice(), 0, SEGMENT_MAGIC);
    put_u64(header.as_mut_slice(), 8, seq);
    header
}

#[inline]
pub fn matches_segment(header: &[u8], seq: u64) -> bool {
    header.len() == 16 && get_u64(header, 0) == SEGMENT_MAGIC && get_u64(header, 8) == seq
}

#[inline]
pub fn frame_size(header: &[u8]) -> Option<usize> {
    Some(padded_len(header_body_len(header)?))
}

#[inline]
pub fn sections(bytes: &[u8]) -> Option<(Reader<'_>, u32, u32)> {
    if bytes.len() < RECORD_HEADER + header_body_len(bytes)? {
        return None;
    }
    Some((body(bytes), code_count(bytes), section_count(bytes)))
}

#[inline]
pub fn read_code<'a>(reader: &mut Reader<'a>) -> Option<([u8; 32], &'a [u8])> {
    let hash = key32(reader.take(32)?);
    let len = reader.u32()? as usize;
    Some((hash, reader.take(len)?))
}

pub struct Section<'a> {
    pub key: [u8; 32],
    pub flags: u8,
    pub old: Option<&'a [u8]>,
    pub new: Option<&'a [u8]>,
    pub slots: SlotIter<'a>,
}

impl<'a> Section<'a> {
    #[inline]
    pub fn read(reader: &mut Reader<'a>) -> Option<Section<'a>> {
        let key = key32(reader.take(32)?);
        let flags = reader.u8()?;
        let old = if flags & FLAG_OLD != 0 { Some(reader.short()?) } else { None };
        let new = if flags & FLAG_NEW != 0 { Some(reader.short()?) } else { None };
        let left = reader.u32()?;
        Some(Section { key, flags, old, new, slots: SlotIter { reader: *reader, left, failed: false } })
    }

    #[inline]
    pub fn deletes(&self) -> bool {
        self.flags & FLAG_ACCOUNT != 0 && self.new.is_none()
    }
}

pub fn olds<F: FnMut(&[u8; 32], &[u8; 32], &[u8])>(record: &[u8], mut keep: F) -> Option<()> {
    for accounts in [true, false] {
        let (mut reader, codes, count) = sections(record)?;
        for _ in 0..codes {
            read_code(&mut reader)?;
        }
        for _ in 0..count {
            let section = Section::read(&mut reader)?;
            if accounts && section.flags & FLAG_ACCOUNT != 0 {
                keep(&ACCOUNT_TRIE, &section.key, section.old.unwrap_or(&[]));
            }
            for _ in 0..section.slots.left {
                let slot = key32(reader.take(32)?);
                let old = reader.short()?;
                reader.short()?;
                if !accounts {
                    keep(&section.key, &slot, old);
                }
            }
        }
        if !reader.done() {
            return None;
        }
    }
    Some(())
}

pub fn starts_of(bytes: &[u8]) -> Option<Vec<usize>> {
    let (mut reader, codes, count) = sections(bytes)?;
    for _ in 0..codes {
        read_code(&mut reader)?;
    }
    let mut starts = Vec::new();
    for _ in 0..count {
        starts.push(reader.at());
        let mut slots = Section::read(&mut reader)?.slots;
        while slots.next().is_some() {}
        if slots.failed {
            return None;
        }
        reader = slots.reader;
    }
    if reader.done() { Some(starts) } else { None }
}
