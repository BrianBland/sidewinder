use crate::changes::ChangeSet;
use crate::codec::{checksum, decode_account, decode_word, get_u32, get_u64, key32, put_u32, put_u64, push_u32, push_u64};

pub const RECORD_MAGIC: u32 = 0x4c41_5743;
pub const RECORD_HEADER: usize = 32;
pub const BODY_FIXED: usize = 80;
pub const KIND_APPLY: u8 = 1;
pub const KIND_UNWIND: u8 = 2;
pub const FLAG_ACCOUNT: u8 = 1;
pub const FLAG_OLD: u8 = 2;
pub const FLAG_NEW: u8 = 4;
pub const ACCOUNT_TRIE: [u8; 32] = [0u8; 32];
pub const MAX_BODY: usize = 1 << 30;

const AT_MAGIC: usize = 0;
const AT_KIND: usize = 4;
const AT_SKIPPED: usize = 5;
const AT_BODY_LEN: usize = 8;
const AT_LSN: usize = 16;
const AT_CHECKSUM: usize = 24;
const AT_BLOCK: usize = RECORD_HEADER;
const AT_HASH: usize = RECORD_HEADER + 8;
const AT_PARENT: usize = RECORD_HEADER + 40;
const AT_CODES: usize = RECORD_HEADER + 72;
const AT_SECTIONS: usize = RECORD_HEADER + 76;

#[derive(Clone, Copy)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8], at: usize) -> Reader<'a> {
        Reader { bytes, at }
    }

    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.bytes.len() - self.at < len {
            return None;
        }
        let bytes: &'a [u8] = self.bytes;
        let out = &bytes[self.at..self.at + len];
        self.at += len;
        Some(out)
    }

    pub fn u8(&mut self) -> Option<u8> {
        match self.take(1) {
            Some(bytes) => Some(bytes[0]),
            None => None,
        }
    }

    pub fn u32(&mut self) -> Option<u32> {
        match self.take(4) {
            Some(bytes) => Some(get_u32(bytes, 0)),
            None => None,
        }
    }

    pub fn short(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()? as usize;
        self.take(len)
    }

    pub fn at(&self) -> usize {
        self.at
    }

    pub fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

pub fn begin(out: &mut Vec<u8>, block: u64, hash: &[u8; 32], parent: &[u8; 32]) {
    out.clear();
    out.resize(RECORD_HEADER, 0);
    push_u64(out, block);
    out.extend_from_slice(hash.as_slice());
    out.extend_from_slice(parent.as_slice());
    push_u32(out, 0);
    push_u32(out, 0);
}

pub fn push_short(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}

pub fn set_counts(out: &mut Vec<u8>, codes: u32, sections: u32) {
    put_u32(out.as_mut_slice(), AT_CODES, codes);
    put_u32(out.as_mut_slice(), AT_SECTIONS, sections);
}

fn record_checksum(record: &[u8], body_len: usize) -> u64 {
    checksum(&record[0..AT_CHECKSUM]) ^ checksum(&record[RECORD_HEADER..RECORD_HEADER + body_len]).rotate_left(17)
}

pub fn finish(out: &mut Vec<u8>, kind: u8, lsn: u64) {
    let body_len = out.len() - RECORD_HEADER;
    put_u32(out.as_mut_slice(), AT_MAGIC, RECORD_MAGIC);
    out[AT_KIND] = kind;
    put_u32(out.as_mut_slice(), AT_BODY_LEN, body_len as u32);
    put_u64(out.as_mut_slice(), AT_LSN, lsn);
    let sum = record_checksum(out.as_slice(), body_len);
    put_u64(out.as_mut_slice(), AT_CHECKSUM, sum);
    while out.len() % 8 != 0 {
        out.push(0);
    }
}

pub fn header_body_len(header: &[u8]) -> Option<usize> {
    if header.len() < RECORD_HEADER || get_u32(header, AT_MAGIC) != RECORD_MAGIC {
        return None;
    }
    let kind = header[AT_KIND];
    let body_len = get_u32(header, AT_BODY_LEN) as usize;
    if (kind != KIND_APPLY && kind != KIND_UNWIND) || body_len < BODY_FIXED || body_len > MAX_BODY {
        return None;
    }
    Some(body_len)
}

pub fn padded_len(body_len: usize) -> usize {
    (RECORD_HEADER + body_len + 7) & !7
}

pub fn valid(record: &[u8]) -> bool {
    match header_body_len(record) {
        Some(body_len) => {
            record.len() >= RECORD_HEADER + body_len && get_u64(record, AT_CHECKSUM) == record_checksum(record, body_len)
        }
        None => false,
    }
}

pub fn kind(record: &[u8]) -> u8 {
    record[AT_KIND]
}

pub fn lsn(record: &[u8]) -> u64 {
    get_u64(record, AT_LSN)
}

pub fn block(record: &[u8]) -> u64 {
    get_u64(record, AT_BLOCK)
}

pub fn skipped(record: &[u8]) -> u16 {
    u16::from_le_bytes([record[AT_SKIPPED], record[AT_SKIPPED + 1]])
}

pub fn set_skipped(record: &mut [u8], skipped: u16) {
    record[AT_SKIPPED..AT_SKIPPED + 2].copy_from_slice(&skipped.to_le_bytes());
}

pub fn hash(record: &[u8]) -> &[u8] {
    &record[AT_HASH..AT_HASH + 32]
}

pub fn parent(record: &[u8]) -> &[u8] {
    &record[AT_PARENT..AT_PARENT + 32]
}

pub fn code_count(record: &[u8]) -> u32 {
    get_u32(record, AT_CODES)
}

pub fn section_count(record: &[u8]) -> u32 {
    get_u32(record, AT_SECTIONS)
}

pub fn whole(record: &[u8]) -> &[u8] {
    &record[0..RECORD_HEADER + get_u32(record, AT_BODY_LEN) as usize]
}

pub fn body(record: &[u8]) -> Reader<'_> {
    Reader::new(whole(record), RECORD_HEADER + BODY_FIXED)
}

pub fn invert(record: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut hash_bytes = [0u8; 32];
    hash_bytes.copy_from_slice(hash(record));
    let mut parent_bytes = [0u8; 32];
    parent_bytes.copy_from_slice(parent(record));
    begin(out, block(record), &hash_bytes, &parent_bytes);
    set_skipped(out.as_mut_slice(), skipped(record));
    let mut reader = body(record);
    let mut code = 0u32;
    while code < code_count(record) {
        reader.take(32)?;
        let len = reader.u32()? as usize;
        reader.take(len)?;
        code += 1;
    }
    let sections = section_count(record);
    let mut section = 0u32;
    while section < sections {
        out.extend_from_slice(reader.take(32)?);
        let flags = reader.u8()?;
        let mut swapped = flags & FLAG_ACCOUNT;
        if flags & FLAG_OLD != 0 {
            swapped |= FLAG_NEW;
        }
        if flags & FLAG_NEW != 0 {
            swapped |= FLAG_OLD;
        }
        out.push(swapped);
        let old = if flags & FLAG_OLD != 0 { reader.short()? } else { &record[0..0] };
        let new = if flags & FLAG_NEW != 0 { reader.short()? } else { &record[0..0] };
        if flags & FLAG_NEW != 0 {
            push_short(out, new);
        }
        if flags & FLAG_OLD != 0 {
            push_short(out, old);
        }
        let slots = reader.u32()?;
        push_u32(out, slots);
        let mut slot = 0u32;
        while slot < slots {
            out.extend_from_slice(reader.take(32)?);
            let old = reader.short()?;
            let new = reader.short()?;
            push_short(out, new);
            push_short(out, old);
            slot += 1;
        }
        section += 1;
    }
    if !reader.done() {
        return None;
    }
    set_counts(out, 0, sections);
    Some(())
}

pub fn collect(record: &[u8], changes: &mut ChangeSet) -> Option<()> {
    let mut reader = body(record);
    for _ in 0..section_count(record) {
        let key = key32(reader.take(32)?);
        let flags = reader.u8()?;
        if flags & FLAG_OLD != 0 {
            reader.short()?;
        }
        let new = if flags & FLAG_NEW != 0 { Some(reader.short()?) } else { None };
        if flags & FLAG_ACCOUNT != 0 {
            match new {
                Some(bytes) => changes.set_account_hashed(&key, &decode_account(bytes)?.0),
                None => changes.delete_account_hashed(&key),
            }
        }
        for _ in 0..reader.u32()? {
            let slot = key32(reader.take(32)?);
            reader.short()?;
            changes.set_slot_hashed(&key, &slot, decode_word(reader.short()?)?);
        }
    }
    Some(())
}

pub fn olds<F: FnMut(&[u8; 32], &[u8; 32], &[u8])>(record: &[u8], mut keep: F) -> Option<()> {
    for accounts in [true, false] {
        let mut reader = body(record);
        for _ in 0..code_count(record) {
            reader.take(32)?;
            let len = reader.u32()? as usize;
            reader.take(len)?;
        }
        for _ in 0..section_count(record) {
            let key = key32(reader.take(32)?);
            let flags = reader.u8()?;
            let old = if flags & FLAG_OLD != 0 { reader.short()? } else { &record[0..0] };
            if flags & FLAG_NEW != 0 {
                reader.short()?;
            }
            if accounts && flags & FLAG_ACCOUNT != 0 {
                keep(&ACCOUNT_TRIE, &key, old);
            }
            for _ in 0..reader.u32()? {
                let slot = key32(reader.take(32)?);
                let old = reader.short()?;
                reader.short()?;
                if !accounts {
                    keep(&key, &slot, old);
                }
            }
        }
        if !reader.done() {
            return None;
        }
    }
    Some(())
}
