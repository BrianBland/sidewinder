use crate::codec::{checksum, get_u32, get_u64, key32, put_u32, put_u64};

pub const ENTRY_HEADER: usize = 48;
pub const MAX_CODE: usize = 1 << 24;
pub const DICTIONARY_HASH: [u8; 32] = [0xff; 32];
const PLAIN: u32 = 0;
const DICTIONARY: u32 = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Body {
    Plain,
    Packed { dictionary: u64 },
    Dictionary,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub hash: [u8; 32],
    pub body: Body,
    pub len: u32,
    pub next: u64,
}

impl Body {
    pub fn word(self) -> Option<u32> {
        match self {
            Body::Plain => Some(PLAIN),
            Body::Packed { dictionary } => u32::try_from(dictionary / 8 + 1).ok().filter(|word| *word != DICTIONARY),
            Body::Dictionary => Some(DICTIONARY),
        }
    }

    fn of(word: u32) -> Body {
        match word {
            PLAIN => Body::Plain,
            DICTIONARY => Body::Dictionary,
            place => Body::Packed { dictionary: (place as u64 - 1) * 8 },
        }
    }
}

impl Entry {
    pub fn code_of(&self, hash: &[u8; 32]) -> Option<Body> {
        Some(self.body).filter(|body| self.hash == *hash && *body != Body::Dictionary)
    }
}

pub fn entry(header: &[u8], offset: u64, end: u64) -> Option<Entry> {
    if header.len() < ENTRY_HEADER {
        return None;
    }
    let len = get_u32(header, 32);
    if len as usize > MAX_CODE || get_u64(header, 40) != checksum(&header[0..40]) {
        return None;
    }
    let next = offset.checked_add(((ENTRY_HEADER + len as usize + 7) & !7) as u64)?;
    if next > end {
        return None;
    }
    Some(Entry { hash: key32(header), body: Body::of(get_u32(header, 36)), len, next })
}

pub fn accept<'a>(hash: &[u8; 32], offset: u64, end: u64, landed: &'a [u8]) -> Option<(Body, &'a [u8])> {
    let entry = entry(landed, offset, end)?;
    Some((entry.code_of(hash)?, landed.get(ENTRY_HEADER..)?.get(..entry.len as usize)?))
}

pub fn push(hash: &[u8; 32], body: Body, bytes: &[u8], out: &mut Vec<u8>) -> Option<()> {
    if bytes.len() > MAX_CODE {
        return None;
    }
    let mut header = [0u8; ENTRY_HEADER];
    header[..32].copy_from_slice(hash);
    put_u32(&mut header, 32, bytes.len() as u32);
    put_u32(&mut header, 36, body.word()?);
    let sum = checksum(&header[0..40]);
    put_u64(&mut header, 40, sum);
    out.extend_from_slice(&header);
    out.extend_from_slice(bytes);
    out.resize((out.len() + 7) & !7, 0);
    Some(())
}
