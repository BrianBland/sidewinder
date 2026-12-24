use crate::segment::Segment;
use ::bucket::size as sizes;
use ::record::account as wire;

pub use ::page::bytes::{compare, get_u16, get_u64, key32, put_u16, put_u64};
pub use ::page::leaf::PAGE_SIZE;
pub use ::page::sum::{checksum, wide_sum};
pub use ::record::account::{AccountValue, EMPTY_CODE_HASH, EMPTY_STORAGE_ROOT, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL};
pub use ::record::number::{get_u32, push_u32, push_u64, put_u32};
pub use ::record::word::{decode_word, encode_word};

pub const GROWING: usize = 10;
pub const ACCOUNT_MAX: usize = wire::ACCOUNT_MAX + GROWING;
pub const INLINE_MAX: usize = 224;
pub const ENTRY_MAX: usize = ACCOUNT_MAX + INLINE_MAX;
pub const MAX_BYTES: u64 = (1 << 40) - 1;
const PAGE_MASK: u64 = 0xffff_ffff;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Locator {
    pub kind: u8,
    pub size: u8,
    pub room: u8,
    pub from_size: u8,
    pub from_room: u8,
    pub base: u64,
    pub bytes: u64,
    pub front: u64,
    pub from_base: u64,
}

impl Locator {
    pub const fn none() -> Locator {
        Locator { kind: LOCATOR_NONE, size: 0, room: 0, from_size: 0, from_room: 0, base: 0, bytes: 0, front: 0, from_base: 0 }
    }

    pub const fn small() -> Locator {
        Locator { kind: LOCATOR_SMALL, size: 0, room: 0, from_size: 0, from_room: 0, base: 0, bytes: 0, front: 0, from_base: 0 }
    }

    pub const fn inline() -> Locator {
        Locator { kind: LOCATOR_INLINE, size: 0, room: 0, from_size: 0, from_room: 0, base: 0, bytes: 0, front: 0, from_base: 0 }
    }

    pub fn extent(segment: &Segment, bytes: u64) -> Locator {
        Locator {
            kind: LOCATOR_EXTENT,
            size: segment.size,
            room: segment.room,
            from_size: segment.from_size,
            from_room: segment.from_room,
            base: segment.base,
            bytes,
            front: segment.front,
            from_base: segment.from_base,
        }
    }

    #[inline(always)]
    pub fn segment(&self) -> Segment {
        Segment {
            base: self.base,
            front: self.front,
            from_base: self.from_base,
            size: self.size,
            kind: ::page::leaf::KIND_SLOT,
            room: self.room,
            from_size: self.from_size,
            from_room: self.from_room,
        }
    }

    pub fn moved(&self, from: &Locator) -> bool {
        self.kind != from.kind || (self.kind == LOCATOR_EXTENT && self.front == 0 && (from.front != 0 || self.base != from.base || self.size != from.size))
    }
}

fn proved_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 2 {
        return None;
    }
    let head = bytes[0];
    let extent = if (head >> 2) & 3 == LOCATOR_EXTENT { 11 } else { 0 };
    Some(2 + (head >> 4) as usize + bytes[1] as usize + 32 * (head & 1) as usize + 32 * ((head >> 1) & 1) as usize + extent)
}

pub fn encode_account(value: &AccountValue, locator: &Locator, out: &mut [u8; ACCOUNT_MAX]) -> usize {
    let plain = wire::Locator {
        kind: locator.kind,
        bits: locator.room,
        base: if locator.kind == LOCATOR_EXTENT { locator.base | (locator.size as u64) << 32 } else { 0 },
        count: locator.bytes.min(MAX_BYTES),
    };
    let (proved, rest) = out.split_at_mut(wire::ACCOUNT_MAX);
    let len = match proved.first_chunk_mut::<{ wire::ACCOUNT_MAX }>() {
        Some(proved) => wire::encode_account(value, &plain, proved),
        None => 0,
    };
    if locator.kind != LOCATOR_EXTENT || locator.front == 0 {
        return len;
    }
    let mut tail = [0u8; GROWING];
    tail[0..4].copy_from_slice((locator.front as u32).to_le_bytes().as_slice());
    tail[4..8].copy_from_slice((locator.from_base as u32).to_le_bytes().as_slice());
    tail[8] = locator.from_size;
    tail[9] = locator.from_room;
    if len + GROWING <= wire::ACCOUNT_MAX {
        proved[len..len + GROWING].copy_from_slice(tail.as_slice());
    } else {
        let here = wire::ACCOUNT_MAX - len;
        proved[len..wire::ACCOUNT_MAX].copy_from_slice(&tail[0..here]);
        rest[0..GROWING - here].copy_from_slice(&tail[here..GROWING]);
    }
    len + GROWING
}

pub fn encode_entry(value: &AccountValue, locator: &Locator, blob: &[u8], out: &mut [u8; ENTRY_MAX]) -> usize {
    let (account, rest) = out.split_at_mut(ACCOUNT_MAX);
    let len = match account.first_chunk_mut::<ACCOUNT_MAX>() {
        Some(account) => encode_account(value, locator, account),
        None => 0,
    };
    if locator.kind != LOCATOR_INLINE {
        return len;
    }
    let end = len + blob.len();
    if end <= ACCOUNT_MAX {
        account[len..end].copy_from_slice(blob);
    } else if len < ACCOUNT_MAX {
        let here = ACCOUNT_MAX - len;
        account[len..ACCOUNT_MAX].copy_from_slice(&blob[0..here]);
        rest[0..blob.len() - here].copy_from_slice(&blob[here..]);
    } else {
        rest[0..blob.len()].copy_from_slice(blob);
    }
    end
}

pub fn inline_blob(bytes: &[u8]) -> Option<&[u8]> {
    let len = proved_len(bytes)?;
    if (bytes[0] >> 2) & 3 != LOCATOR_INLINE || bytes.len() <= len || bytes.len() > len + INLINE_MAX {
        return None;
    }
    Some(&bytes[len..])
}

pub fn packed_blob(kind: u8, bytes: &[u8]) -> Option<&[u8]> {
    if kind == LOCATOR_INLINE { inline_blob(bytes) } else { Some(bytes) }
}

pub fn decode_account(bytes: &[u8]) -> Option<(AccountValue, Locator)> {
    let len = proved_len(bytes)?;
    let inline = (bytes[0] >> 2) & 3 == LOCATOR_INLINE;
    let growing = !inline && bytes.len() == len + GROWING;
    if inline && (bytes.len() <= len || bytes.len() > len + INLINE_MAX) {
        return None;
    }
    let (value, plain) = wire::decode_account(if growing || inline { &bytes[0..len] } else { bytes })?;
    let mut locator = Locator::none();
    locator.kind = plain.kind;
    if plain.kind != LOCATOR_EXTENT {
        return if growing { None } else { Some((value, locator)) };
    }
    locator.base = plain.base & PAGE_MASK;
    locator.size = (plain.base >> 32) as u8;
    locator.room = plain.bits;
    locator.bytes = plain.count;
    if locator.base == 0 || locator.size > sizes::LARGEST || locator.room > 32 || sizes::pages(locator.size) > 1u64 << locator.room {
        return None;
    }
    if growing {
        let tail = &bytes[len..len + GROWING];
        locator.front = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as u64;
        locator.from_base = u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]) as u64;
        locator.from_size = tail[8];
        locator.from_room = tail[9];
        if locator.front == 0
            || locator.front > sizes::pages(locator.size)
            || locator.from_base == 0
            || locator.from_size > sizes::LARGEST
            || locator.from_room > 32
            || sizes::pages(locator.from_size) > 1u64 << locator.from_room
        {
            return None;
        }
    }
    Some((value, locator))
}
