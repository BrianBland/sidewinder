use crate::codec::{get_u32, get_u64, key32, put_u64, wide_sum};

const SALTS: [u32; 8] = [0x47b6_137b, 0x4497_4d91, 0x8824_ad5b, 0xa2b7_289d, 0x7054_95c7, 0x2df1_424b, 0x9efc_4947, 0x5c6b_fb31];
const IMAGE_MAGIC: u64 = 0x3347_414d_4945_5653;
pub const IMAGE_FIXED: usize = 64;
pub const IMAGE_ENTRY: usize = 56;

#[derive(Clone, Copy)]
pub struct Ticket {
    place: u64,
    pub mix: u32,
}

impl Ticket {
    #[inline(always)]
    pub fn of(key: &[u8; 32]) -> Ticket {
        Ticket { place: get_u64(key, 8), mix: get_u32(key, 28) }
    }

    #[inline(always)]
    pub fn suffix(key: &[u8]) -> Option<Ticket> {
        let from = key.len().checked_sub(24)?;
        Some(Ticket { place: get_u64(key, from), mix: get_u32(key, from + 20) })
    }

    #[inline(always)]
    pub fn block(&self, blocks: u64) -> usize {
        ((self.place as u128 * blocks as u128) >> 64) as usize
    }
}

#[inline]
pub fn mark(words: &mut [u32], at: usize, mix: u32) -> Option<()> {
    let block = words.get_mut(at..)?.first_chunk_mut::<8>()?;
    let mut lane = 0usize;
    while lane < 8 {
        block[lane] |= 1u32 << (mix.wrapping_mul(SALTS[lane]) >> 27);
        lane += 1;
    }
    Some(())
}

#[inline]
pub fn contains(words: &[u32], ticket: Ticket) -> bool {
    let at = ticket.block((words.len() / 8) as u64);
    let Some(block) = words.get(at.saturating_mul(8)..).and_then(|tail| tail.first_chunk::<8>()) else {
        return true;
    };
    let mut lane = 0usize;
    while lane < 8 {
        if block[lane] & (1u32 << (ticket.mix.wrapping_mul(SALTS[lane]) >> 27)) == 0 {
            return false;
        }
        lane += 1;
    }
    true
}

pub fn image_entry(account: &[u8; 32], blocks: u64, sum: u64, spared: u32) -> [u8; IMAGE_ENTRY] {
    let mut entry = [0u8; IMAGE_ENTRY];
    entry[0..32].copy_from_slice(account);
    put_u64(&mut entry, 32, blocks);
    put_u64(&mut entry, 40, sum);
    put_u64(&mut entry, 48, spared as u64);
    entry
}

pub fn image_header(lsn: u64, head: &[u8; 32], index: &[u8]) -> [u8; IMAGE_FIXED] {
    let mut fixed = [0u8; IMAGE_FIXED];
    put_u64(&mut fixed, 0, IMAGE_MAGIC);
    put_u64(&mut fixed, 8, lsn);
    fixed[16..48].copy_from_slice(head.as_slice());
    put_u64(&mut fixed, 48, (index.len() / IMAGE_ENTRY) as u64);
    let seal = wide_sum(index) ^ wide_sum(&fixed[0..56]);
    put_u64(&mut fixed, 56, seal);
    fixed
}

pub fn index_len(fixed: &[u8], size: u64) -> Option<usize> {
    if fixed.len() != IMAGE_FIXED || get_u64(fixed, 0) != IMAGE_MAGIC {
        return None;
    }
    let count = get_u64(fixed, 48);
    if count > (1 << 24) || size < IMAGE_FIXED as u64 + count * IMAGE_ENTRY as u64 {
        return None;
    }
    Some(count as usize * IMAGE_ENTRY)
}

pub struct Image {
    pub lsn: u64,
    pub head: [u8; 32],
    pub accounts: Vec<[u8; 32]>,
    pub sizes: Vec<usize>,
    pub sums: Vec<u64>,
    pub offsets: Vec<u64>,
    pub spared: Vec<u32>,
}

pub fn decode(fixed: &[u8; IMAGE_FIXED], index: &[u8], size: u64) -> Option<Image> {
    if index_len(fixed, size)? != index.len() || wide_sum(index) ^ wide_sum(&fixed[0..56]) != get_u64(fixed, 56) {
        return None;
    }
    let count = index.len() / IMAGE_ENTRY;
    let mut accounts = Vec::with_capacity(count);
    let mut sizes = Vec::with_capacity(count);
    let mut sums = Vec::with_capacity(count);
    let mut offsets = Vec::with_capacity(count);
    let mut spared = Vec::with_capacity(count);
    let mut at = (IMAGE_FIXED + index.len()) as u64;
    for bytes in index.chunks_exact(IMAGE_ENTRY) {
        let entry = bytes.first_chunk::<IMAGE_ENTRY>()?;
        let blocks = get_u64(entry, 32);
        if blocks == 0 || blocks > (1 << 40) || blocks > (isize::MAX as u64) / 32 {
            return None;
        }
        offsets.push(at);
        at = at.checked_add(blocks * 32)?;
        if at > size || at > isize::MAX as u64 {
            return None;
        }
        accounts.push(key32(entry));
        sizes.push(blocks as usize * 32);
        sums.push(get_u64(entry, 40));
        spared.push(get_u64(entry, 48).min(u32::MAX as u64) as u32);
    }
    Some(Image { lsn: get_u64(fixed, 8), head: key32(&fixed[16..48]), accounts, sizes, sums, offsets, spared })
}

const SAVED_MAGIC: u64 = 0x3144_4556_4549_5653;
pub const SAVED_HEADER: usize = 64;
pub const SAVED_ENTRY: usize = 64;
pub const SAVED_BIT: usize = 12;

pub fn lane_mask(lane: usize, mix: u32) -> u32 {
    match SALTS.get(lane) {
        Some(salt) => 1u32 << (mix.wrapping_mul(*salt) >> 27),
        None => 0,
    }
}

pub fn saved_header(lsn: u64, head: &[u8; 32], body: &[u8]) -> [u8; SAVED_HEADER] {
    let mut fixed = [0u8; SAVED_HEADER];
    put_u64(&mut fixed, 0, SAVED_MAGIC);
    put_u64(&mut fixed, 8, lsn);
    fixed[16..48].copy_from_slice(head);
    put_u64(&mut fixed, 48, body.len() as u64);
    let sum = wide_sum(&fixed[..56]) ^ wide_sum(body);
    put_u64(&mut fixed, 56, sum);
    fixed
}

pub fn saved_image(fixed: &[u8; SAVED_HEADER], body: &[u8]) -> Option<(u64, [u8; 32])> {
    if get_u64(fixed, 0) != SAVED_MAGIC || get_u64(fixed, 48) != body.len() as u64 ||
        get_u64(fixed, 56) != wide_sum(&fixed[..56]) ^ wide_sum(body) {
        return None;
    }
    Some((get_u64(fixed, 8), key32(fixed.get(16..)?)))
}

pub fn saved_entry(account: &[u8; 32], blocks: u64, sum: u64, spared: u32, notes: u64) -> [u8; SAVED_ENTRY] {
    let mut entry = [0u8; SAVED_ENTRY];
    entry[..IMAGE_ENTRY].copy_from_slice(&image_entry(account, blocks, sum, spared));
    put_u64(&mut entry, 56, notes);
    entry
}

pub struct SavedEntry<'a> {
    pub account: [u8; 32],
    pub blocks: u64,
    pub sum: u64,
    pub spared: u32,
    pub notes: &'a [u8],
    pub rest: &'a [u8],
}

pub fn read_saved(bytes: &[u8]) -> Option<SavedEntry<'_>> {
    let line = bytes.first_chunk::<SAVED_ENTRY>()?;
    let blocks = get_u64(line, 32);
    if blocks == 0 || blocks > isize::MAX as u64 / 32 {
        return None;
    }
    let count = (get_u64(line, 56) as usize).checked_mul(SAVED_BIT)?;
    let end = SAVED_ENTRY.checked_add(count)?;
    let notes = bytes.get(SAVED_ENTRY..end)?;
    let rest = bytes.get(end..)?;
    Some(SavedEntry { account: key32(line), blocks, sum: get_u64(line, 40), spared: get_u64(line, 48).min(u32::MAX as u64) as u32, notes, rest })
}

pub fn saved_bit(bytes: &[u8; SAVED_BIT]) -> (u64, u32) {
    (get_u64(bytes, 0), get_u32(bytes, 8))
}
