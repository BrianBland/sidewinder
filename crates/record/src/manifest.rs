use crate::alloc::Allocator;
use crate::codec::{INLINE_MAX, LOCATOR_EXTENT, LOCATOR_INLINE, LOCATOR_NONE, LOCATOR_SMALL, PAGE_SIZE, get_u64, key32, push_u64, put_u64};
use crate::segment::{self, Segment};
use page::leaf::{KIND_ACCOUNT, KIND_SMALL};

pub const MAGIC: u64 = 0x3441_5445_4d4c_4f43;
pub const FORMAT: u64 = 1;
const PIN_MAGIC: u64 = 0x0031_4e49_504c_4f43;

pub fn encode_meta(store: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    push_u64(&mut bytes, MAGIC);
    push_u64(&mut bytes, FORMAT);
    push_u64(&mut bytes, store);
    push_u64(&mut bytes, PAGE_SIZE as u64);
    let sum = crate::codec::checksum(bytes.as_slice());
    push_u64(&mut bytes, sum);
    bytes
}

pub fn decode_meta(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 40 || get_u64(bytes, 0) != MAGIC || get_u64(bytes, 8) != FORMAT || get_u64(bytes, 24) != PAGE_SIZE as u64 {
        return None;
    }
    if get_u64(bytes, 32) != crate::codec::checksum(&bytes[0..32]) {
        return None;
    }
    Some(get_u64(bytes, 16))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pin {
    pub store: u64,
    pub epoch: u64,
    pub seq: u64,
    pub lsn: u64,
    pub end: u64,
    pub sum: u64,
}

pub fn encode_pin(pin: &Pin) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in [PIN_MAGIC, pin.store, pin.epoch, pin.seq, pin.lsn, pin.end, pin.sum] {
        push_u64(&mut bytes, value);
    }
    let sum = crate::codec::checksum(bytes.as_slice());
    push_u64(&mut bytes, sum);
    bytes
}

pub fn decode_pin(bytes: &[u8]) -> Option<Pin> {
    if bytes.len() != 64 || get_u64(bytes, 0) != PIN_MAGIC || get_u64(bytes, 56) != crate::codec::checksum(&bytes[0..56]) {
        return None;
    }
    Some(Pin { store: get_u64(bytes, 8), epoch: get_u64(bytes, 16), seq: get_u64(bytes, 24), lsn: get_u64(bytes, 32), end: get_u64(bytes, 40), sum: get_u64(bytes, 48) })
}

pub const SMALL_MAX_SLOTS: usize = 64;
pub const SMALL_MAX_BYTES: usize = 1536;
pub const MAX_BITS: u8 = 32;
const META_BEFORE: [u64; 3] = [0x3141_5445_4d4c_4f43, 0x3241_5445_4d4c_4f43, 0x3341_5445_4d4c_4f43];
pub const META_FIXED: usize = 224;
const META_ACCOUNTS: usize = 96;
const META_SMALL: usize = 152;
const META_CODE: usize = 208;
const META_WAL: usize = 216;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockInfo {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
}

pub fn old_format(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && (META_BEFORE.contains(&get_u64(bytes, 0)) || (get_u64(bytes, 0) == MAGIC && bytes.len() != 40))
}

pub fn put_segment(out: &mut Vec<u8>, segment: &Segment, bytes: u64) {
    push_u64(out, segment.base);
    push_u64(out, segment.size as u64);
    push_u64(out, bytes);
    push_u64(out, segment.room as u64);
    push_u64(out, segment.front);
    push_u64(out, segment.from_base);
    push_u64(out, segment.from_size as u64 | (segment.from_room as u64) << 8);
}

fn get_segment(bytes: &[u8], at: usize, kind: u8) -> Option<(Segment, u64)> {
    let bytes = bytes.get(at..)?.first_chunk::<56>()?;
    let at = 0;
    let from = get_u64(bytes, at + 48);
    let segment = Segment {
        base: get_u64(bytes, at),
        front: get_u64(bytes, at + 32),
        from_base: get_u64(bytes, at + 40),
        size: get_u64(bytes, at + 8) as u8,
        kind,
        room: get_u64(bytes, at + 24) as u8,
        from_size: from as u8,
        from_room: (from >> 8) as u8,
    };
    let sound = segment.base != 0
        && segment.base.checked_add(segment.buckets())? <= 1u64 << 32
        && segment.from_base.checked_add(segment::pages(segment.from_size))? <= 1u64 << 32
        && get_u64(bytes, at + 8) <= segment::LARGEST as u64
        && get_u64(bytes, at + 24) <= MAX_BITS as u64
        && segment.buckets() <= 1u64 << segment.room
        && segment.front <= segment.buckets()
        && from >> 16 == 0
        && (segment.front == 0) == (segment.from_base == 0)
        && segment.from_size <= segment::LARGEST
        && segment.from_room <= MAX_BITS
        && (segment.front == 0 || segment::pages(segment.from_size) <= 1u64 << segment.from_room);
    if sound { Some((segment, get_u64(bytes, at + 16))) } else { None }
}

#[inline]
pub fn blob_home(count: usize, coded: usize) -> u8 {
    if count == 0 {
        LOCATOR_NONE
    } else if coded <= INLINE_MAX {
        LOCATOR_INLINE
    } else if count <= SMALL_MAX_SLOTS && coded <= SMALL_MAX_BYTES {
        LOCATOR_SMALL
    } else {
        LOCATOR_EXTENT
    }
}

pub struct Manifest {
    pub head: BlockInfo,
    pub accounts: (Segment, u64),
    pub small: (Segment, u64),
    pub code_len: u64,
    pub wal_first: u64,
    pub alloc: Allocator,
}

impl Manifest {
    pub fn empty() -> Manifest {
        Manifest {
            head: BlockInfo { number: 0, hash: [0u8; 32], parent_hash: [0u8; 32] },
            accounts: (Segment::new(0, 0, KIND_ACCOUNT), 0),
            small: (Segment::new(0, 0, KIND_SMALL), 0),
            code_len: 0,
            wal_first: 1,
            alloc: Allocator::new(),
        }
    }
}

pub fn code_len(bytes: &[u8]) -> Option<u64> {
    Some(get_u64(bytes.first_chunk::<META_FIXED>()?, META_CODE))
}

pub fn wal_first(bytes: &[u8]) -> Option<u64> {
    Some(get_u64(bytes.first_chunk::<META_FIXED>()?, META_WAL))
}

pub fn overlay(bytes: &mut [u8]) -> Option<u64> {
    let header = bytes.first_chunk_mut::<META_FIXED>()?;
    put_u64(header, 8, 1);
    wal_first(header)
}

pub fn decode(bytes: &[u8], seq: u64, lsn: u64) -> Option<Manifest> {
    if bytes.len() < META_FIXED || get_u64(bytes, 0) != MAGIC || get_u64(bytes, 8) != seq || get_u64(bytes, 16) != lsn {
        return None;
    }
    let head = BlockInfo { number: get_u64(bytes, 24), hash: key32(&bytes[32..64]), parent_hash: key32(&bytes[64..96]) };
    let accounts = get_segment(bytes, META_ACCOUNTS, KIND_ACCOUNT)?;
    let small = get_segment(bytes, META_SMALL, KIND_SMALL)?;
    let code_len = get_u64(bytes, META_CODE);
    let wal_first = get_u64(bytes, META_WAL);
    let alloc = Allocator::decode(&bytes[META_FIXED..])?;
    if wal_first == 0 || alloc.next_page > 1u64 << 32 {
        return None;
    }
    Some(Manifest { head, accounts, small, code_len, wal_first, alloc })
}

pub fn encode(out: &mut Vec<u8>, seq: u64, lsn: u64, head: &BlockInfo, accounts: (&Segment, u64), small: (&Segment, u64), code_len: u64, wal_first: u64, alloc: &Allocator) -> Option<()> {
    let start = out.len();
    push_u64(out, MAGIC);
    push_u64(out, seq);
    push_u64(out, lsn);
    push_u64(out, head.number);
    out.extend_from_slice(head.hash.as_slice());
    out.extend_from_slice(head.parent_hash.as_slice());
    put_segment(out, accounts.0, accounts.1);
    put_segment(out, small.0, small.1);
    push_u64(out, code_len);
    push_u64(out, wal_first);
    if alloc.encode(out).is_none() {
        out.truncate(start);
        return None;
    }
    Some(())
}
