use crate::codec::{PAGE_SIZE, get_u64, key32, push_u64, put_u64};

pub const MAGIC: u64 = 0x3541_5445_4d4c_4f43;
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

const META_BEFORE: [u64; 4] = [0x3141_5445_4d4c_4f43, 0x3241_5445_4d4c_4f43, 0x3341_5445_4d4c_4f43, 0x3441_5445_4d4c_4f43];
pub const META_FIXED: usize = 128;
const META_CODE: usize = 96;
const META_WAL: usize = 104;
const META_GROUPS: usize = 112;
const META_FILLS: usize = 120;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlockInfo {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
}

pub fn old_format(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && (META_BEFORE.contains(&get_u64(bytes, 0)) || (get_u64(bytes, 0) == MAGIC && bytes.len() != 40))
}

pub struct Manifest {
    pub head: BlockInfo,
    pub code_len: u64,
    pub wal_first: u64,
}

impl Manifest {
    pub fn empty() -> Manifest {
        Manifest { head: BlockInfo { number: 0, hash: [0u8; 32], parent_hash: [0u8; 32] }, code_len: 0, wal_first: 1 }
    }
}

pub fn code_len(bytes: &[u8]) -> Option<u64> {
    Some(get_u64(bytes.first_chunk::<META_FIXED>()?, META_CODE))
}

pub fn wal_first(bytes: &[u8]) -> Option<u64> {
    Some(get_u64(bytes.first_chunk::<META_FIXED>()?, META_WAL))
}

pub fn overlay(bytes: &mut Vec<u8>) -> Option<u64> {
    bytes.truncate(META_FIXED);
    let header = bytes.first_chunk_mut::<META_FIXED>()?;
    put_u64(header, 8, 1);
    put_u64(header, META_GROUPS, 0);
    put_u64(header, META_FILLS, 0);
    wal_first(header)
}

pub fn decode(bytes: &[u8], seq: u64, lsn: u64) -> Option<Manifest> {
    if bytes.len() < META_FIXED || get_u64(bytes, 0) != MAGIC || get_u64(bytes, 8) != seq || get_u64(bytes, 16) != lsn {
        return None;
    }
    let head = BlockInfo { number: get_u64(bytes, 24), hash: key32(&bytes[32..64]), parent_hash: key32(&bytes[64..96]) };
    let wal_first = get_u64(bytes, META_WAL);
    if wal_first == 0 {
        return None;
    }
    Some(Manifest { head, code_len: get_u64(bytes, META_CODE), wal_first })
}

pub fn encode(out: &mut Vec<u8>, seq: u64, lsn: u64, saved: &Manifest) {
    for value in [MAGIC, seq, lsn, saved.head.number] {
        push_u64(out, value);
    }
    out.extend_from_slice(saved.head.hash.as_slice());
    out.extend_from_slice(saved.head.parent_hash.as_slice());
    for value in [saved.code_len, saved.wal_first, 0, 0] {
        push_u64(out, value);
    }
}

pub struct Shape<'a> {
    pub groups: &'a [u8],
    pub fills: &'a [u8],
}

pub fn attach(meta: &mut Vec<u8>, shape: &Shape<'_>) -> Option<()> {
    if meta.len() != META_FIXED {
        return None;
    }
    let header = meta.first_chunk_mut::<META_FIXED>()?;
    put_u64(header, META_GROUPS, shape.groups.len() as u64);
    put_u64(header, META_FILLS, shape.fills.len() as u64);
    meta.extend_from_slice(shape.groups);
    meta.extend_from_slice(shape.fills);
    Some(())
}

pub fn shape(meta: &[u8]) -> Option<Shape<'_>> {
    let (header, rest) = meta.split_first_chunk::<META_FIXED>()?;
    let (groups, fills) = (get_u64(header, META_GROUPS), get_u64(header, META_FILLS));
    if get_u64(header, 0) != MAGIC || groups.checked_add(fills)? != rest.len() as u64 {
        return None;
    }
    let (groups, fills) = rest.split_at_checked(groups as usize)?;
    Some(Shape { groups, fills })
}
