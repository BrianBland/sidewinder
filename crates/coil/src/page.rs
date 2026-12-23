use crate::codec::{PAGE_SIZE, checksum, compare, get_u16, get_u64, key32, put_u16, put_u64, wide_sum};
use u256::U256;

pub const HEADER: usize = 40;
pub const CAPACITY: usize = PAGE_SIZE - HEADER;
pub const KIND_BLANK: u8 = 0;
pub const KIND_ACCOUNT: u8 = 1;
pub const KIND_SMALL: u8 = 2;
pub const KIND_SLOT: u8 = 3;
pub const GLANCE: usize = 8;

const AT_KIND: usize = 0;
const AT_SKIP: usize = 1;
const AT_COUNT: usize = 2;
const AT_HEAP: usize = 4;
const AT_GARBAGE: usize = 6;
const AT_NEXT: usize = 8;
const AT_LSN: usize = 16;
const AT_ID: usize = 24;
const AT_CHECKSUM: usize = 32;
const WIDE_SEALED: u8 = 0x80;

pub fn init(page: &mut [u8], kind: u8, skip: usize, id: u64) {
    page.fill(0);
    page[AT_KIND] = kind;
    page[AT_SKIP] = skip as u8;
    put_u16(page, AT_HEAP, PAGE_SIZE as u16);
    put_u64(page, AT_ID, id);
}

pub fn kind(page: &[u8]) -> u8 {
    page[AT_KIND] & !WIDE_SEALED
}

pub fn skip(page: &[u8]) -> usize {
    page[AT_SKIP] as usize
}

pub fn count(page: &[u8]) -> usize {
    get_u16(page, AT_COUNT) as usize
}

pub fn next(page: &[u8]) -> u64 {
    get_u64(page, AT_NEXT)
}

pub fn set_next(page: &mut [u8], next: u64) {
    put_u64(page, AT_NEXT, next);
}

pub fn lsn(page: &[u8]) -> u64 {
    get_u64(page, AT_LSN)
}

pub fn set_lsn(page: &mut [u8], lsn: u64) {
    put_u64(page, AT_LSN, lsn);
}

pub fn id(page: &[u8]) -> u64 {
    get_u64(page, AT_ID)
}

pub fn set_id(page: &mut [u8], id: u64) {
    put_u64(page, AT_ID, id);
}

pub fn stored_checksum(page: &[u8]) -> u64 {
    get_u64(page, AT_CHECKSUM)
}

fn compute_checksum(page: &[u8]) -> u64 {
    if page[AT_KIND] & WIDE_SEALED != 0 {
        return wide_sum(&page[0..AT_CHECKSUM]) ^ wide_sum(&page[HEADER..PAGE_SIZE]).rotate_left(1);
    }
    checksum(&page[0..AT_CHECKSUM]) ^ checksum(&page[HEADER..PAGE_SIZE]).rotate_left(1)
}

pub fn seal(page: &mut [u8]) {
    page[AT_KIND] |= WIDE_SEALED;
    let sum = compute_checksum(page);
    put_u64(page, AT_CHECKSUM, sum);
}

pub fn verify(page: &[u8], id: u64) -> bool {
    let kind = kind(page);
    if kind == KIND_BLANK || kind > KIND_SLOT || page[AT_SKIP] > 5 {
        return false;
    }
    if get_u64(page, AT_ID) != id || get_u64(page, AT_CHECKSUM) != compute_checksum(page) {
        return false;
    }
    let count = count(page);
    let heap = get_u16(page, AT_HEAP) as usize;
    heap <= PAGE_SIZE && HEADER + 2 * count <= heap
}

fn key_len(page: &[u8]) -> usize {
    32 - page[AT_SKIP] as usize
}

fn entry_at(page: &[u8], index: usize) -> usize {
    get_u16(page, HEADER + 2 * index) as usize
}

pub fn entry_start(page: &[u8], index: usize) -> usize {
    entry_at(page, index)
}

pub fn key_at(page: &[u8], index: usize) -> &[u8] {
    let at = entry_at(page, index);
    &page[at..at + key_len(page)]
}

pub fn value_at(page: &[u8], index: usize) -> &[u8] {
    let at = entry_at(page, index) + key_len(page);
    let len = get_u16(page, at) as usize;
    &page[at + 2..at + 2 + len]
}

pub fn whole_key(page: &[u8], index: usize, head: u64) -> [u8; 32] {
    let skipped = 8 * page[AT_SKIP] as u32;
    let end = entry_at(page, index) + key_len(page);
    let mut key = key32(&page[end - 32..end]);
    if let Some(first) = key.first_chunk_mut::<8>() {
        let tail = u64::MAX >> skipped;
        *first = (head & !tail | u64::from_be_bytes(*first) & tail).to_be_bytes();
    }
    key
}

const fn low_bytes() -> [[u64; 4]; 33] {
    let mut masks = [[0u64; 4]; 33];
    let mut count = 0usize;
    while count < 33 {
        let mut limb = 0usize;
        while limb < 4 {
            let bytes = if count > 8 * limb { count - 8 * limb } else { 0 };
            masks[count][limb] = if bytes >= 8 { u64::MAX } else { (1 << (8 * bytes)) - 1 };
            limb += 1;
        }
        count += 1;
    }
    masks
}

const LOW_BYTES: [[u64; 4]; 33] = low_bytes();

pub fn word_at(page: &[u8], index: usize) -> Option<U256> {
    let at = entry_at(page, index) + key_len(page);
    let len = get_u16(page, at) as usize;
    let end = at + 2 + len;
    let masks = LOW_BYTES.get(len)?;
    if len > 0 && page[at + 2] == 0 {
        return None;
    }
    let U256(limbs) = U256::from_be_bytes(&key32(&page[end - 32..end]));
    Some(U256([limbs[0] & masks[0], limbs[1] & masks[1], limbs[2] & masks[2], limbs[3] & masks[3]]))
}

pub fn entry_bytes(page: &[u8], index: usize) -> usize {
    let at = entry_at(page, index) + key_len(page);
    key_len(page) + 4 + get_u16(page, at) as usize
}

pub fn used_bytes(page: &[u8]) -> usize {
    PAGE_SIZE - get_u16(page, AT_HEAP) as usize - get_u16(page, AT_GARBAGE) as usize + 2 * count(page)
}

pub fn free_bytes(page: &[u8]) -> usize {
    CAPACITY - used_bytes(page)
}

pub fn search(page: &[u8], suffix: &[u8]) -> (bool, usize) {
    let mut low = 0usize;
    let mut high = count(page);
    while low < high {
        let middle = (low + high) / 2;
        let order = compare(key_at(page, middle), suffix);
        if order == 0 {
            return (true, middle);
        }
        if order < 0 {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    (false, low)
}

fn head_at(page: &[u8], index: usize) -> u64 {
    get_u64(page, entry_at(page, index)).swap_bytes()
}

pub fn search_near(page: &[u8], suffix: &[u8], fraction: u64) -> (bool, usize) {
    let entries = count(page);
    if entries < GLANCE {
        return search(page, suffix);
    }
    let want = get_u64(suffix, 0).swap_bytes();
    let last = entries - GLANCE;
    let guess = ((fraction as u128 * entries as u128) >> 64) as usize;
    let mut low = guess.saturating_sub(GLANCE / 2).min(last);
    let mut smaller = 0usize;
    let mut larger = entries;
    let mut index = loop {
        let mut below = 0usize;
        let mut step = 0usize;
        while step < GLANCE {
            below += (head_at(page, low + step) < want) as usize;
            step += 1;
        }
        if below == GLANCE && low + GLANCE < larger {
            smaller = low + GLANCE;
            low = smaller.min(last);
        } else if below == 0 && low > smaller {
            larger = low;
            low = low.saturating_sub(GLANCE).max(smaller);
        } else {
            break low + below;
        }
    };
    while index < entries {
        let order = compare(key_at(page, index), suffix);
        if order >= 0 {
            return (order == 0, index);
        }
        index += 1;
    }
    (false, index)
}

fn compact(page: &mut [u8]) {
    let mut copy = [0u8; PAGE_SIZE];
    copy.copy_from_slice(&page[0..PAGE_SIZE]);
    let entries = count(page);
    let key_len = key_len(page);
    let mut heap = PAGE_SIZE;
    let mut index = 0usize;
    while index < entries {
        let at = get_u16(copy.as_slice(), HEADER + 2 * index) as usize;
        let len = key_len + 2 + get_u16(copy.as_slice(), at + key_len) as usize;
        heap -= len;
        page[heap..heap + len].copy_from_slice(&copy[at..at + len]);
        put_u16(page, HEADER + 2 * index, heap as u16);
        index += 1;
    }
    put_u16(page, AT_HEAP, heap as u16);
    put_u16(page, AT_GARBAGE, 0);
}

pub fn insert(page: &mut [u8], index: usize, suffix: &[u8], value: &[u8]) -> bool {
    let entries = count(page);
    let key_len = key_len(page);
    let need = key_len + 2 + value.len();
    if suffix.len() != key_len || index > entries || free_bytes(page) < need + 2 {
        return false;
    }
    let directory_end = HEADER + 2 * (entries + 1);
    if (get_u16(page, AT_HEAP) as usize) < directory_end + need {
        compact(page);
    }
    let heap = get_u16(page, AT_HEAP) as usize - need;
    page[heap..heap + key_len].copy_from_slice(suffix);
    put_u16(page, heap + key_len, value.len() as u16);
    page[heap + key_len + 2..heap + need].copy_from_slice(value);
    let from = HEADER + 2 * index;
    let to = HEADER + 2 * entries;
    page.copy_within(from..to, from + 2);
    put_u16(page, from, heap as u16);
    put_u16(page, AT_HEAP, heap as u16);
    put_u16(page, AT_COUNT, (entries + 1) as u16);
    true
}

pub fn remove(page: &mut [u8], index: usize) {
    let entries = count(page);
    let freed = entry_bytes(page, index) - 2;
    let from = HEADER + 2 * (index + 1);
    let to = HEADER + 2 * entries;
    page.copy_within(from..to, from - 2);
    put_u16(page, AT_COUNT, (entries - 1) as u16);
    if entries == 1 {
        put_u16(page, AT_HEAP, PAGE_SIZE as u16);
        put_u16(page, AT_GARBAGE, 0);
    } else {
        let garbage = get_u16(page, AT_GARBAGE) as usize + freed;
        put_u16(page, AT_GARBAGE, garbage as u16);
    }
}

pub fn replace(page: &mut [u8], index: usize, value: &[u8]) -> bool {
    let key_len = key_len(page);
    let at = entry_at(page, index);
    let old_len = get_u16(page, at + key_len) as usize;
    if old_len == value.len() {
        page[at + key_len + 2..at + key_len + 2 + old_len].copy_from_slice(value);
        return true;
    }
    if free_bytes(page) + old_len < value.len() {
        return false;
    }
    let mut key = [0u8; 32];
    key[0..key_len].copy_from_slice(&page[at..at + key_len]);
    remove(page, index);
    insert(page, index, &key[0..key_len], value)
}
