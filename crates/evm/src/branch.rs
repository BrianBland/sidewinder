use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::amsterdam::{plain_of, FIRST_OUTER};

const ENTRIES: usize = 1 << 16;
const SCAN_LIMIT: usize = 160;
const COUNTER_MASK: u64 = 0x07;
const COUNTER_SEEN: u64 = 0x08;
const COUNTER_CEILING: u64 = 5;
const COUNTER_TAKEN_FROM: u64 = 3;
const LEAN_SHIFT: u32 = 4;
const LEAN_MASK: u64 = 0x30;
const TAG_MASK: u64 = !0xff;

const LEAN_UNSCANNED: u64 = 0;
const LEAN_NEITHER: u64 = 1;
const LEAN_TAKE: u64 = 2;
const LEAN_FALL: u64 = 3;

static HISTORY: OnceLock<Box<[AtomicU64]>> = OnceLock::new();

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Guess {
    Forced(bool),
    Learned(bool),
    Unseen,
}

fn history() -> &'static [AtomicU64] {
    HISTORY.get_or_init(|| (0..ENTRIES).map(|_| AtomicU64::new(0)).collect())
}

fn place(code: u64, pc: usize) -> (usize, u64) {
    let mut mixed = code ^ (pc as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    mixed = (mixed ^ (mixed >> 32)).wrapping_mul(0xd6e8_feb8_6659_fd93);
    mixed ^= mixed >> 32;
    ((mixed & (ENTRIES as u64 - 1)) as usize, mixed & TAG_MASK)
}

fn recall(at: usize, tag: u64) -> u64 {
    let entry = history()[at].load(Ordering::Relaxed);
    if (entry & TAG_MASK) == tag {
        entry
    } else {
        tag
    }
}

pub fn observe(code: u64, pc: usize, taken: bool) {
    let (at, tag) = place(code, pc);
    let entry = recall(at, tag);
    let counter = if (entry & COUNTER_SEEN) == 0 { COUNTER_TAKEN_FROM } else { entry & COUNTER_MASK };
    let next = if taken {
        if counter < COUNTER_CEILING { counter + 1 } else { counter }
    } else if counter > 0 {
        counter - 1
    } else {
        0
    };
    let updated = (entry & !COUNTER_MASK) | COUNTER_SEEN | next;
    if updated != entry {
        history()[at].store(updated, Ordering::Relaxed);
    }
}

pub fn guess(code: u64, pc: usize, padded: &[u8], len: usize, target: usize, fallthrough: usize) -> Guess {
    let (at, tag) = place(code, pc);
    let mut entry = recall(at, tag);
    let mut lean = (entry & LEAN_MASK) >> LEAN_SHIFT;
    if lean == LEAN_UNSCANNED {
        lean = match (dead_end(padded, len, target), dead_end(padded, len, fallthrough)) {
            (true, false) => LEAN_FALL,
            (false, true) => LEAN_TAKE,
            _ => LEAN_NEITHER,
        };
        entry = (entry & !LEAN_MASK) | (lean << LEAN_SHIFT);
        history()[at].store(entry, Ordering::Relaxed);
    }
    if lean == LEAN_TAKE {
        return Guess::Forced(true);
    }
    if lean == LEAN_FALL {
        return Guess::Forced(false);
    }
    if (entry & COUNTER_SEEN) == 0 {
        return Guess::Unseen;
    }
    Guess::Learned((entry & COUNTER_MASK) >= COUNTER_TAKEN_FROM)
}

pub fn dead_end(padded: &[u8], len: usize, start: usize) -> bool {
    dead_end_reach(padded, len, start).is_some()
}

pub fn effect(op: u8) -> (u32, u32) {
    match op {
        0x01..=0x07 | 0x0a | 0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d | 0x20 => (2, 1),
        0x08 | 0x09 => (3, 1),
        0x15 | 0x19 | 0x1e | 0x31 | 0x35 | 0x3b | 0x3f | 0x40 | 0x49 | 0x51 | 0x54 | 0x5c => (1, 1),
        0x30 | 0x32..=0x34 | 0x36 | 0x38 | 0x3a | 0x3d | 0x41..=0x48 | 0x4a | 0x58..=0x5a | 0x5f..=0x7f => (0, 1),
        0x37 | 0x39 | 0x3e | 0x5e => (3, 0),
        0x3c => (4, 0),
        0x50 | 0x56 | 0xff => (1, 0),
        0x52 | 0x53 | 0x55 | 0x57 | 0x5d | 0xf3 | 0xfd => (2, 0),
        0x80..=0x8f => (op as u32 - 0x7f, op as u32 - 0x7e),
        0x90..=0x9f => (op as u32 - 0x8e, op as u32 - 0x8e),
        0xa0..=0xa4 => (op as u32 - 0x9e, 0),
        0xf0 => (3, 1),
        0xf1 | 0xf2 => (7, 1),
        0xf4 | 0xfa => (6, 1),
        0xf5 => (4, 1),
        FIRST_OUTER..=0xcc => effect(plain_of(op)),
        _ => (0, 0),
    }
}

pub fn dead_end_reach(padded: &[u8], len: usize, start: usize) -> Option<u32> {
    let mut pc = start;
    let mut below: u32 = 0;
    let mut height: u32 = 0;
    let mut top: Option<usize> = None;
    let mut scanned: usize = 0;
    while scanned < SCAN_LIMIT && pc < len {
        scanned += 1;
        let op = padded[pc];
        let (pops, pushes) = effect(op);
        below += pops.saturating_sub(height);
        height = height.saturating_sub(pops) + pushes;
        match op {
            0xfd | 0xfe => return Some(below),
            0x00 | 0x55 | 0x57 | 0x5d | 0xc5..=0xcc | 0xe6..=0xe8 | 0xf0..=0xf5 | 0xfa | 0xff => return None,
            0x56 => match top {
                Some(target) => {
                    pc = target;
                    top = None;
                }
                None => return None,
            },
            0x5b => pc += 1,
            0x60..=0x7f => {
                let count = (op - 0x5f) as usize;
                top = small_push(padded, pc + 1, count);
                pc += count + 1;
            }
            _ => {
                top = None;
                pc += 1;
            }
        }
    }
    None
}

fn small_push(padded: &[u8], at: usize, count: usize) -> Option<usize> {
    let mut value: usize = 0;
    let mut index: usize = 0;
    while index < count {
        let byte = if at + index < padded.len() { padded[at + index] } else { 0 };
        if value > 0xff_ffff {
            return None;
        }
        value = (value << 8) | (byte as usize);
        index += 1;
    }
    Some(value)
}
