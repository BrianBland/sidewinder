use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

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
    let mut pc = start;
    let mut top: Option<usize> = None;
    let mut scanned: usize = 0;
    while scanned < SCAN_LIMIT && pc < len {
        scanned += 1;
        let op = padded[pc];
        match op {
            0xfd | 0xfe => return true,
            0x00 | 0x55 | 0x57 | 0x5d | 0xf0..=0xf5 | 0xfa | 0xff => return false,
            0x56 => match top {
                Some(target) => {
                    pc = target;
                    top = None;
                }
                None => return false,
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
    false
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
