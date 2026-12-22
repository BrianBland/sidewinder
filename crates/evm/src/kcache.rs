use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering, fence};

const SETS: usize = 1 << 16;
const WORDS: usize = 16;
const LEN_AT: usize = 13;

static TABLE: OnceLock<Box<[AtomicU64]>> = OnceLock::new();

fn table() -> &'static [AtomicU64] {
    TABLE.get_or_init(|| (0..SETS * WORDS).map(|_| AtomicU64::new(0)).collect())
}

fn word_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3], bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]])
}

pub fn keccak_cached(input: &[u8]) -> [u8; 32] {
    let len = input.len();
    if cfg!(no_keccak_memo) || (len != 32 && len != 64) {
        return keccak::keccak256(input);
    }
    let mut words = [0u64; 8];
    let mut index = 0usize;
    while index < len / 8 {
        words[index] = word_at(input, index * 8);
        index += 1;
    }
    let mixed = (words[0] ^ words[3].rotate_left(17) ^ words[4].rotate_left(29) ^ words[7].rotate_left(41) ^ len as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let base = (mixed >> 48) as usize * WORDS;
    let cells = table();
    let seq = cells[base].load(Ordering::Acquire);
    if seq != 0 && seq & 1 == 0 && cells[base + LEN_AT].load(Ordering::Relaxed) == len as u64 {
        let mut same = true;
        index = 0;
        while index < 8 {
            if cells[base + 1 + index].load(Ordering::Relaxed) != words[index] {
                same = false;
                break;
            }
            index += 1;
        }
        if same {
            let mut out = [0u8; 32];
            index = 0;
            while index < 4 {
                out[index * 8..index * 8 + 8].copy_from_slice(&cells[base + 9 + index].load(Ordering::Relaxed).to_le_bytes());
                index += 1;
            }
            fence(Ordering::Acquire);
            if cells[base].load(Ordering::Relaxed) == seq {
                return out;
            }
        }
    }
    let out = keccak::keccak256(input);
    if seq & 1 == 0 && cells[base].compare_exchange(seq, seq + 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        fence(Ordering::Release);
        index = 0;
        while index < 8 {
            cells[base + 1 + index].store(words[index], Ordering::Relaxed);
            index += 1;
        }
        index = 0;
        while index < 4 {
            cells[base + 9 + index].store(word_at(&out, index * 8), Ordering::Relaxed);
            index += 1;
        }
        cells[base + LEN_AT].store(len as u64, Ordering::Relaxed);
        cells[base].store(seq + 2, Ordering::Release);
    }
    out
}
