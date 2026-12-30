use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering, fence};

use u256::U256;

const SETS: usize = 1 << 16;

#[repr(align(128))]
struct Entry {
    turn: AtomicU64,
    len: AtomicU64,
    input: [AtomicU64; 8],
    digest: [AtomicU64; 4],
}

static TABLE: OnceLock<Box<[Entry]>> = OnceLock::new();

#[cold]
fn fresh() -> Box<[Entry]> {
    let mut entries = Vec::with_capacity(SETS);
    for _ in 0..SETS {
        entries.push(Entry {
            turn: AtomicU64::new(0),
            len: AtomicU64::new(0),
            input: [const { AtomicU64::new(0) }; 8],
            digest: [const { AtomicU64::new(0) }; 4],
        });
    }
    entries.into_boxed_slice()
}

#[inline(always)]
fn place(words: &[u64; 8]) -> usize {
    let numbers = words[3].swap_bytes().wrapping_add(words[7].swap_bytes().wrapping_mul(0xd6e8_feb8_6659_fd93));
    let others = words[2] ^ words[0].rotate_left(17) ^ words[4].rotate_left(29) ^ words[1].rotate_left(41);
    ((numbers ^ others.wrapping_mul(0xa24b_aed4_963e_e407)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 48) as usize
}

#[inline(always)]
fn look(entry: &Entry, words: &[u64; 8], len: u64) -> Option<U256> {
    let turn = entry.turn.load(Ordering::Acquire);
    if turn & 1 != 0 || entry.len.load(Ordering::Relaxed) != len {
        return None;
    }
    for (limb, word) in entry.input.iter().zip(words) {
        if limb.load(Ordering::Relaxed) != *word {
            return None;
        }
    }
    let [low, second, third, high] = &entry.digest;
    let out = U256([low.load(Ordering::Relaxed), second.load(Ordering::Relaxed), third.load(Ordering::Relaxed), high.load(Ordering::Relaxed)]);
    fence(Ordering::Acquire);
    if entry.turn.load(Ordering::Relaxed) == turn { Some(out) } else { None }
}

#[cold]
fn keep(near: &Entry, far: &Entry, words: &[u64; 8], len: u64, input: &[u8]) -> U256 {
    if let Some(digest) = look(far, words, len) {
        return digest;
    }
    let out = U256::from_be_bytes(&keccak::keccak256(input));
    let entry = if near.turn.load(Ordering::Relaxed) <= far.turn.load(Ordering::Relaxed) { near } else { far };
    let turn = entry.turn.load(Ordering::Relaxed);
    if turn & 1 == 0 && entry.turn.compare_exchange(turn, turn.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed).is_ok() {
        fence(Ordering::Release);
        for (limb, word) in entry.input.iter().zip(words) {
            limb.store(*word, Ordering::Relaxed);
        }
        for (limb, word) in entry.digest.iter().zip(out.0) {
            limb.store(word, Ordering::Relaxed);
        }
        entry.len.store(len, Ordering::Relaxed);
        entry.turn.store(turn.wrapping_add(2), Ordering::Release);
    }
    out
}

#[cfg(feature = "rattle")]
fn words_of<const N: usize>(input: &[u8; N]) -> [u64; 8] {
    let mut words = [0u64; 8];
    for (word, bytes) in words.iter_mut().zip(input.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    words
}

#[cfg(not(feature = "rattle"))]
#[inline(always)]
fn words_of<const N: usize>(input: &[u8; N]) -> [u64; 8] {
    let mut words = [0u64; 8];
    for (word, bytes) in words.iter_mut().zip(input.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(unsafe { bytes.as_ptr().cast::<[u8; 8]>().read_volatile() });
    }
    words
}

#[cold]
#[inline(never)]
fn uncached(input: &[u8]) -> U256 {
    U256::from_be_bytes(&keccak::keccak256(input))
}

#[inline(always)]
fn remembered<const N: usize>(input: &[u8; N]) -> U256 {
    let words = words_of(input);
    let table = TABLE.get_or_init(fresh);
    let at = place(&words) & (SETS - 1);
    let Some(near) = table.get(at) else {
        return uncached(input);
    };
    match look(near, &words, N as u64) {
        Some(digest) => digest,
        None => match table.get(at ^ 1) {
            Some(far) => keep(near, far, &words, N as u64, input),
            None => uncached(input),
        },
    }
}

#[inline]
pub fn keccak_cached(input: &[u8]) -> U256 {
    if cfg!(not(no_keccak_memo)) {
        if input.len() == 64 {
            if let Some(pair) = input.first_chunk::<64>() {
                return remembered(pair);
            }
        }
        if input.len() == 32 {
            if let Some(word) = input.first_chunk::<32>() {
                return remembered(word);
            }
        }
    }
    U256::from_be_bytes(&keccak::keccak256(input))
}
