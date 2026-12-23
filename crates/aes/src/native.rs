use crate::{BATCH_BYTES, KEY_BYTES, MAX_ROUND_KEYS};
use core::arch::x86_64::*;

pub(crate) struct Schedule {
    keys: [__m128i; MAX_ROUND_KEYS],
    rounds: usize,
}

#[inline(always)]
fn load(bytes: &[u8; 16]) -> __m128i {
    unsafe { _mm_loadu_si128(bytes.as_ptr() as *const __m128i) }
}

#[inline(always)]
fn store(value: __m128i, bytes: &mut [u8; 16]) {
    unsafe { _mm_storeu_si128(bytes.as_mut_ptr() as *mut __m128i, value) }
}

#[inline(always)]
fn encrypt<const N: usize>(schedule: &Schedule, blocks: &mut [__m128i; N]) {
    let keys = &schedule.keys[..schedule.rounds + 1];
    let last = keys.len() - 1;
    unsafe {
        for block in blocks.iter_mut() {
            *block = _mm_xor_si128(*block, keys[0]);
        }
        for key in &keys[1..last] {
            for block in blocks.iter_mut() {
                *block = _mm_aesenc_si128(*block, *key);
            }
        }
        for block in blocks.iter_mut() {
            *block = _mm_aesenclast_si128(*block, keys[last]);
        }
    }
}

pub(crate) fn encrypt_batch(schedule: &Schedule, bytes: &mut [u8; BATCH_BYTES]) {
    let (chunks, _) = bytes.as_chunks_mut::<16>();
    let mut blocks = [load(&chunks[0]), load(&chunks[1]), load(&chunks[2]), load(&chunks[3])];
    encrypt(schedule, &mut blocks);
    for (block, chunk) in blocks.iter().zip(chunks) {
        store(*block, chunk);
    }
}

pub(crate) fn encrypt_one(schedule: &Schedule, block: &mut [u8; 16]) {
    let mut blocks = [load(block)];
    encrypt(schedule, &mut blocks);
    store(blocks[0], block);
}

pub(crate) fn substitute_word(word: [u8; 4]) -> [u8; 4] {
    unsafe {
        let columns = _mm_set1_epi32(i32::from_ne_bytes(word));
        _mm_cvtsi128_si32(_mm_aesenclast_si128(columns, _mm_setzero_si128())).to_ne_bytes()
    }
}

pub(crate) fn schedule_of(expanded: &[u8; KEY_BYTES], rounds: usize) -> Schedule {
    let (keys, _) = expanded.as_chunks::<16>();
    Schedule { keys: std::array::from_fn(|round| load(&keys[round])), rounds }
}

fn several<const N: usize>(schedule: &Schedule, counter: &mut u128, chunks: &mut [[u8; 16]]) {
    for chunk in chunks.chunks_exact_mut(N) {
        let mut blocks: [__m128i; N] = std::array::from_fn(|lane| load(&counter.wrapping_add(lane as u128).to_be_bytes()));
        encrypt(schedule, &mut blocks);
        for (block, bytes) in blocks.iter().zip(chunk) {
            let mixed = unsafe { _mm_xor_si128(*block, load(bytes)) };
            store(mixed, bytes);
        }
        *counter = counter.wrapping_add(N as u128);
    }
}

#[cfg(all(target_feature = "vaes", target_feature = "avx512f", target_feature = "avx512bw"))]
mod wide {
    use super::Schedule;
    use core::arch::x86_64::*;

    const LANES: usize = 4;
    const BYTES: usize = 64 * LANES;

    #[inline(always)]
    fn counters(from: u128) -> [__m512i; LANES] {
        unsafe {
            let base = _mm512_broadcast_i32x4(_mm_set_epi64x((from >> 64) as i64, from as i64));
            let reverse = _mm512_broadcast_i32x4(_mm_set_epi64x(0x0001020304050607, 0x08090a0b0c0d0e0f));
            std::array::from_fn(|lane| {
                let at = 4 * lane as i64;
                _mm512_shuffle_epi8(_mm512_add_epi64(base, _mm512_set_epi64(0, at + 3, 0, at + 2, 0, at + 1, 0, at)), reverse)
            })
        }
    }

    pub(super) fn run(schedule: &Schedule, counter: &mut u128, data: &mut [u8]) -> usize {
        let whole = data.len() / BYTES;
        if whole == 0 || (*counter as u64).checked_add((data.len() / 16) as u64).is_none() {
            return 0;
        }
        let last = schedule.rounds;
        unsafe {
            let keys: [__m512i; crate::MAX_ROUND_KEYS] = std::array::from_fn(|round| _mm512_broadcast_i32x4(schedule.keys[round]));
            for chunk in data.as_chunks_mut::<BYTES>().0 {
                let mut lanes = counters(*counter);
                for lane in lanes.iter_mut() {
                    *lane = _mm512_xor_si512(*lane, keys[0]);
                }
                for key in &keys[1..last] {
                    for lane in lanes.iter_mut() {
                        *lane = _mm512_aesenc_epi128(*lane, *key);
                    }
                }
                for (lane, bytes) in lanes.iter().zip(chunk.as_chunks_mut::<64>().0) {
                    let text = _mm512_loadu_si512(bytes.as_ptr() as *const __m512i);
                    let mixed = _mm512_aesenclast_epi128(*lane, _mm512_xor_si512(keys[last], text));
                    _mm512_storeu_si512(bytes.as_mut_ptr() as *mut __m512i, mixed);
                }
                *counter += (BYTES / 16) as u128;
            }
        }
        whole * BYTES
    }
}

pub(crate) fn stream(schedule: &Schedule, counter: &mut [u8; 16], data: &mut [u8]) -> usize {
    let mut next = u128::from_be_bytes(*counter);
    #[cfg(all(target_feature = "vaes", target_feature = "avx512f", target_feature = "avx512bw"))]
    let done = wide::run(schedule, &mut next, data);
    #[cfg(not(all(target_feature = "vaes", target_feature = "avx512f", target_feature = "avx512bw")))]
    let done = 0;
    let (chunks, _) = data[done..].as_chunks_mut::<16>();
    let eights = chunks.len() & !7;
    several::<8>(schedule, &mut next, &mut chunks[..eights]);
    several::<1>(schedule, &mut next, &mut chunks[eights..]);
    *counter = next.to_be_bytes();
    done + 16 * chunks.len()
}
