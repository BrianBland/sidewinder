use crate::vectors::CASES;
use crate::vectors::PERMUTED_TWICE_ZERO_STATE;
use crate::vectors::PERMUTED_ZERO_STATE;
use crate::Keccak256;
use crate::keccak256;
use crate::keccak256_20;
use crate::keccak256_32;
use crate::keccak256_64;
use crate::keccak256_batch;
use crate::keccak256_many;
use crate::keccak_f1600;

const LARGEST: usize = 4096;
const SPLIT_LENGTHS: [usize; 14] = [0, 1, 7, 8, 9, 64, 135, 136, 137, 200, 271, 272, 273, 300];
const CHUNK_SIZES: [usize; 10] = [1, 3, 7, 8, 9, 17, 135, 136, 137, 200];
const BATCH_LENGTHS: [usize; 8] = [0, 1, 32, 135, 136, 137, 272, 300];

fn fill(buffer: &mut [u8], length: usize) {
    let mut state = ((length as u64) + 1).wrapping_mul(0x9E3779B97F4A7C15);
    let mut index = 0;
    while index < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        buffer[index] = (state >> 32) as u8;
        index += 1;
    }
}

fn same(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut index = 0;
    while index < 32 {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn expected(length: usize) -> [u8; 32] {
    let mut index = 0;
    while index < CASES.len() {
        if CASES[index].0 == length {
            return CASES[index].1;
        }
        index += 1;
    }
    panic!("no vector for this length");
}

#[test]
fn permutation_matches_reference() {
    let mut state = [0u64; 25];
    keccak_f1600(&mut state);
    let mut lane = 0;
    while lane < 25 {
        assert!(state[lane] == PERMUTED_ZERO_STATE[lane]);
        lane += 1;
    }
    keccak_f1600(&mut state);
    lane = 0;
    while lane < 25 {
        assert!(state[lane] == PERMUTED_TWICE_ZERO_STATE[lane]);
        lane += 1;
    }
}

#[test]
fn one_shot_matches_oracle() {
    let mut buffer = [0u8; LARGEST];
    let mut case = 0;
    while case < CASES.len() {
        let length = CASES[case].0;
        fill(&mut buffer, length);
        let digest = keccak256(&buffer[0..length]);
        assert!(same(&digest, &CASES[case].1));
        case += 1;
    }
}

#[test]
fn incremental_matches_oracle_at_every_split() {
    let mut buffer = [0u8; LARGEST];
    let mut chosen = 0;
    while chosen < SPLIT_LENGTHS.len() {
        let length = SPLIT_LENGTHS[chosen];
        let digest = expected(length);
        fill(&mut buffer, length);
        let mut split = 0;
        while split <= length {
            let mut hasher = Keccak256::new();
            hasher.update(&buffer[0..split]);
            hasher.update(&buffer[split..length]);
            assert!(same(&hasher.finalize(), &digest));
            split += 1;
        }
        chosen += 1;
    }
}

#[test]
fn incremental_matches_oracle_at_every_pair_of_splits() {
    let mut buffer = [0u8; LARGEST];
    let length = 273;
    let digest = expected(length);
    fill(&mut buffer, length);
    let mut first = 0;
    while first <= length {
        let mut second = first;
        while second <= length {
            let mut hasher = Keccak256::new();
            hasher.update(&buffer[0..first]);
            hasher.update(&buffer[first..second]);
            hasher.update(&buffer[second..length]);
            assert!(same(&hasher.finalize(), &digest));
            second += 1;
        }
        first += 1;
    }
}

#[test]
fn incremental_matches_oracle_in_chunks() {
    let mut buffer = [0u8; LARGEST];
    let mut case = 0;
    while case < CASES.len() {
        let length = CASES[case].0;
        fill(&mut buffer, length);
        let mut chosen = 0;
        while chosen < CHUNK_SIZES.len() {
            let chunk = CHUNK_SIZES[chosen];
            let mut hasher = Keccak256::new();
            let mut at = 0;
            while at < length {
                let mut end = at + chunk;
                if end > length {
                    end = length;
                }
                hasher.update(&buffer[at..end]);
                at = end;
            }
            assert!(same(&hasher.finalize(), &CASES[case].1));
            chosen += 1;
        }
        case += 1;
    }
}

#[test]
fn batch_matches_oracle() {
    let mut buffers = [[0u8; 300]; 8];
    let mut index = 0;
    while index < 8 {
        fill(&mut buffers[index], BATCH_LENGTHS[index]);
        index += 1;
    }
    let inputs: [&[u8]; 8] = [
        &buffers[0][0..BATCH_LENGTHS[0]],
        &buffers[1][0..BATCH_LENGTHS[1]],
        &buffers[2][0..BATCH_LENGTHS[2]],
        &buffers[3][0..BATCH_LENGTHS[3]],
        &buffers[4][0..BATCH_LENGTHS[4]],
        &buffers[5][0..BATCH_LENGTHS[5]],
        &buffers[6][0..BATCH_LENGTHS[6]],
        &buffers[7][0..BATCH_LENGTHS[7]],
    ];
    let mut digests = [[0u8; 32]; 8];
    keccak256_batch(&inputs, &mut digests);
    index = 0;
    while index < 8 {
        assert!(same(&digests[index], &expected(BATCH_LENGTHS[index])));
        index += 1;
    }
}

#[test]
fn batch_leaves_spare_outputs_untouched() {
    let mut buffer = [0u8; 300];
    fill(&mut buffer, 137);
    let inputs: [&[u8]; 1] = [&buffer[0..137]];
    let mut digests = [[0x5au8; 32]; 2];
    keccak256_batch(&inputs, &mut digests);
    assert!(same(&digests[0], &expected(137)));
    assert!(same(&digests[1], &[0x5au8; 32]));
}

#[test]
fn specialized_lengths_match_oracle() {
    let mut buffer = [0u8; LARGEST];
    let mut short = [0u8; 20];
    fill(&mut buffer, 20);
    let mut index = 0;
    while index < 20 {
        short[index] = buffer[index];
        index += 1;
    }
    assert!(same(&keccak256_20(&short), &expected(20)));
    let mut word = [0u8; 32];
    fill(&mut buffer, 32);
    index = 0;
    while index < 32 {
        word[index] = buffer[index];
        index += 1;
    }
    assert!(same(&keccak256_32(&word), &expected(32)));
    let mut pair = [0u8; 64];
    fill(&mut buffer, 64);
    index = 0;
    while index < 64 {
        pair[index] = buffer[index];
        index += 1;
    }
    assert!(same(&keccak256_64(&pair), &expected(64)));
}

#[test]
fn specialized_lengths_match_one_shot_on_other_contents() {
    let mut buffer = [0u8; LARGEST];
    let mut seed = 65;
    while seed <= 300 {
        fill(&mut buffer, seed);
        let mut short = [0u8; 20];
        let mut word = [0u8; 32];
        let mut pair = [0u8; 64];
        let mut index = 0;
        while index < 64 {
            if index < 20 {
                short[index] = buffer[index];
            }
            if index < 32 {
                word[index] = buffer[index];
            }
            pair[index] = buffer[index];
            index += 1;
        }
        assert!(same(&keccak256_20(&short), &keccak256(&buffer[0..20])));
        assert!(same(&keccak256_32(&word), &keccak256(&buffer[0..32])));
        assert!(same(&keccak256_64(&pair), &keccak256(&buffer[0..64])));
        seed += 1;
    }
}

#[test]
fn many_matches_scalar_on_ragged_lengths() {
    let mut buffer = [0u8; 1100];
    let mut i = 0;
    while i < buffer.len() {
        buffer[i] = ((i * 131 + 7) ^ (i >> 3)) as u8;
        i += 1;
    }
    let mut lengths = [0usize; 1110];
    let mut n = 0;
    while n < 1100 {
        lengths[n] = n;
        n += 1;
    }
    let edges = [135usize, 136, 137, 271, 272, 273, 0, 1099, 544, 408];
    let mut e = 0;
    while e < edges.len() {
        lengths[1100 + e] = edges[e];
        e += 1;
    }
    let mut stride = 1;
    while stride <= 7 {
        let mut start = 0;
        while start < lengths.len() {
            let mut inputs: [&[u8]; 9] = [&[]; 9];
            let mut count = 0;
            while count < 9 && start + count < lengths.len() {
                let len = lengths[(start + count * stride * 97) % lengths.len()];
                let offset = (start + count) % 3;
                let end = if offset + len > buffer.len() { buffer.len() } else { offset + len };
                inputs[count] = &buffer[end - len..end];
                count += 1;
            }
            let mut take = 0;
            while take <= count {
                let mut out = [[0u8; 32]; 9];
                keccak256_many(&inputs[0..take], &mut out[0..take]);
                let mut k = 0;
                while k < take {
                    assert!(same(&out[k], &keccak256(inputs[k])));
                    k += 1;
                }
                take += if take < 5 { 1 } else { 4 };
            }
            start += 9;
        }
        stride += 2;
    }
}

#[test]
fn padded_messages_hash_like_plain_ones() {
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let mut length = 0;
    while length < 600 {
        let mut message = vec![0xeeu8; (length / crate::RATE + 1) * crate::RATE + 7];
        fill(&mut message, length);
        messages.push(message);
        length += 1;
    }
    let mut order: Vec<usize> = (0..messages.len()).collect();
    order.sort_by_key(|length| length * 7919 % 601);
    let ends: Vec<usize> = messages.iter_mut().enumerate().map(|(length, message)| crate::pad(message, length)).collect();
    let inputs: Vec<&[u8]> = order.iter().map(|length| &messages[*length][0..ends[*length]]).collect();
    let mut out = vec![[0u8; 32]; inputs.len()];
    crate::keccak256_many_padded(&inputs, &mut out);
    for (length, digest) in order.iter().zip(out.iter()) {
        assert!(same(digest, &crate::keccak256(&messages[*length][0..*length])), "{} bytes", length);
    }
}

#[test]
fn many_keeps_input_order_across_sorted_chunks() {
    let mut buffer = [0u8; 2000];
    let mut i = 0;
    while i < buffer.len() {
        buffer[i] = ((i * 197 + 3) ^ (i >> 4)) as u8;
        i += 1;
    }
    let mut inputs: [&[u8]; 150] = [&[]; 150];
    let mut n = 0;
    while n < 150 {
        let len = (n * 389 + 11) % 700;
        inputs[n] = &buffer[n..n + len];
        n += 1;
    }
    let mut out = [[0u8; 32]; 150];
    keccak256_many(&inputs, &mut out);
    let mut batch = [[0u8; 32]; 150];
    keccak256_batch(&inputs, &mut batch);
    let mut k = 0;
    while k < 150 {
        assert!(same(&out[k], &keccak256(inputs[k])));
        assert!(same(&batch[k], &out[k]));
        k += 1;
    }
}

#[test]
fn every_length_hashes_alike_with_and_without_vectors() {
    let mut data = [0u8; 420];
    let mut index = 0;
    while index < data.len() {
        data[index] = (index as u8).wrapping_mul(37) ^ 0x5a;
        index += 1;
    }
    let mut length = 0;
    while length <= data.len() {
        let found = crate::keccak256(&data[0..length]);
        assert_eq!(found, crate::plain::keccak256(&data[0..length]));
        if let Ok(short) = <&[u8; 20]>::try_from(&data[0..length]) {
            assert_eq!(found, crate::keccak256_20(short));
        }
        if let Ok(word) = <&[u8; 32]>::try_from(&data[0..length]) {
            assert_eq!(found, crate::keccak256_32(word));
        }
        if let Ok(pair) = <&[u8; 64]>::try_from(&data[0..length]) {
            assert_eq!(found, crate::keccak256_64(pair));
        }
        length += 1;
    }
}

#[test]
fn the_permutation_is_the_same_with_and_without_vectors() {
    let mut buffer = [0u8; 200];
    let mut seed = 0;
    while seed < 200 {
        fill(&mut buffer, seed);
        let mut state = [0u64; 25];
        let mut lane = 0;
        while lane < 25 {
            state[lane] = crate::plain::load_lane(&buffer, lane * 8);
            lane += 1;
        }
        let mut other = state;
        keccak_f1600(&mut state);
        crate::permutation::keccak_f1600(&mut other);
        assert!(state == other);
        let words = [state[0], state[1], state[2], state[3]];
        assert!(same(&crate::single::keccak256_words(&words, state[4]), &crate::plain::keccak256_words(&words, state[4])));
        seed += 1;
    }
}
