fn word_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

fn initial_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut state = [0u32; 16];
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    for index in 0..8 {
        state[4 + index] = u32::from_le_bytes([
            key[4 * index],
            key[4 * index + 1],
            key[4 * index + 2],
            key[4 * index + 3],
        ]);
    }
    state[12] = counter;
    for index in 0..3 {
        state[13 + index] = u32::from_le_bytes([
            nonce[4 * index],
            nonce[4 * index + 1],
            nonce[4 * index + 2],
            nonce[4 * index + 3],
        ]);
    }
    state
}

fn permuted_sum(initial: &[u32; 16]) -> [u32; 16] {
    let mut state = *initial;
    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);
        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }
    for index in 0..16 {
        state[index] = state[index].wrapping_add(initial[index]);
    }
    state
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12], out: &mut [u8; 64]) {
    let words = permuted_sum(&initial_state(key, counter, nonce));
    for index in 0..16 {
        let encoded = words[index].to_le_bytes();
        out[4 * index] = encoded[0];
        out[4 * index + 1] = encoded[1];
        out[4 * index + 2] = encoded[2];
        out[4 * index + 3] = encoded[3];
    }
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut initial = initial_state(key, counter, nonce);
    let length = data.len();
    let mut at = 0;
    while at + 64 <= length {
        let words = permuted_sum(&initial);
        for index in 0..16 {
            let mixed = (word_at(data, at + 4 * index) ^ words[index]).to_le_bytes();
            data[at + 4 * index] = mixed[0];
            data[at + 4 * index + 1] = mixed[1];
            data[at + 4 * index + 2] = mixed[2];
            data[at + 4 * index + 3] = mixed[3];
        }
        initial[12] = initial[12].wrapping_add(1);
        at += 64;
    }
    if at < length {
        let words = permuted_sum(&initial);
        let mut offset = 0;
        while at + offset < length {
            let encoded = words[offset / 4].to_le_bytes();
            data[at + offset] ^= encoded[offset % 4];
            offset += 1;
        }
    }
}
