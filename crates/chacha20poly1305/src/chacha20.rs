fn word_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

#[inline(always)]
fn quarter_round(a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) {
    let a = a.wrapping_add(b);
    let d = (d ^ a).rotate_left(16);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_left(12);
    let a = a.wrapping_add(b);
    let d = (d ^ a).rotate_left(8);
    let c = c.wrapping_add(d);
    let b = (b ^ c).rotate_left(7);
    (a, b, c, d)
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
    let mut x0 = initial[0];
    let mut x1 = initial[1];
    let mut x2 = initial[2];
    let mut x3 = initial[3];
    let mut x4 = initial[4];
    let mut x5 = initial[5];
    let mut x6 = initial[6];
    let mut x7 = initial[7];
    let mut x8 = initial[8];
    let mut x9 = initial[9];
    let mut x10 = initial[10];
    let mut x11 = initial[11];
    let mut x12 = initial[12];
    let mut x13 = initial[13];
    let mut x14 = initial[14];
    let mut x15 = initial[15];
    for _ in 0..10 {
        let q = quarter_round(x0, x4, x8, x12);
        x0 = q.0;
        x4 = q.1;
        x8 = q.2;
        x12 = q.3;
        let q = quarter_round(x1, x5, x9, x13);
        x1 = q.0;
        x5 = q.1;
        x9 = q.2;
        x13 = q.3;
        let q = quarter_round(x2, x6, x10, x14);
        x2 = q.0;
        x6 = q.1;
        x10 = q.2;
        x14 = q.3;
        let q = quarter_round(x3, x7, x11, x15);
        x3 = q.0;
        x7 = q.1;
        x11 = q.2;
        x15 = q.3;
        let q = quarter_round(x0, x5, x10, x15);
        x0 = q.0;
        x5 = q.1;
        x10 = q.2;
        x15 = q.3;
        let q = quarter_round(x1, x6, x11, x12);
        x1 = q.0;
        x6 = q.1;
        x11 = q.2;
        x12 = q.3;
        let q = quarter_round(x2, x7, x8, x13);
        x2 = q.0;
        x7 = q.1;
        x8 = q.2;
        x13 = q.3;
        let q = quarter_round(x3, x4, x9, x14);
        x3 = q.0;
        x4 = q.1;
        x9 = q.2;
        x14 = q.3;
    }
    [
        x0.wrapping_add(initial[0]),
        x1.wrapping_add(initial[1]),
        x2.wrapping_add(initial[2]),
        x3.wrapping_add(initial[3]),
        x4.wrapping_add(initial[4]),
        x5.wrapping_add(initial[5]),
        x6.wrapping_add(initial[6]),
        x7.wrapping_add(initial[7]),
        x8.wrapping_add(initial[8]),
        x9.wrapping_add(initial[9]),
        x10.wrapping_add(initial[10]),
        x11.wrapping_add(initial[11]),
        x12.wrapping_add(initial[12]),
        x13.wrapping_add(initial[13]),
        x14.wrapping_add(initial[14]),
        x15.wrapping_add(initial[15]),
    ]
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
