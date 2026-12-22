use crate::ROUND_CONSTANTS;
use crate::state_to_bytes;

fn mix_words(state: &mut [u32; 8], block_words: &[u32; 16]) {
    let mut schedule = [0u32; 64];
    let mut index: usize = 0;
    while index < 16 {
        schedule[index] = block_words[index];
        index += 1;
    }
    while index < 64 {
        let early = schedule[index - 15];
        let late = schedule[index - 2];
        let small_sigma_0 = early.rotate_right(7) ^ early.rotate_right(18) ^ (early >> 3);
        let small_sigma_1 = late.rotate_right(17) ^ late.rotate_right(19) ^ (late >> 10);
        schedule[index] = schedule[index - 16]
            .wrapping_add(small_sigma_0)
            .wrapping_add(schedule[index - 7])
            .wrapping_add(small_sigma_1);
        index += 1;
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    let mut round: usize = 0;
    while round < 64 {
        let big_sigma_1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let choice = (e & f) ^ (!e & g);
        let first = h
            .wrapping_add(big_sigma_1)
            .wrapping_add(choice)
            .wrapping_add(ROUND_CONSTANTS[round])
            .wrapping_add(schedule[round]);
        let big_sigma_0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let second = big_sigma_0.wrapping_add(majority);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(first);
        d = c;
        c = b;
        b = a;
        a = first.wrapping_add(second);
        round += 1;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn absorb(state: &mut [u32; 8], data: &[u8]) -> usize {
    let mut position: usize = 0;
    while data.len() - position >= 64 {
        let mut block_words = [0u32; 16];
        let mut index: usize = 0;
        while index < 16 {
            let at = position + index * 4;
            block_words[index] = u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
            index += 1;
        }
        mix_words(state, &block_words);
        position += 64;
    }
    position
}

pub fn finish(state: &[u32; 8], data: &[u8], bits: u64) -> [u8; 32] {
    let mut state = *state;
    let whole = absorb(&mut state, data);
    let left = data.len() - whole;
    let mut block = [0u8; 64];
    block[..left].copy_from_slice(&data[whole..]);
    block[left] = 0x80;
    if left >= 56 {
        absorb(&mut state, &block);
        block = [0u8; 64];
    }
    block[56..].copy_from_slice(&bits.to_be_bytes());
    absorb(&mut state, &block);
    state_to_bytes(&state)
}
