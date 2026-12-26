use crate::{sha256_64, PAIR_LANES};

pub fn pairs(input: [&[u8; 64]; PAIR_LANES]) -> [[u8; 32]; PAIR_LANES] {
    let mut digests = [[0u8; 32]; PAIR_LANES];
    let mut lane: usize = 0;
    while lane < PAIR_LANES {
        digests[lane] = sha256_64(input[lane]);
        lane += 1;
    }
    digests
}
