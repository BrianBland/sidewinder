const KEYS: [u64; 4] = [0x9e37_79b9_7f4a_7c15, 0xc2b2_ae3d_27d4_eb4f, 0x1656_67b1_9e37_79f9, 0xd6e8_feb8_6659_fd93];

pub fn fold(left: u64, right: u64) -> u64 {
    let product = (left as u128).wrapping_mul(right as u128);
    (product as u64) ^ ((product >> 64) as u64)
}

pub fn get_u32(bytes: &[u8], at: usize) -> u32 {
    let field = &bytes[at..at + 4];
    u32::from_le_bytes([field[0], field[1], field[2], field[3]])
}

pub fn get_u64(bytes: &[u8], at: usize) -> u64 {
    let field = &bytes[at..at + 8];
    u64::from_le_bytes([field[0], field[1], field[2], field[3], field[4], field[5], field[6], field[7]])
}

pub fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(value.to_le_bytes().as_slice());
}

pub fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(value.to_le_bytes().as_slice());
}

pub fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(value.to_le_bytes().as_slice());
}

pub fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(value.to_le_bytes().as_slice());
}

fn stir(lanes: &mut [u64; 4], block: &[u8]) {
    let mut lane = 0;
    while lane < 4 {
        lanes[lane] = fold(lanes[lane] ^ get_u64(block, lane * 8), KEYS[lane]).wrapping_add(KEYS[3 - lane]);
        lane += 1;
    }
}

pub fn sum(seed: u64, bytes: &[u8]) -> u64 {
    let mut lanes = [seed ^ KEYS[1], seed ^ KEYS[2], seed ^ KEYS[3], seed ^ KEYS[0]];
    let mut at = 0;
    while bytes.len() - at >= 32 {
        stir(&mut lanes, &bytes[at..at + 32]);
        at += 32;
    }
    if at < bytes.len() {
        let mut last = [0u8; 32];
        last[..bytes.len() - at].copy_from_slice(&bytes[at..bytes.len()]);
        stir(&mut lanes, last.as_slice());
    }
    let left = fold(lanes[0] ^ KEYS[2], lanes[1] ^ KEYS[3]);
    let right = fold(lanes[2] ^ KEYS[0], lanes[3] ^ KEYS[1]);
    fold(left ^ bytes.len() as u64 ^ KEYS[0], right ^ KEYS[2])
}

pub fn tag_of(hash: &[u8; 32]) -> u64 {
    get_u64(hash.as_slice(), 0)
}

pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, at: 0 }
    }

    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.bytes.len() - self.at < len {
            return None;
        }
        let bytes: &'a [u8] = self.bytes;
        let taken = &bytes[self.at..self.at + len];
        self.at += len;
        Some(taken)
    }

    pub fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub fn u32(&mut self) -> Option<u32> {
        Some(get_u32(self.take(4)?, 0))
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some(get_u64(self.take(8)?, 0))
    }

    pub fn left(&self) -> usize {
        self.bytes.len() - self.at
    }
}

pub fn word32(bytes: &[u8]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word.copy_from_slice(&bytes[..32]);
    word
}

pub fn address(bytes: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes[..20]);
    out
}
