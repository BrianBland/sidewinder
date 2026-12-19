const HOLES_0: u64 = 0x1111_1111_1111_1111;
const HOLES_1: u64 = 0x2222_2222_2222_2222;
const HOLES_2: u64 = 0x4444_4444_4444_4444;
const HOLES_3: u64 = 0x8888_8888_8888_8888;

fn carryless_low(x: u64, y: u64) -> u64 {
    let x0 = x & HOLES_0;
    let x1 = x & HOLES_1;
    let x2 = x & HOLES_2;
    let x3 = x & HOLES_3;
    let y0 = y & HOLES_0;
    let y1 = y & HOLES_1;
    let y2 = y & HOLES_2;
    let y3 = y & HOLES_3;
    let z0 = x0.wrapping_mul(y0) ^ x1.wrapping_mul(y3) ^ x2.wrapping_mul(y2) ^ x3.wrapping_mul(y1);
    let z1 = x0.wrapping_mul(y1) ^ x1.wrapping_mul(y0) ^ x2.wrapping_mul(y3) ^ x3.wrapping_mul(y2);
    let z2 = x0.wrapping_mul(y2) ^ x1.wrapping_mul(y1) ^ x2.wrapping_mul(y0) ^ x3.wrapping_mul(y3);
    let z3 = x0.wrapping_mul(y3) ^ x1.wrapping_mul(y2) ^ x2.wrapping_mul(y1) ^ x3.wrapping_mul(y0);
    (z0 & HOLES_0) | (z1 & HOLES_1) | (z2 & HOLES_2) | (z3 & HOLES_3)
}

fn load_be64(data: &[u8], at: usize) -> u64 {
    let mut word = [0u8; 8];
    let mut index: usize = 0;
    while index < 8 {
        word[index] = data[at + index];
        index += 1;
    }
    u64::from_be_bytes(word)
}

pub struct GhashKey {
    low: u64,
    high: u64,
    low_reversed: u64,
    high_reversed: u64,
    folded: u64,
    folded_reversed: u64,
}

impl GhashKey {
    pub fn new(hash_subkey: &[u8; 16]) -> GhashKey {
        let high = load_be64(hash_subkey.as_slice(), 0);
        let low = load_be64(hash_subkey.as_slice(), 8);
        let low_reversed = low.reverse_bits();
        let high_reversed = high.reverse_bits();
        GhashKey {
            low: low,
            high: high,
            low_reversed: low_reversed,
            high_reversed: high_reversed,
            folded: low ^ high,
            folded_reversed: low_reversed ^ high_reversed,
        }
    }
}

pub struct Ghash {
    low: u64,
    high: u64,
}

impl Ghash {
    pub fn new() -> Ghash {
        Ghash { low: 0, high: 0 }
    }

    fn absorb(&mut self, key: &GhashKey, block_high: u64, block_low: u64) {
        let y1 = self.high ^ block_high;
        let y0 = self.low ^ block_low;
        let y0r = y0.reverse_bits();
        let y1r = y1.reverse_bits();
        let y2 = y0 ^ y1;
        let y2r = y0r ^ y1r;

        let z0 = carryless_low(y0, key.low);
        let z1 = carryless_low(y1, key.high);
        let mut z2 = carryless_low(y2, key.folded);
        let mut z0h = carryless_low(y0r, key.low_reversed);
        let mut z1h = carryless_low(y1r, key.high_reversed);
        let mut z2h = carryless_low(y2r, key.folded_reversed);
        z2 ^= z0 ^ z1;
        z2h ^= z0h ^ z1h;
        z0h = z0h.reverse_bits() >> 1;
        z1h = z1h.reverse_bits() >> 1;
        z2h = z2h.reverse_bits() >> 1;

        let mut v0 = z0;
        let mut v1 = z0h ^ z2;
        let mut v2 = z1 ^ z2h;
        let mut v3 = z1h;

        v3 = (v3 << 1) | (v2 >> 63);
        v2 = (v2 << 1) | (v1 >> 63);
        v1 = (v1 << 1) | (v0 >> 63);
        v0 = v0 << 1;

        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);

        self.low = v2;
        self.high = v3;
    }

    pub fn update_padded(&mut self, key: &GhashKey, data: &[u8]) {
        let total = data.len();
        let mut at: usize = 0;
        while at + 16 <= total {
            self.absorb(key, load_be64(data, at), load_be64(data, at + 8));
            at += 16;
        }
        if at < total {
            let mut block = [0u8; 16];
            let mut index: usize = 0;
            while at + index < total {
                block[index] = data[at + index];
                index += 1;
            }
            self.absorb(key, load_be64(block.as_slice(), 0), load_be64(block.as_slice(), 8));
        }
    }

    pub fn finish(mut self, key: &GhashKey, aad_bytes: u64, data_bytes: u64) -> [u8; 16] {
        self.absorb(key, aad_bytes << 3, data_bytes << 3);
        let high = self.high.to_be_bytes();
        let low = self.low.to_be_bytes();
        let mut out = [0u8; 16];
        let mut index: usize = 0;
        while index < 8 {
            out[index] = high[index];
            out[8 + index] = low[index];
            index += 1;
        }
        out
    }
}
