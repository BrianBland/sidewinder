const LIMB_MASK: u64 = 0x3ffffff;

pub struct Poly1305 {
    r: [u64; 5],
    h: [u64; 5],
    pad: u128,
    buffer: [u8; 16],
    buffered: usize,
}

fn low_word(bytes: &[u8; 16]) -> u64 {
    u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])
}

fn high_word(bytes: &[u8; 16]) -> u64 {
    u64::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]])
}

fn absorb(r: &[u64; 5], h: &mut [u64; 5], block: &[u8; 16], high_bit: u64) {
    let low = low_word(block);
    let high = high_word(block);
    let h0 = h[0] + (low & LIMB_MASK);
    let h1 = h[1] + ((low >> 26) & LIMB_MASK);
    let h2 = h[2] + ((low >> 52) | ((high & 0x3fff) << 12));
    let h3 = h[3] + ((high >> 14) & LIMB_MASK);
    let h4 = h[4] + ((high >> 40) | (high_bit << 24));
    let r0 = r[0];
    let r1 = r[1];
    let r2 = r[2];
    let r3 = r[3];
    let r4 = r[4];
    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;
    let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
    let e1 = d1 + (d0 >> 26);
    let e2 = d2 + (e1 >> 26);
    let e3 = d3 + (e2 >> 26);
    let e4 = d4 + (e3 >> 26);
    let f0 = (d0 & LIMB_MASK) + (e4 >> 26) * 5;
    h[0] = f0 & LIMB_MASK;
    h[1] = (e1 & LIMB_MASK) + (f0 >> 26);
    h[2] = e2 & LIMB_MASK;
    h[3] = e3 & LIMB_MASK;
    h[4] = e4 & LIMB_MASK;
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Poly1305 {
        let mut r_bytes = [0u8; 16];
        let mut pad_bytes = [0u8; 16];
        for index in 0..16 {
            r_bytes[index] = key[index];
            pad_bytes[index] = key[16 + index];
        }
        let low = low_word(&r_bytes);
        let high = high_word(&r_bytes);
        Poly1305 {
            r: [
                low & 0x3ffffff,
                (low >> 26) & 0x3ffff03,
                ((low >> 52) | ((high & 0x3fff) << 12)) & 0x3ffc0ff,
                (high >> 14) & 0x3f03fff,
                (high >> 40) & 0x00fffff,
            ],
            h: [0u64; 5],
            pad: u128::from_le_bytes(pad_bytes),
            buffer: [0u8; 16],
            buffered: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        let length = data.len();
        let mut at = 0;
        if self.buffered > 0 {
            while self.buffered < 16 && at < length {
                self.buffer[self.buffered] = data[at];
                self.buffered += 1;
                at += 1;
            }
            if self.buffered < 16 {
                return;
            }
            let block = self.buffer;
            absorb(&self.r, &mut self.h, &block, 1);
            self.buffered = 0;
        }
        while at + 16 <= length {
            let mut block = [0u8; 16];
            for index in 0..16 {
                block[index] = data[at + index];
            }
            absorb(&self.r, &mut self.h, &block, 1);
            at += 16;
        }
        while at < length {
            self.buffer[self.buffered] = data[at];
            self.buffered += 1;
            at += 1;
        }
    }

    pub fn finish(mut self) -> [u8; 16] {
        if self.buffered > 0 {
            let mut block = [0u8; 16];
            for index in 0..self.buffered {
                block[index] = self.buffer[index];
            }
            block[self.buffered] = 1;
            absorb(&self.r, &mut self.h, &block, 0);
        }
        let a1 = self.h[1];
        let a2 = self.h[2] + (a1 >> 26);
        let a3 = self.h[3] + (a2 >> 26);
        let a4 = self.h[4] + (a3 >> 26);
        let b0 = self.h[0] + (a4 >> 26) * 5;
        let h0 = b0 & LIMB_MASK;
        let h1 = (a1 & LIMB_MASK) + (b0 >> 26);
        let h2 = a2 & LIMB_MASK;
        let h3 = a3 & LIMB_MASK;
        let h4 = a4 & LIMB_MASK;
        let c0 = h0 + 5;
        let c1 = h1 + (c0 >> 26);
        let c2 = h2 + (c1 >> 26);
        let c3 = h3 + (c2 >> 26);
        let c4 = (h4 + (c3 >> 26)).wrapping_sub(1 << 26);
        let take_reduced = (c4 >> 63).wrapping_sub(1);
        let keep = !take_reduced;
        let g0 = (h0 & keep) | (c0 & LIMB_MASK & take_reduced);
        let g1 = (h1 & keep) | (c1 & LIMB_MASK & take_reduced);
        let g2 = (h2 & keep) | (c2 & LIMB_MASK & take_reduced);
        let g3 = (h3 & keep) | (c3 & LIMB_MASK & take_reduced);
        let g4 = (h4 & keep) | (c4 & LIMB_MASK & take_reduced);
        let value = (g0 as u128)
            .wrapping_add((g1 as u128) << 26)
            .wrapping_add((g2 as u128) << 52)
            .wrapping_add((g3 as u128) << 78)
            .wrapping_add(((g4 & 0xffffff) as u128) << 104);
        value.wrapping_add(self.pad).to_le_bytes()
    }
}

pub fn poly1305(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.update(message);
    mac.finish()
}
