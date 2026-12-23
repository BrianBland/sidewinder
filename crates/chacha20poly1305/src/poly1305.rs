#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
use crate::ifma::absorb_whole;

pub(crate) const MASK_44: u64 = 0xfffffffffff;
pub(crate) const MASK_42: u64 = 0x3ffffffffff;

pub struct Poly1305 {
    r: [u64; 3],
    h: [u64; 3],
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

#[inline(always)]
pub(crate) fn absorb(r: &[u64; 3], h: &mut [u64; 3], low: u64, high: u64, high_bit: u64) {
    let h0 = h[0] + (low & MASK_44);
    let h1 = h[1] + (((low >> 44) | (high << 20)) & MASK_44);
    let h2 = h[2] + (((high >> 24) & MASK_42) | (high_bit << 40));
    let r0 = r[0];
    let r1 = r[1];
    let r2 = r[2];
    let s1 = r1 * 20;
    let s2 = r2 * 20;
    let d0 = wide(h0, r0) + wide(h1, s2) + wide(h2, s1);
    let d1 = wide(h0, r1) + wide(h1, r0) + wide(h2, s2) + (d0 >> 44);
    let d2 = wide(h0, r2) + wide(h1, r1) + wide(h2, r0) + (d1 >> 44);
    let f0 = ((d0 as u64) & MASK_44) + ((d2 >> 42) as u64) * 5;
    h[0] = f0 & MASK_44;
    h[1] = ((d1 as u64) & MASK_44) + (f0 >> 44);
    h[2] = (d2 as u64) & MASK_42;
}

#[cfg(not(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma")))]
fn absorb_whole(_r: &[u64; 3], _h: &mut [u64; 3], _data: &[u8]) -> usize {
    0
}

#[inline(always)]
fn wide(a: u64, b: u64) -> u128 {
    (a as u128) * (b as u128)
}

fn word_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        data[at],
        data[at + 1],
        data[at + 2],
        data[at + 3],
        data[at + 4],
        data[at + 5],
        data[at + 6],
        data[at + 7],
    ])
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
                low & 0xffc0fffffff,
                ((low >> 44) | (high << 20)) & 0xfffffc0ffff,
                (high >> 24) & 0x00ffffffc0f,
            ],
            h: [0u64; 3],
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
            absorb(&self.r, &mut self.h, low_word(&block), high_word(&block), 1);
            self.buffered = 0;
        }
        at += absorb_whole(&self.r, &mut self.h, &data[at..]);
        while at + 16 <= length {
            absorb(&self.r, &mut self.h, word_at(data, at), word_at(data, at + 8), 1);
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
            absorb(&self.r, &mut self.h, low_word(&block), high_word(&block), 0);
        }
        let a1 = self.h[1];
        let a2 = self.h[2] + (a1 >> 44);
        let b0 = self.h[0] + (a2 >> 42) * 5;
        let b1 = (a1 & MASK_44) + (b0 >> 44);
        let b2 = (a2 & MASK_42) + (b1 >> 44);
        let e0 = (b0 & MASK_44) + (b2 >> 42) * 5;
        let h0 = e0 & MASK_44;
        let e1 = (b1 & MASK_44) + (e0 >> 44);
        let h1 = e1 & MASK_44;
        let h2 = (b2 & MASK_42) + (e1 >> 44);
        let c0 = h0 + 5;
        let c1 = h1 + (c0 >> 44);
        let c2 = (h2 + (c1 >> 44)).wrapping_sub(1 << 42);
        let take_reduced = (c2 >> 63).wrapping_sub(1);
        let keep = !take_reduced;
        let g0 = (h0 & keep) | (c0 & MASK_44 & take_reduced);
        let g1 = (h1 & keep) | (c1 & MASK_44 & take_reduced);
        let g2 = (h2 & keep) | (c2 & MASK_42 & take_reduced);
        let value = (g0 as u128)
            .wrapping_add((g1 as u128) << 44)
            .wrapping_add((g2 as u128) << 88);
        value.wrapping_add(self.pad).to_le_bytes()
    }
}

pub fn poly1305(key: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.update(message);
    mac.finish()
}
