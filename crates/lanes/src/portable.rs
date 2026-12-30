use crate::W;

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn from_words(words: [u64; 4]) -> W {
    unsafe { core::mem::transmute(words) }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn to_words(word: W) -> [u64; 4] {
    unsafe { core::mem::transmute(word) }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
pub fn from_words(words: [u64; 4]) -> W {
    words
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
pub fn to_words(word: W) -> [u64; 4] {
    word
}

#[inline(always)]
pub fn from_bytes(bytes: [u8; 32]) -> W {
    let [
        a0, a1, a2, a3, a4, a5, a6, a7,
        b0, b1, b2, b3, b4, b5, b6, b7,
        c0, c1, c2, c3, c4, c5, c6, c7,
        d0, d1, d2, d3, d4, d5, d6, d7,
    ] = bytes;
    from_words([
        u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]),
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([c0, c1, c2, c3, c4, c5, c6, c7]),
        u64::from_le_bytes([d0, d1, d2, d3, d4, d5, d6, d7]),
    ])
}

#[inline(always)]
pub fn to_bytes(word: W) -> [u8; 32] {
    let [a, b, c, d] = to_words(word);
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a.to_le_bytes();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b.to_le_bytes();
    let [c0, c1, c2, c3, c4, c5, c6, c7] = c.to_le_bytes();
    let [d0, d1, d2, d3, d4, d5, d6, d7] = d.to_le_bytes();
    [
        a0, a1, a2, a3, a4, a5, a6, a7,
        b0, b1, b2, b3, b4, b5, b6, b7,
        c0, c1, c2, c3, c4, c5, c6, c7,
        d0, d1, d2, d3, d4, d5, d6, d7,
    ]
}

#[inline(always)]
pub fn maskz_permutexvar_epi8(k: u32, idx: W, a: W) -> W {
    let indices = to_bytes(idx);
    let a = to_bytes(a);
    let mut result = [0; 32];
    for i in 0..32 {
        if (k >> i) & 1 != 0 {
            result[i] = a[(indices[i] & 31) as usize];
        }
    }
    from_bytes(result)
}
