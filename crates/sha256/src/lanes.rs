use crate::{INITIAL_STATE, PAIR_LANES, ROUND_CONSTANTS};
use core::arch::x86_64::*;

const fn schedule_of(block: [u32; 16]) -> [u32; 64] {
    let mut words = [0u32; 64];
    let mut index = 0usize;
    while index < 64 {
        words[index] = if index < 16 {
            block[index]
        } else {
            let (early, late) = (words[index - 15], words[index - 2]);
            let low = early.rotate_right(7) ^ early.rotate_right(18) ^ (early >> 3);
            let high = late.rotate_right(17) ^ late.rotate_right(19) ^ (late >> 10);
            words[index - 16].wrapping_add(low).wrapping_add(words[index - 7]).wrapping_add(high)
        };
        index += 1;
    }
    index = 0;
    while index < 64 {
        words[index] = words[index].wrapping_add(ROUND_CONSTANTS[index]);
        index += 1;
    }
    words
}

static AFTER_PAIR: [u32; 64] = schedule_of([0x8000_0000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 512]);

#[inline(always)]
fn xor3(a: __m512i, b: __m512i, c: __m512i) -> __m512i {
    unsafe { _mm512_ternarylogic_epi32::<0x96>(a, b, c) }
}

#[inline(always)]
fn add(a: __m512i, b: __m512i) -> __m512i {
    unsafe { _mm512_add_epi32(a, b) }
}

macro_rules! round {
    ($a:ident $b:ident $c:ident $d:ident $e:ident $f:ident $g:ident $h:ident $fed:expr) => {
        let high = xor3(_mm512_ror_epi32::<6>($e), _mm512_ror_epi32::<11>($e), _mm512_ror_epi32::<25>($e));
        let first = add(add($h, $fed), add(_mm512_ternarylogic_epi32::<0xca>($e, $f, $g), high));
        let low = xor3(_mm512_ror_epi32::<2>($a), _mm512_ror_epi32::<13>($a), _mm512_ror_epi32::<22>($a));
        $d = add($d, first);
        $h = add(first, add(low, _mm512_ternarylogic_epi32::<0xe8>($a, $b, $c)));
    };
}

macro_rules! eight_rounds {
    ($s:ident, $from:expr, $fed:ident) => {
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = $s;
        round!(a b c d e f g h $fed!($from));
        round!(h a b c d e f g $fed!($from + 1));
        round!(g h a b c d e f $fed!($from + 2));
        round!(f g h a b c d e $fed!($from + 3));
        round!(e f g h a b c d $fed!($from + 4));
        round!(d e f g h a b c $fed!($from + 5));
        round!(c d e f g h a b $fed!($from + 6));
        round!(b c d e f g h a $fed!($from + 7));
        $s = [a, b, c, d, e, f, g, h];
    };
}

#[inline(always)]
fn stretch(w: &mut [__m512i; 16]) {
    let mut turn = 0;
    while turn < 16 {
        unsafe {
            let (early, late) = (w[(turn + 1) % 16], w[(turn + 14) % 16]);
            let low = xor3(_mm512_ror_epi32::<7>(early), _mm512_ror_epi32::<18>(early), _mm512_srli_epi32::<3>(early));
            let high = xor3(_mm512_ror_epi32::<17>(late), _mm512_ror_epi32::<19>(late), _mm512_srli_epi32::<10>(late));
            w[turn] = add(add(w[turn], low), add(w[(turn + 9) % 16], high));
        }
        turn += 1;
    }
}

#[inline(always)]
fn swapped(words: __m512i) -> __m512i {
    unsafe { _mm512_shuffle_epi8(words, _mm512_set4_epi32(0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203)) }
}

#[inline(always)]
fn turned(rows: [__m512i; 16]) -> [__m512i; 16] {
    unsafe {
        let mut near = rows;
        for group in 0..4 {
            let r = [rows[4 * group], rows[4 * group + 1], rows[4 * group + 2], rows[4 * group + 3]];
            let (p, q) = (_mm512_unpacklo_epi32(r[0], r[1]), _mm512_unpackhi_epi32(r[0], r[1]));
            let (s, t) = (_mm512_unpacklo_epi32(r[2], r[3]), _mm512_unpackhi_epi32(r[2], r[3]));
            near[4 * group] = _mm512_unpacklo_epi64(p, s);
            near[4 * group + 1] = _mm512_unpackhi_epi64(p, s);
            near[4 * group + 2] = _mm512_unpacklo_epi64(q, t);
            near[4 * group + 3] = _mm512_unpackhi_epi64(q, t);
        }
        let mut out = near;
        for lane in 0..4 {
            let r = [near[lane], near[4 + lane], near[8 + lane], near[12 + lane]];
            let (p, q) = (_mm512_shuffle_i32x4::<0x88>(r[0], r[1]), _mm512_shuffle_i32x4::<0xdd>(r[0], r[1]));
            let (s, t) = (_mm512_shuffle_i32x4::<0x88>(r[2], r[3]), _mm512_shuffle_i32x4::<0xdd>(r[2], r[3]));
            out[lane] = _mm512_shuffle_i32x4::<0x88>(p, s);
            out[4 + lane] = _mm512_shuffle_i32x4::<0x88>(q, t);
            out[8 + lane] = _mm512_shuffle_i32x4::<0xdd>(p, s);
            out[12 + lane] = _mm512_shuffle_i32x4::<0xdd>(q, t);
        }
        out
    }
}

pub fn pairs(input: [&[u8; 64]; PAIR_LANES]) -> [[u8; 32]; PAIR_LANES] {
    unsafe {
        let mut w = [_mm512_setzero_si512(); 16];
        for lane in 0..PAIR_LANES {
            w[lane] = swapped(_mm512_loadu_si512(input[lane].as_ptr() as *const __m512i));
        }
        w = turned(w);
        let mut start = [_mm512_setzero_si512(); 8];
        for index in 0..8 {
            start[index] = _mm512_set1_epi32(INITIAL_STATE[index] as i32);
        }
        let mut s = start;
        for stage in 0..4 {
            if stage > 0 {
                stretch(&mut w);
            }
            let constants = &ROUND_CONSTANTS[stage * 16..stage * 16 + 16];
            macro_rules! fed {
                ($at:expr) => {
                    add(w[$at], _mm512_set1_epi32(constants[$at] as i32))
                };
            }
            eight_rounds!(s, 0, fed);
            eight_rounds!(s, 8, fed);
        }
        for index in 0..8 {
            s[index] = add(s[index], start[index]);
        }
        let middle = s;
        for constants in AFTER_PAIR.chunks_exact(8) {
            macro_rules! fed {
                ($at:expr) => {
                    _mm512_set1_epi32(constants[$at] as i32)
                };
            }
            eight_rounds!(s, 0, fed);
        }
        let mut rows = [_mm512_setzero_si512(); 16];
        for index in 0..8 {
            rows[index] = swapped(add(s[index], middle[index]));
        }
        let rows = turned(rows);
        let mut digests = [[0u8; 32]; PAIR_LANES];
        for lane in 0..PAIR_LANES {
            _mm256_storeu_si256(digests[lane].as_mut_ptr() as *mut __m256i, _mm512_castsi512_si256(rows[lane]));
        }
        digests
    }
}
