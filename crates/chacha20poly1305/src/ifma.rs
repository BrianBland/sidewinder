use crate::poly1305::{absorb, MASK_42, MASK_44};
use core::arch::x86_64::*;

const STEP: usize = 128;
const LEAST: usize = 4 * STEP;

type Limbs = [__m512i; 3];

#[inline(always)]
fn spread(limbs: [[u64; 3]; 8]) -> Limbs {
    std::array::from_fn(|limb| unsafe {
        let lanes: [u64; 8] = std::array::from_fn(|lane| limbs[lane][limb]);
        _mm512_loadu_si512(lanes.as_ptr() as *const __m512i)
    })
}

struct Factor {
    r: Limbs,
    s1: __m512i,
    s2: __m512i,
}

impl Factor {
    fn new(limbs: [[u64; 3]; 8]) -> Factor {
        let folded = spread(limbs.map(|power| [0, 20 * power[1], 20 * power[2]]));
        Factor { r: spread(limbs), s1: folded[1], s2: folded[2] }
    }
}

#[inline(always)]
fn load(block: &[u8; STEP]) -> Limbs {
    unsafe {
        let first = _mm512_loadu_si512(block.as_ptr() as *const __m512i);
        let second = _mm512_loadu_si512(block.as_ptr().add(64) as *const __m512i);
        let low = _mm512_unpacklo_epi64(first, second);
        let high = _mm512_unpackhi_epi64(first, second);
        let mask = _mm512_set1_epi64(MASK_44 as i64);
        [
            _mm512_and_si512(low, mask),
            _mm512_and_si512(_mm512_or_si512(_mm512_srli_epi64::<44>(low), _mm512_slli_epi64::<20>(high)), mask),
            _mm512_or_si512(_mm512_srli_epi64::<24>(high), _mm512_set1_epi64(1 << 40)),
        ]
    }
}

#[inline(always)]
fn add(a: Limbs, b: Limbs) -> Limbs {
    std::array::from_fn(|limb| unsafe { _mm512_add_epi64(a[limb], b[limb]) })
}

#[inline(always)]
fn times(a: Limbs, by: &Factor) -> Limbs {
    unsafe {
        let zero = _mm512_setzero_si512();
        let sum = |x: __m512i, y: __m512i, z: __m512i| {
            (
                _mm512_madd52lo_epu64(_mm512_madd52lo_epu64(_mm512_madd52lo_epu64(zero, a[0], x), a[1], y), a[2], z),
                _mm512_madd52hi_epu64(_mm512_madd52hi_epu64(_mm512_madd52hi_epu64(zero, a[0], x), a[1], y), a[2], z),
            )
        };
        let (low0, high0) = sum(by.r[0], by.s2, by.s1);
        let (low1, high1) = sum(by.r[1], by.r[0], by.s2);
        let (low2, high2) = sum(by.r[2], by.r[1], by.r[0]);
        let mask = _mm512_set1_epi64(MASK_44 as i64);
        let d1 = _mm512_add_epi64(low1, _mm512_add_epi64(_mm512_srli_epi64::<44>(low0), _mm512_slli_epi64::<8>(high0)));
        let d2 = _mm512_add_epi64(low2, _mm512_add_epi64(_mm512_srli_epi64::<44>(d1), _mm512_slli_epi64::<8>(high1)));
        let over = _mm512_add_epi64(_mm512_srli_epi64::<42>(d2), _mm512_slli_epi64::<10>(high2));
        let five = _mm512_add_epi64(over, _mm512_slli_epi64::<2>(over));
        let h0 = _mm512_add_epi64(_mm512_and_si512(low0, mask), five);
        [
            _mm512_and_si512(h0, mask),
            _mm512_add_epi64(_mm512_and_si512(d1, mask), _mm512_srli_epi64::<44>(h0)),
            _mm512_and_si512(d2, _mm512_set1_epi64(MASK_42 as i64)),
        ]
    }
}

pub(crate) fn absorb_whole(r: &[u64; 3], h: &mut [u64; 3], data: &[u8]) -> usize {
    if data.len() < LEAST {
        return 0;
    }
    let mut powers = [*r; 8];
    for index in 1..8 {
        powers[index] = powers[index - 1];
        absorb(r, &mut powers[index], 0, 0, 0);
    }
    let eighth = Factor::new([powers[7]; 8]);
    let falling = Factor::new([7, 3, 6, 2, 5, 1, 4, 0].map(|index: usize| powers[index]));
    let (steps, _) = data.as_chunks::<STEP>();
    let mut start = [[0u64; 3]; 8];
    start[0] = *h;
    let mut lanes = add(spread(start), load(&steps[0]));
    for step in &steps[1..] {
        lanes = add(times(lanes, &eighth), load(step));
    }
    let sums = times(lanes, &falling).map(|limb| unsafe { _mm512_reduce_add_epi64(limb) as u64 });
    let h1 = sums[1] + (sums[0] >> 44);
    let h2 = sums[2] + (h1 >> 44);
    let h0 = (sums[0] & MASK_44) + 5 * (h2 >> 42);
    *h = [h0 & MASK_44, (h1 & MASK_44) + (h0 >> 44), h2 & MASK_42];
    steps.len() * STEP
}
