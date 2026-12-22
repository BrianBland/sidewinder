use core::arch::x86_64::*;

use crate::exponent;
use crate::exponent::Exponent;
use crate::limbs;

const DIGIT: usize = 52;
const LANES: usize = 8;
const DIGIT_MASK: u64 = (1 << DIGIT) - 1;
const SLACK_BITS: usize = 4;
pub const MOST_VECTORS: usize = 20;

type Wide<const Z: usize> = [__m512i; Z];

struct Field<const Z: usize> {
    modulus: Wide<Z>,
    folded: Wide<Z>,
    negated_inverse: u64,
    digits: usize,
}

fn to_digits(value: &[u64], out: &mut [u64]) {
    for (index, digit) in out.iter_mut().enumerate() {
        let bit = index * DIGIT;
        let (limb, shift) = (bit / 64, bit % 64);
        let low = value.get(limb).copied().unwrap_or(0) >> shift;
        let high = if shift > 64 - DIGIT { value.get(limb + 1).copied().unwrap_or(0) << (64 - shift) } else { 0 };
        *digit = (low | high) & DIGIT_MASK;
    }
}

fn from_digits(digits: &[u64], count: usize) -> Vec<u64> {
    let mut out = vec![0u64; count];
    for (index, digit) in digits.iter().enumerate() {
        let bit = index * DIGIT;
        let (limb, shift) = (bit / 64, bit % 64);
        if limb < count {
            out[limb] |= digit << shift;
        }
        if shift > 64 - DIGIT && limb + 1 < count {
            out[limb + 1] |= digit >> (64 - shift);
        }
    }
    out
}

#[inline(always)]
fn load<const Z: usize>(digits: &[u64]) -> Wide<Z> {
    assert!(digits.len() >= Z * LANES);
    core::array::from_fn(|index| unsafe { _mm512_loadu_si512(digits.as_ptr().add(index * LANES).cast()) })
}

#[inline(always)]
fn digits_of<const Z: usize>(value: &Wide<Z>) -> &[u64] {
    unsafe { core::slice::from_raw_parts(value.as_ptr().cast(), Z * LANES) }
}

#[inline(always)]
unsafe fn carried<const Z: usize>(sum: &Wide<Z>) -> Wide<Z> {
    unsafe {
        let mask = _mm512_set1_epi64(DIGIT_MASK as i64);
        let ones = _mm512_set1_epi64(-1);
        let mut out = *sum;
        let mut below = _mm512_setzero_si512();
        for lane in out.iter_mut() {
            let over = _mm512_srli_epi64::<52>(*lane);
            *lane = _mm512_add_epi64(_mm512_and_si512(*lane, mask), _mm512_alignr_epi64::<7>(over, below));
            below = over;
        }
        let mut carry = false;
        let mut word = 0;
        while word * 8 < Z {
            let last = if word * 8 + 8 < Z { word * 8 + 8 } else { Z };
            let (mut above, mut full) = (0u64, 0u64);
            for index in word * 8..last {
                above |= (_mm512_cmpgt_epu64_mask(out[index], mask) as u64) << ((index % 8) * 8);
                full |= (_mm512_cmpeq_epu64_mask(out[index], mask) as u64) << ((index % 8) * 8);
            }
            let (twice, first) = (above << 1 | carry as u64, above >> 63 != 0);
            let (total, second) = twice.overflowing_add(full);
            carry = first | second;
            let bump = total ^ full;
            for index in word * 8..last {
                let lanes = (bump >> ((index % 8) * 8)) as u8;
                out[index] = _mm512_and_si512(_mm512_mask_sub_epi64(out[index], lanes, out[index], ones), mask);
            }
            word += 1;
        }
        out
    }
}

#[inline(never)]
fn multiply<const Z: usize>(left: &Wide<Z>, right: &Wide<Z>, field: &Field<Z>) -> Wide<Z> {
    let factors = digits_of(right).as_ptr();
    unsafe {
        let zero = _mm512_setzero_si512();
        let mut sum = [zero; Z];
        let mut factor = zero;
        let mut quotient = zero;
        let mut index = 0;
        while index < field.digits {
            let next = _mm512_set1_epi64(*factors.add(index) as i64);
            let newer = _mm512_broadcastq_epi64(_mm512_castsi512_si128(sum[0]));
            let over = _mm512_maskz_srli_epi64::<52>(1, sum[0]);
            for lane in 0..Z {
                let above = if lane + 1 < Z { sum[lane + 1] } else { zero };
                let mut moved = _mm512_alignr_epi64::<1>(above, sum[lane]);
                if lane == 0 {
                    moved = _mm512_add_epi64(moved, over);
                }
                let mut fresh = _mm512_madd52hi_epu64(zero, left[lane], factor);
                fresh = _mm512_madd52lo_epu64(fresh, left[lane], next);
                fresh = _mm512_madd52hi_epu64(fresh, field.folded[lane], quotient);
                fresh = _mm512_madd52lo_epu64(fresh, field.folded[lane], newer);
                sum[lane] = _mm512_add_epi64(moved, fresh);
            }
            factor = next;
            quotient = newer;
            index += 1;
        }
        let low = _mm_cvtsi128_si64(_mm512_castsi512_si128(sum[0])) as u64;
        let last = _mm512_set1_epi64((low.wrapping_mul(field.negated_inverse) & DIGIT_MASK) as i64);
        for lane in 0..Z {
            sum[lane] = _mm512_madd52lo_epu64(sum[lane], field.modulus[lane], last);
        }
        let over = _mm512_maskz_srli_epi64::<52>(1, sum[0]);
        for lane in 0..Z {
            let above = if lane + 1 < Z { sum[lane + 1] } else { zero };
            let mut moved = _mm512_alignr_epi64::<1>(above, sum[lane]);
            moved = _mm512_madd52hi_epu64(moved, left[lane], factor);
            moved = _mm512_madd52hi_epu64(moved, field.folded[lane], quotient);
            sum[lane] = _mm512_madd52hi_epu64(moved, field.modulus[lane], last);
        }
        sum[0] = _mm512_add_epi64(sum[0], over);
        carried(&sum)
    }
}

fn field<const Z: usize>(modulus: &[u64], digits: usize) -> Field<Z> {
    let mut plain = [0u64; MOST_VECTORS * LANES];
    to_digits(modulus, &mut plain[0..Z * LANES]);
    let negated_inverse = limbs::inverse_limb(modulus[0]).wrapping_neg() & DIGIT_MASK;
    let mut folded = [0u64; MOST_VECTORS * LANES];
    let mut carry = 1u64;
    for index in 0..=Z * LANES {
        let digit = if index < Z * LANES { plain[index] } else { 0 };
        let wide = (digit as u128) * (negated_inverse as u128) + (carry as u128);
        carry = (wide >> DIGIT) as u64;
        if index > 0 {
            folded[index - 1] = wide as u64 & DIGIT_MASK;
        }
    }
    Field { modulus: load(&plain), folded: load(&folded), negated_inverse, digits }
}

fn raise<const Z: usize>(base: &[u64], power: &Exponent, modulus: &[u64], digits: usize) -> Vec<u64> {
    let field = field::<Z>(modulus, digits);
    let count = modulus.len();
    let shift = digits * DIGIT;
    let raised = limbs::shifted_left(base, (shift % 64) as u32, base.len() + 1);
    let lifted = limbs::remainder_of_lifted(&raised, shift / 64, modulus);
    let mut plain = [0u64; MOST_VECTORS * LANES];
    to_digits(&lifted, &mut plain[0..Z * LANES]);
    let mut remaining = exponent::bit_length(power);
    let width = exponent::window_width(power, remaining);
    let mut table: Vec<Wide<Z>> = Vec::with_capacity(1 << (width - 1));
    table.push(load(&plain));
    if width > 1 {
        let doubled = multiply(&table[0], &table[0], &field);
        for index in 1..1usize << (width - 1) {
            table.push(multiply(&table[index - 1], &doubled, &field));
        }
    }
    let opening = exponent::turn(power, remaining, width);
    let mut current = table[opening.digit >> 1];
    remaining = opening.left;
    while remaining > 0 {
        let turn = exponent::turn(power, remaining, width);
        remaining = turn.left;
        for _ in 0..turn.squarings {
            current = multiply(&current, &current, &field);
        }
        if turn.digit != 0 {
            current = multiply(&current, &table[turn.digit >> 1], &field);
        }
    }
    let mut doubling = 0u64;
    while doubling < power.doublings {
        current = multiply(&current, &current, &field);
        doubling += 1;
    }
    let mut unit = [0u64; MOST_VECTORS * LANES];
    unit[0] = 1;
    let last = multiply(&current, &load(&unit), &field);
    let mut out = from_digits(digits_of(&last), count + 1);
    let mut widened = modulus.to_vec();
    widened.push(0);
    while limbs::at_least(&out, &widened, count + 1) {
        limbs::subtract_in_place(&mut out, &widened, count + 1);
    }
    out.truncate(count);
    out
}

pub fn power(base: &[u64], power: &Exponent, modulus: &[u64]) -> Option<Vec<u64>> {
    let bits = modulus.len() * 64 - modulus[modulus.len() - 1].leading_zeros() as usize;
    let digits = (bits + SLACK_BITS).div_ceil(DIGIT);
    match digits.div_ceil(LANES) {
        1 => Some(raise::<1>(base, power, modulus, digits)),
        2 => Some(raise::<2>(base, power, modulus, digits)),
        3 => Some(raise::<3>(base, power, modulus, digits)),
        4 => Some(raise::<4>(base, power, modulus, digits)),
        5 => Some(raise::<5>(base, power, modulus, digits)),
        6 => Some(raise::<6>(base, power, modulus, digits)),
        7 | 8 => Some(raise::<8>(base, power, modulus, digits)),
        9 | 10 => Some(raise::<10>(base, power, modulus, digits)),
        11..=13 => Some(raise::<13>(base, power, modulus, digits)),
        14..=16 => Some(raise::<16>(base, power, modulus, digits)),
        17..=MOST_VECTORS => Some(raise::<MOST_VECTORS>(base, power, modulus, digits)),
        _ => None,
    }
}
