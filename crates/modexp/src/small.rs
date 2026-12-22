use crate::exponent;
use crate::exponent::Exponent;
use crate::limbs;

pub const MOST_LIMBS: usize = 6;

struct Field<const N: usize> {
    modulus: [u64; N],
    negated_inverse: u64,
}

fn settle<const N: usize>(sum: [u64; N], overflow: u64, modulus: &[u64; N]) -> [u64; N] {
    let mut reduced = [0u64; N];
    let mut borrow = false;
    let mut index = 0;
    while index < N {
        let (first, under) = sum[index].overflowing_sub(modulus[index]);
        let (second, below) = first.overflowing_sub(borrow as u64);
        reduced[index] = second;
        borrow = under | below;
        index += 1;
    }
    if overflow != 0 || !borrow { reduced } else { sum }
}

fn multiply<const N: usize>(left: &[u64; N], right: &[u64; N], field: &Field<N>) -> [u64; N] {
    let modulus = &field.modulus;
    let mut sum = [0u64; N];
    let mut above = 0u64;
    let mut row = 0;
    while row < N {
        let factor = right[row] as u128;
        let first = (left[0] as u128) * factor + (sum[0] as u128);
        let quotient = (first as u64).wrapping_mul(field.negated_inverse) as u128;
        let cleared = quotient * (modulus[0] as u128) + (first as u64 as u128);
        let mut carry = first >> 64;
        let mut folded = cleared >> 64;
        let mut index = 1;
        while index < N {
            let added = (left[index] as u128) * factor + (sum[index] as u128) + carry;
            carry = added >> 64;
            let reduced = quotient * (modulus[index] as u128) + (added as u64 as u128) + folded;
            folded = reduced >> 64;
            sum[index - 1] = reduced as u64;
            index += 1;
        }
        let last = carry + folded + (above as u128);
        sum[N - 1] = last as u64;
        above = (last >> 64) as u64;
        row += 1;
    }
    settle(sum, above, modulus)
}

fn fixed<const N: usize>(value: &[u64]) -> [u64; N] {
    let mut limbs = [0u64; N];
    let mut index = 0;
    while index < N && index < value.len() {
        limbs[index] = value[index];
        index += 1;
    }
    limbs
}

fn raise<const N: usize>(base: &[u64], power: &Exponent, modulus: &[u64]) -> Vec<u64> {
    let field = Field::<N> { modulus: fixed(modulus), negated_inverse: limbs::inverse_limb(modulus[0]).wrapping_neg() };
    let mut remaining = exponent::bit_length(power);
    let width = exponent::window_width(power, remaining);
    let mut table = [[0u64; N]; 32];
    table[0] = fixed(&limbs::remainder_of_lifted(base, N, modulus));
    if width > 1 {
        let doubled = multiply(&table[0], &table[0], &field);
        let mut index = 1;
        while index < 1usize << ((width - 1) as u32) {
            table[index] = multiply(&table[index - 1], &doubled, &field);
            index += 1;
        }
    }
    let opening = exponent::turn(power, remaining, width);
    let mut current = table[(opening.digit >> 1) & 31];
    remaining = opening.left;
    while remaining > 0 {
        let turn = exponent::turn(power, remaining, width);
        remaining = turn.left;
        let mut count = turn.squarings;
        while count > 0 {
            current = multiply(&current, &current, &field);
            count -= 1;
        }
        if turn.digit != 0 {
            current = multiply(&current, &table[(turn.digit >> 1) & 31], &field);
        }
    }
    let mut doubling = 0u64;
    while doubling < power.doublings {
        current = multiply(&current, &current, &field);
        doubling += 1;
    }
    let mut unit = [0u64; N];
    unit[0] = 1;
    multiply(&current, &unit, &field).to_vec()
}

pub fn power(base: &[u64], power: &Exponent, modulus: &[u64]) -> Vec<u64> {
    match modulus.len() {
        1 => raise::<1>(base, power, modulus),
        2 => raise::<2>(base, power, modulus),
        3 => raise::<3>(base, power, modulus),
        4 => raise::<4>(base, power, modulus),
        5 => raise::<5>(base, power, modulus),
        _ => raise::<6>(base, power, modulus),
    }
}
