mod exponent;
mod limbs;
mod montgomery;
mod power_of_two;
mod small;
#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
mod wide;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rules {
    Berlin,
    Osaka,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    LengthLimit,
    GasCeiling,
}

pub const LENGTH_LIMIT: u64 = 1024;
pub const RUN_GAS_CEILING: u64 = 1_099_511_627_776;

const HEADER_LENGTH: u64 = 96;
const UNBOUNDED: u64 = 0xffff_ffff_ffff_ffff;

struct Lengths {
    base: u64,
    exponent: u64,
    modulus: u64,
}

fn byte_at(input: &[u8], position: u64) -> u8 {
    if position < input.len() as u64 {
        input[position as usize]
    } else {
        0
    }
}

fn length_word(input: &[u8], start: u64) -> (u64, bool) {
    let mut fits = true;
    let mut value = 0u64;
    let mut index = 0u64;
    while index < 32 {
        let byte = byte_at(input, start + index);
        if index < 24 {
            if byte != 0 {
                fits = false;
            }
        } else {
            value = (value << 8) | (byte as u64);
        }
        index += 1;
    }
    (value, fits)
}

fn lengths(input: &[u8], rules: Rules) -> Result<Lengths, Error> {
    let (base, base_fits) = length_word(input, 0);
    let (declared_exponent, exponent_fits) = length_word(input, 32);
    let (modulus, modulus_fits) = length_word(input, 64);
    if !base_fits || !modulus_fits {
        return Err(Error::LengthLimit);
    }
    let mut exponent = declared_exponent;
    if !exponent_fits {
        exponent = UNBOUNDED;
    }
    match rules {
        Rules::Berlin => {}
        Rules::Osaka => {
            if base > LENGTH_LIMIT || exponent > LENGTH_LIMIT || modulus > LENGTH_LIMIT {
                return Err(Error::LengthLimit);
            }
        }
    }
    Ok(Lengths { base, exponent, modulus })
}

fn exponent_head_bits(input: &[u8], found: &Lengths) -> u64 {
    let mut head = found.exponent;
    if head > 32 {
        head = 32;
    }
    let start = HEADER_LENGTH.saturating_add(found.base);
    let mut index = 0u64;
    while index < head {
        let byte = byte_at(input, start.saturating_add(index));
        if byte != 0 {
            return (head - index - 1) * 8 + (8 - byte.leading_zeros() as u64);
        }
        index += 1;
    }
    0
}

fn iteration_count(exponent_length: u64, head_bits: u64, multiplier: u64) -> u64 {
    let mut count = 0u64;
    if exponent_length <= 32 {
        if head_bits != 0 {
            count = head_bits - 1;
        }
    } else {
        let mut tail = head_bits;
        if tail == 0 {
            tail = 1;
        }
        count = multiplier.saturating_mul(exponent_length - 32).saturating_add(tail - 1);
    }
    if count == 0 {
        count = 1;
    }
    count
}

fn word_count(length: u64) -> u128 {
    let mut words = length / 8;
    if length % 8 != 0 {
        words += 1;
    }
    words as u128
}

fn multiplication_complexity(longest: u64, rules: Rules) -> u128 {
    let words = word_count(longest);
    match rules {
        Rules::Berlin => words * words,
        Rules::Osaka => {
            if longest <= 32 {
                16
            } else {
                2 * words * words
            }
        }
    }
}

fn price(input: &[u8], found: &Lengths, rules: Rules) -> u64 {
    let mut longest = found.base;
    if found.modulus > longest {
        longest = found.modulus;
    }
    let (multiplier, divisor, floor) = match rules {
        Rules::Berlin => (8u64, 3u128, 200u64),
        Rules::Osaka => (16u64, 1u128, 500u64),
    };
    let complexity = multiplication_complexity(longest, rules);
    let iterations = iteration_count(found.exponent, exponent_head_bits(input, found), multiplier);
    let mut cost = UNBOUNDED;
    match complexity.checked_mul(iterations as u128) {
        Some(product) => {
            let quotient = product / divisor;
            if quotient < UNBOUNDED as u128 {
                cost = quotient as u64;
            }
        }
        None => {}
    }
    if cost < floor {
        cost = floor;
    }
    cost
}

pub fn gas(input: &[u8], rules: Rules) -> Result<u64, Error> {
    match lengths(input, rules) {
        Ok(found) => Ok(price(input, &found, rules)),
        Err(error) => Err(error),
    }
}

pub fn declared_gas(input: &[u8], rules: Rules) -> u64 {
    let (mut base, base_fits) = length_word(input, 0);
    let (mut exponent, exponent_fits) = length_word(input, 32);
    let (mut modulus, modulus_fits) = length_word(input, 64);
    if !base_fits {
        base = UNBOUNDED;
    }
    if !exponent_fits {
        exponent = UNBOUNDED;
    }
    if !modulus_fits {
        modulus = UNBOUNDED;
    }
    price(input, &Lengths { base, exponent, modulus }, rules)
}

fn power_odd(base: &[u64], power: &exponent::Exponent, modulus: &[u64]) -> Vec<u64> {
    if modulus.len() <= small::MOST_LIMBS {
        return small::power(base, power, modulus);
    }
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    if let Some(result) = wide::power(base, power, modulus) {
        return result;
    }
    montgomery::power(base, power, modulus)
}

fn power_even(base: &[u64], power: &exponent::Exponent, modulus: &[u64]) -> Vec<u64> {
    let bits = limbs::trailing_zero_bits(modulus);
    let mut odd = limbs::shifted_right(modulus, bits, modulus.len() - bits / 64);
    let kept = limbs::significant(&odd);
    odd.truncate(kept);
    let low = power_of_two::power(base, power, bits);
    if limbs::is_one(&odd) {
        return low;
    }
    let residue = power_odd(base, power, &odd);
    power_of_two::combine(&residue, &low, &odd, bits)
}

fn compute(input: &[u8], found: &Lengths) -> Vec<u8> {
    let length = found.modulus as usize;
    let exponent_start = HEADER_LENGTH.saturating_add(found.base);
    let modulus_start = exponent_start.saturating_add(found.exponent);
    let mut modulus = limbs::from_padded_bytes(input, modulus_start, length);
    let kept = limbs::significant(&modulus);
    modulus.truncate(kept);
    if kept == 0 || limbs::is_one(&modulus) {
        return vec![0u8; length];
    }
    let power = exponent::locate(input, exponent_start, found.exponent);
    if exponent::is_zero(&power) {
        let mut one = vec![0u8; length];
        one[length - 1] = 1;
        return one;
    }
    let base = limbs::from_padded_bytes(input, HEADER_LENGTH, found.base as usize);
    let result = if modulus[0] & 1 == 1 {
        power_odd(&base, &power, &modulus)
    } else {
        power_even(&base, &power, &modulus)
    };
    limbs::to_padded_bytes(&result, length)
}

pub fn run(input: &[u8], rules: Rules) -> Result<Vec<u8>, Error> {
    let found = match lengths(input, rules) {
        Ok(found) => found,
        Err(error) => return Err(error),
    };
    if price(input, &found, rules) > RUN_GAS_CEILING {
        return Err(Error::GasCeiling);
    }
    if found.modulus == 0 {
        return Ok(Vec::new());
    }
    Ok(compute(input, &found))
}
