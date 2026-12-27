use crate::exponent;
use crate::gas;
use crate::limbs;
use crate::montgomery;
use crate::power_of_two;
use crate::run;
use crate::small;
use crate::vectors::CASES;
use crate::Error;
use crate::Rules;

const OK: u8 = 0;
const LENGTH_LIMIT: u8 = 1;
const GAS_CEILING: u8 = 2;

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn gas_matches(input: &[u8], rules: Rules, status: u8, expected: u64) -> bool {
    match gas(input, rules) {
        Ok(cost) => status != LENGTH_LIMIT && cost == expected,
        Err(error) => status == LENGTH_LIMIT && error == Error::LengthLimit,
    }
}

fn run_matches(input: &[u8], rules: Rules, status: u8, expected: &[u8]) -> bool {
    match run(input, rules) {
        Ok(output) => status == OK && same_bytes(&output, expected),
        Err(Error::LengthLimit) => status == LENGTH_LIMIT,
        Err(Error::GasCeiling) => status == GAS_CEILING,
    }
}

#[test]
fn gas_matches_oracle_under_berlin() {
    let mut index = 0;
    while index < CASES.len() {
        let (input, status, expected, _, _, _) = CASES[index];
        assert!(gas_matches(input, Rules::Berlin, status, expected));
        index += 1;
    }
}

#[test]
fn gas_matches_oracle_under_osaka() {
    let mut index = 0;
    while index < CASES.len() {
        let (input, _, _, status, expected, _) = CASES[index];
        assert!(gas_matches(input, Rules::Osaka, status, expected));
        index += 1;
    }
}

#[test]
fn output_matches_oracle_under_berlin() {
    let mut index = 0;
    while index < CASES.len() {
        let (input, status, _, _, _, expected) = CASES[index];
        assert!(run_matches(input, Rules::Berlin, status, expected));
        index += 1;
    }
}

#[test]
fn output_matches_oracle_under_osaka() {
    let mut index = 0;
    while index < CASES.len() {
        let (input, _, _, status, _, expected) = CASES[index];
        assert!(run_matches(input, Rules::Osaka, status, expected));
        index += 1;
    }
}

struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn number(&mut self, bits: usize) -> Vec<u64> {
        let count = (bits + 63) / 64;
        let mut value = vec![0u64; count];
        let shape = self.next() % 5;
        let mut index = 0;
        while index < count {
            value[index] = match shape {
                0 => u64::MAX,
                1 => 0,
                2 => match self.next() % 3 {
                    0 => 0,
                    1 => u64::MAX,
                    _ => self.next(),
                },
                _ => self.next(),
            };
            index += 1;
        }
        let spare = (count * 64 - bits) as u32;
        value[count - 1] = (value[count - 1] | 1 << 63) >> spare;
        value
    }
}

fn slow_remainder(value: &[u64], modulus: &[u64]) -> Vec<u64> {
    let count = modulus.len();
    let mut rest = vec![0u64; count + 1];
    let mut wide = modulus.to_vec();
    wide.push(0);
    let mut bit = value.len() * 64;
    while bit > 0 {
        bit -= 1;
        rest = limbs::shifted_left(&rest, 1, count + 1);
        rest[0] |= (value[bit / 64] >> ((bit % 64) as u32)) & 1;
        if limbs::at_least(&rest, &wide, count + 1) {
            limbs::subtract_in_place(&mut rest, &wide, count + 1);
        }
    }
    rest.truncate(count);
    rest
}

#[test]
fn division_agrees_with_shifting_and_subtracting() {
    let mut noise = Noise(1);
    let mut round = 0;
    while round < 4000 {
        let modulus_bits = 1 + (noise.next() % 330) as usize;
        let mut modulus = noise.number(modulus_bits);
        let bits = 1 + (noise.next() % 700) as usize;
        let mut value = noise.number(bits);
        if round % 4 == 0 {
            let places = value.len().min(modulus.len());
            let from = value.len() - places;
            value[from..].copy_from_slice(&modulus[modulus.len() - places..]);
        }
        if round % 3 == 0 && modulus.len() > 1 {
            let next = modulus.len() - 2;
            modulus[next] = if round % 2 == 0 { 0 } else { u64::MAX };
        }
        assert_eq!(limbs::remainder(&value, &modulus), slow_remainder(&value, &modulus), "{value:x?} {modulus:x?}");
        round += 1;
    }
}

fn odd_powers_agree(noise: &mut Noise, bits: usize) {
    let mut modulus = noise.number(bits);
    modulus[0] |= 1;
    let base_bits = 1 + noise.next() as usize % (bits + 70);
    let base = if noise.next() % 4 == 0 {
        let mut below = modulus.clone();
        below[0] -= 1;
        below
    } else {
        noise.number(base_bits)
    };
    let mut input = vec![0u8; 1 + (noise.next() % 40) as usize];
    for byte in input.iter_mut() {
        *byte = (noise.next() >> (noise.next() % 9)) as u8;
    }
    let power = exponent::locate(&input, 0, input.len() as u64 + noise.next() % 3);
    if exponent::is_zero(&power) {
        return;
    }
    let expected = montgomery::power(&base, &power, &modulus);
    if modulus.len() <= small::MOST_LIMBS {
        assert_eq!(small::power(&base, &power, &modulus), expected, "small {bits} {base:x?} {input:x?} {modulus:x?}");
    }
    #[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
    if let Some(found) = crate::chosen::wide::power(&base, &power, &modulus) {
        assert_eq!(found, expected, "wide {bits} {base:x?} {input:x?} {modulus:x?}");
    } else {
        assert!(bits > 8300);
    }
}

#[test]
fn every_width_of_multiplication_agrees() {
    let mut noise = Noise(2);
    let mut round = 0;
    while round < 600 {
        let bits = 2 + (noise.next() % 700) as usize;
        odd_powers_agree(&mut noise, bits);
        round += 1;
    }
    let mut vectors = 1;
    while vectors <= 20 {
        let edge = vectors * 8 * 52 - 4;
        let mut bits = edge - 2;
        while bits <= edge + 2 {
            odd_powers_agree(&mut noise, bits);
            bits += 1;
        }
        vectors += 1;
    }
}

fn power_of_two_agrees(noise: &mut Noise, bits: usize) {
    let base_bits = 1 + (noise.next() % 300) as usize;
    let base = noise.number(base_bits);
    let mut input = vec![0u8; 1 + (noise.next() % 30) as usize];
    let last = input.len() - 1;
    input[last] = noise.next() as u8;
    if noise.next() % 2 == 0 {
        input[0] = noise.next() as u8;
    }
    let power = exponent::locate(&input, 0, input.len() as u64 + noise.next() % 2);
    if exponent::is_zero(&power) {
        return;
    }
    let mut expected = vec![0u64; power_of_two::limb_count(bits)];
    let mut factor = expected.clone();
    expected[0] = 1;
    let copied = factor.len().min(base.len());
    factor[0..copied].copy_from_slice(&base[0..copied]);
    let mut whole = input.clone();
    whole.resize(input.len() + (power.doublings / 8) as usize, 0);
    let mut spare = expected.clone();
    for byte in whole {
        let mut bit = 8;
        while bit > 0 {
            bit -= 1;
            power_of_two::low_product(&mut spare, &expected, &expected, bits);
            expected.copy_from_slice(&spare);
            if (byte >> bit) & 1 == 1 {
                power_of_two::low_product(&mut spare, &expected, &factor, bits);
                expected.copy_from_slice(&spare);
            }
        }
    }
    assert_eq!(power_of_two::power(&base, &power, bits), expected, "{bits} {base:x?} {input:x?}");
}

#[test]
fn shortcuts_for_powers_of_two_change_nothing() {
    let mut noise = Noise(3);
    let mut round = 0;
    while round < 3000 {
        let bits = 1 + (noise.next() % if round % 2 == 0 { 70 } else { 400 }) as usize;
        power_of_two_agrees(&mut noise, bits);
        round += 1;
    }
}
