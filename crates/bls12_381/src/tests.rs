use crate::constants::{FP_MODULUS_BE, SEED_MAGNITUDE};
use crate::fp::{
    fp_add, fp_eq, fp_from_be_bytes, fp_inv, fp_is_zero, fp_mul, fp_sqrt, fp_square, fp_sub,
    fp_to_be_bytes, Fp,
};
use crate::fp2::{fp2_eq, fp2_inv, fp2_mul, fp2_sqrt, fp2_square, Fp2};
use crate::g1::{
    g1_add, g1_affine_from_compressed, g1_affine_in_subgroup, g1_eq, g1_from_affine, g1_msm,
    g1_msm_buckets, g1_mul_scalar, g1_mul_u64, g1_to_affine, G1Affine, G1_GENERATOR, G1_INFINITY,
};
use crate::g2::{
    g2_affine_in_subgroup, g2_eq, g2_from_affine, g2_msm_buckets, g2_mul_scalar, g2_mul_u64,
    g2_to_affine, G2Affine, G2_GENERATOR, G2_INFINITY,
};
use crate::vectors::{
    FP2_CASES, FP_CASES, G1_ADD_CASES, G1_MSM_CASES, G2_ADD_CASES, G2_MSM_CASES,
    MAP_FP2_TO_G2_CASES, MAP_FP_TO_G1_CASES, MSM_GAS_CASES, PAIRING_CASES,
};
use crate::{
    encode_g1, execute, g1_msm_gas, g2_msm_gas, required_gas, InputLimits, G1_ADD_ADDRESS,
    G1_MSM_ADDRESS, G2_ADD_ADDRESS, G2_MSM_ADDRESS, ISTHMUS_LIMITS, JOVIAN_LIMITS,
    MAP_FP2_TO_G2_ADDRESS, MAP_FP_TO_G1_ADDRESS, PAIRING_CHECK_ADDRESS, PRAGUE_LIMITS,
};

fn field(bytes: &[u8; 48]) -> Fp {
    match fp_from_be_bytes(bytes) {
        Some(value) => value,
        None => panic!("vector field element is not canonical"),
    }
}

fn same_48(left: &[u8; 48], right: &[u8; 48]) -> bool {
    let mut index: usize = 0;
    while index < 48 {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn same_128(left: &[u8; 128], right: &[u8; 128]) -> bool {
    let mut index: usize = 0;
    while index < 128 {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn field2(bytes: &[u8; 96]) -> Fp2 {
    let mut low = [0u8; 48];
    let mut high = [0u8; 48];
    let mut index: usize = 0;
    while index < 48 {
        low[index] = bytes[index];
        high[index] = bytes[48 + index];
        index += 1;
    }
    Fp2 { c0: field(&low), c1: field(&high) }
}

fn check_cases(address: u8, cases: &[(&[u8], bool, u64, &[u8])]) {
    let mut index: usize = 0;
    while index < cases.len() {
        let (input, valid, gas, expected) = cases[index];
        let mut output = [0u8; 256];
        let result = execute(address, input, 0xffff_ffff_ffff_ffff, &PRAGUE_LIMITS, &mut output);
        match result {
            Some((used, length)) => {
                assert!(valid);
                assert!(used == gas);
                assert!(length == expected.len());
                let mut position: usize = 0;
                while position < length {
                    assert!(output[position] == expected[position]);
                    position += 1;
                }
                let mut exact = [0u8; 256];
                assert!(execute(address, input, gas, &JOVIAN_LIMITS, &mut exact).is_some());
                assert!(execute(address, input, gas - 1, &PRAGUE_LIMITS, &mut exact).is_none());
            }
            None => assert!(!valid),
        }
        index += 1;
    }
}

#[test]
fn field_arithmetic_matches_python_integers() {
    let mut index: usize = 0;
    while index < FP_CASES.len() {
        let (a_bytes, b_bytes, sum, difference, product, inverse, is_square) = FP_CASES[index];
        let a = field(&a_bytes);
        let b = field(&b_bytes);
        assert!(same_48(&fp_to_be_bytes(&a), &a_bytes));
        assert!(same_48(&fp_to_be_bytes(&fp_add(&a, &b)), &sum));
        assert!(same_48(&fp_to_be_bytes(&fp_sub(&a, &b)), &difference));
        assert!(same_48(&fp_to_be_bytes(&fp_mul(&a, &b)), &product));
        assert!(same_48(&fp_to_be_bytes(&fp_inv(&a)), &inverse));
        match fp_sqrt(&a) {
            Some(root) => {
                assert!(is_square);
                assert!(fp_eq(&fp_square(&root), &a));
            }
            None => assert!(!is_square),
        }
        index += 1;
    }
}

#[test]
fn field_decoding_rejects_the_modulus_and_above() {
    assert!(fp_from_be_bytes(&FP_MODULUS_BE).is_none());
    let mut below = FP_MODULUS_BE;
    below[47] -= 1;
    assert!(fp_from_be_bytes(&below).is_some());
    let mut above = FP_MODULUS_BE;
    above[47] += 1;
    assert!(fp_from_be_bytes(&above).is_none());
    let mut high_limb = FP_MODULUS_BE;
    high_limb[0] += 1;
    high_limb[47] = 0;
    assert!(fp_from_be_bytes(&high_limb).is_none());
    assert!(fp_from_be_bytes(&[0xffu8; 48]).is_none());
    match fp_from_be_bytes(&[0u8; 48]) {
        Some(zero) => assert!(fp_is_zero(&zero)),
        None => panic!("zero is canonical"),
    }
}

#[test]
fn quadratic_extension_matches_python() {
    let mut index: usize = 0;
    while index < FP2_CASES.len() {
        let (a_bytes, b_bytes, product, inverse, square, is_square) = FP2_CASES[index];
        let a = field2(&a_bytes);
        let b = field2(&b_bytes);
        assert!(fp2_eq(&fp2_mul(&a, &b), &field2(&product)));
        assert!(fp2_eq(&fp2_inv(&a), &field2(&inverse)));
        assert!(fp2_eq(&fp2_square(&a), &field2(&square)));
        match fp2_sqrt(&a) {
            Some(root) => {
                assert!(is_square);
                assert!(fp2_eq(&fp2_square(&root), &a));
            }
            None => assert!(!is_square),
        }
        index += 1;
    }
}

#[test]
fn g1_add_matches_oracle() {
    check_cases(G1_ADD_ADDRESS, G1_ADD_CASES);
}

#[test]
fn g1_msm_matches_oracle() {
    check_cases(G1_MSM_ADDRESS, G1_MSM_CASES);
}

#[test]
fn g2_add_matches_oracle() {
    check_cases(G2_ADD_ADDRESS, G2_ADD_CASES);
}

#[test]
fn g2_msm_matches_oracle() {
    check_cases(G2_MSM_ADDRESS, G2_MSM_CASES);
}

#[test]
fn pairing_check_matches_oracle() {
    check_cases(PAIRING_CHECK_ADDRESS, PAIRING_CASES);
}

#[test]
fn map_fp_to_g1_matches_oracle() {
    check_cases(MAP_FP_TO_G1_ADDRESS, MAP_FP_TO_G1_CASES);
}

#[test]
fn map_fp2_to_g2_matches_oracle() {
    check_cases(MAP_FP2_TO_G2_ADDRESS, MAP_FP2_TO_G2_CASES);
}

fn gas_is(result: Option<u64>, expected: u64) -> bool {
    match result {
        Some(gas) => gas == expected,
        None => false,
    }
}

#[test]
fn msm_gas_matches_discount_formula() {
    let mut index: usize = 0;
    while index < MSM_GAS_CASES.len() {
        let (pairs, g1_gas, g2_gas) = MSM_GAS_CASES[index];
        assert!(gas_is(g1_msm_gas(pairs * 160), g1_gas));
        assert!(gas_is(g2_msm_gas(pairs * 288), g2_gas));
        index += 1;
    }
    assert!(g1_msm_gas(0).is_none());
    assert!(g1_msm_gas(161).is_none());
    assert!(g2_msm_gas(287).is_none());
}

fn accepts(address: u8, bytes: usize, limits: &InputLimits) -> bool {
    required_gas(address, bytes, limits).is_some()
}

#[test]
fn base_input_caps_apply_per_fork() {
    assert!(accepts(G1_MSM_ADDRESS, 513760, &ISTHMUS_LIMITS));
    assert!(!accepts(G1_MSM_ADDRESS, 513760 + 160, &ISTHMUS_LIMITS));
    assert!(accepts(G1_MSM_ADDRESS, 513760 + 160, &PRAGUE_LIMITS));
    assert!(accepts(G1_MSM_ADDRESS, 288960, &JOVIAN_LIMITS));
    assert!(!accepts(G1_MSM_ADDRESS, 288960 + 160, &JOVIAN_LIMITS));
    assert!(accepts(G2_MSM_ADDRESS, 488448, &ISTHMUS_LIMITS));
    assert!(!accepts(G2_MSM_ADDRESS, 488448 + 288, &ISTHMUS_LIMITS));
    assert!(accepts(G2_MSM_ADDRESS, 278784, &JOVIAN_LIMITS));
    assert!(!accepts(G2_MSM_ADDRESS, 278784 + 288, &JOVIAN_LIMITS));
    assert!(accepts(PAIRING_CHECK_ADDRESS, 235008, &ISTHMUS_LIMITS));
    assert!(!accepts(PAIRING_CHECK_ADDRESS, 235008 + 384, &ISTHMUS_LIMITS));
    assert!(accepts(PAIRING_CHECK_ADDRESS, 156672, &JOVIAN_LIMITS));
    assert!(!accepts(PAIRING_CHECK_ADDRESS, 156672 + 384, &JOVIAN_LIMITS));
    assert!(!accepts(0x12, 64, &PRAGUE_LIMITS));
    assert!(!accepts(0x0a, 192, &PRAGUE_LIMITS));
}

#[test]
fn scalar_multiplication_methods_agree() {
    let generator = g1_from_affine(&G1_GENERATOR);
    let mut scalar = [0u8; 32];
    let seed_bytes = SEED_MAGNITUDE.to_be_bytes();
    let mut index: usize = 0;
    while index < 8 {
        scalar[24 + index] = seed_bytes[index];
        index += 1;
    }
    assert!(g1_eq(&g1_mul_scalar(&generator, &scalar), &g1_mul_u64(&generator, SEED_MAGNITUDE)));
    let doubled = g1_add(&generator, &generator);
    assert!(g1_eq(&g1_mul_u64(&generator, 2), &doubled));
    assert!(!g1_eq(&generator, &doubled));
    let generator2 = g2_from_affine(&G2_GENERATOR);
    assert!(g2_eq(&g2_mul_scalar(&generator2, &scalar), &g2_mul_u64(&generator2, SEED_MAGNITUDE)));
    assert!(g1_affine_in_subgroup(&G1_GENERATOR));
    assert!(g2_affine_in_subgroup(&G2_GENERATOR));
}

#[test]
fn compressed_generator_round_trips_through_uncompressed_encoding() {
    let encoded = encode_g1(&G1_GENERATOR);
    let mut compressed = [0u8; 48];
    let mut index: usize = 0;
    while index < 48 {
        compressed[index] = encoded[16 + index];
        index += 1;
    }
    compressed[0] |= 0x80;
    let first = match g1_affine_from_compressed(&compressed) {
        Some(point) => point,
        None => panic!("generator x has a point"),
    };
    compressed[0] |= 0x20;
    let second = match g1_affine_from_compressed(&compressed) {
        Some(point) => point,
        None => panic!("generator x has a point"),
    };
    let first_matches = same_128(&encode_g1(&first), &encoded);
    let second_matches = same_128(&encode_g1(&second), &encoded);
    assert!(first_matches != second_matches);
    compressed[0] &= 0x7f;
    assert!(g1_affine_from_compressed(&compressed).is_none());
}

fn mixed_scalar(index: usize) -> [u8; 32] {
    let mut scalar = [0u8; 32];
    let mut state: u64 = 0x9e3779b97f4a7c15u64.wrapping_mul((index as u64) + 1);
    let mut position: usize = 0;
    while position < 32 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        scalar[position] = (state >> 32) as u8;
        position += 1;
    }
    if index % 5 == 3 {
        scalar = [0xffu8; 32];
    }
    if index % 7 == 2 {
        scalar = [0u8; 32];
        scalar[31] = index as u8;
    }
    scalar
}

#[test]
fn bucket_msm_agrees_with_windowed_multiplication_at_every_width() {
    let count: usize = 40;
    let mut points: Vec<G1Affine> = Vec::new();
    let mut points2: Vec<G2Affine> = Vec::new();
    let mut scalars: Vec<[u8; 32]> = Vec::new();
    let mut expected = G1_INFINITY;
    let mut expected2 = G2_INFINITY;
    let mut walker = g1_from_affine(&G1_GENERATOR);
    let mut walker2 = g2_from_affine(&G2_GENERATOR);
    let mut index: usize = 0;
    while index < count {
        let scalar = mixed_scalar(index);
        if index % 9 != 4 {
            walker = g1_mul_u64(&walker, 0x1234_5678_9abc_def1 + (index as u64));
            walker2 = g2_mul_u64(&walker2, 0x0fed_cba9_8765_4321 + (index as u64));
        }
        expected = g1_add(&expected, &g1_mul_scalar(&walker, &scalar));
        expected2 = crate::g2::g2_add(&expected2, &g2_mul_scalar(&walker2, &scalar));
        points.push(g1_to_affine(&walker));
        points2.push(g2_to_affine(&walker2));
        scalars.push(scalar);
        index += 1;
    }
    assert!(g1_eq(&g1_msm(points.as_slice(), scalars.as_slice()), &expected));
    let widths: [usize; 7] = [1, 3, 5, 7, 8, 9, 11];
    let mut choice: usize = 0;
    while choice < widths.len() {
        let width = widths[choice];
        assert!(g1_eq(&g1_msm_buckets(points.as_slice(), scalars.as_slice(), count, width), &expected));
        if width < 8 {
            assert!(g2_eq(&g2_msm_buckets(points2.as_slice(), scalars.as_slice(), count, width), &expected2));
        }
        choice += 1;
    }
}

struct Stream {
    state: u64,
}

impl Stream {
    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }

    fn field(&mut self) -> Fp {
        let mut limbs = [0u64; 6];
        let mut index: usize = 0;
        while index < 6 {
            limbs[index] = self.next();
            index += 1;
        }
        limbs[5] &= 0x0fff_ffff_ffff_ffff;
        crate::fp::fp_from_canonical_limbs(&limbs).unwrap()
    }
}

fn euler(a: &Fp) -> i32 {
    let power = crate::fp::fp_pow(a, &crate::constants::FP_HALF_MODULUS);
    if fp_is_zero(&power) {
        0
    } else if fp_eq(&power, &crate::constants::FP_ONE) {
        1
    } else {
        -1
    }
}

#[test]
fn variable_time_inversion_and_symbols_agree_with_exponentiation() {
    let mut stream = Stream { state: 0x9e37_79b9_7f4a_7c15 };
    let minus_one = fp_sub(&crate::fp::FP_ZERO, &crate::constants::FP_ONE);
    let mut cases: Vec<Fp> = vec![crate::fp::FP_ZERO, crate::constants::FP_ONE, minus_one, Fp { limbs: [1, 0, 0, 0, 0, 0] }];
    let mut index: usize = 0;
    while index < 600 {
        cases.push(stream.field());
        index += 1;
    }
    let mut squares: usize = 0;
    index = 0;
    while index < cases.len() {
        let a = cases[index];
        assert!(fp_eq(&fp_inv(&a), &crate::fp::fp_inv_fermat(&a)));
        let symbol = crate::fp::fp_legendre(&a);
        assert!(symbol == euler(&a));
        if symbol == 1 {
            squares += 1;
        }
        assert!(crate::fp::fp_legendre(&fp_square(&a)) == if fp_is_zero(&a) { 0 } else { 1 });
        let exponent = [stream.next(), stream.next(), stream.next(), stream.next(), stream.next(), stream.next() >> (index % 64)];
        assert!(fp_eq(&crate::fp::fp_pow_window(&a, &exponent), &crate::fp::fp_pow(&a, &exponent)));
        index += 1;
    }
    assert!(squares > 250 && squares < 350);
}

#[test]
fn square_roots_in_the_extension_exist_exactly_for_squares() {
    let mut stream = Stream { state: 0x2545_f491_4f6c_dd1d };
    let mut found: usize = 0;
    let mut index: usize = 0;
    while index < 300 {
        let a = Fp2 { c0: stream.field(), c1: if index % 7 == 0 { crate::fp::FP_ZERO } else { stream.field() } };
        let root = fp2_sqrt(&a);
        let norm = crate::fp2::fp2_norm(&a);
        assert!(root.is_some() == (euler(&norm) >= 0));
        assert!(root.is_some() == crate::fp2::fp2_is_square(&a));
        match root {
            Some(value) => {
                assert!(fp2_eq(&fp2_square(&value), &a));
                found += 1;
            }
            None => {}
        }
        let squared = fp2_square(&a);
        match fp2_sqrt(&squared) {
            Some(value) => assert!(fp2_eq(&fp2_square(&value), &squared)),
            None => panic!("square without a root"),
        }
        index += 1;
    }
    assert!(found > 100 && found < 200);
}
