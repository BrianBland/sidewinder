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

#[test]
fn split_scalars_match_unsplit_multiplication() {
    let mut one = [0u8; 32];
    one[31] = 1;
    let mut scalars = [[0u8; 32], one, crate::constants::SCALAR_MODULUS_BE, [255u8; 32], mixed_scalar(10), mixed_scalar(15)];
    let mut i = 0;
    while i < 12 {
        let a = g1_mul_u64(&g1_from_affine(&G1_GENERATOR), 37 + i);
        let b = g2_mul_u64(&g2_from_affine(&G2_GENERATOR), 53 + i);
        let p = g1_to_affine(&a);
        let q = g2_to_affine(&b);
        let mut j = 0;
        while j < scalars.len() {
            let scalar = scalars[j];
            let left = crate::g1::g1_subgroup_msm(&[p], &[scalar]);
            let right = crate::g2::g2_subgroup_msm(&[q], &[scalar]);
            assert!(g1_eq(&left, &g1_mul_scalar(&a, &scalar)));
            assert!(g2_eq(&right, &g2_mul_scalar(&b, &scalar)));
            scalars[j] = mixed_scalar((i as usize) * 6 + j);
            j += 1;
        }
        let opposite = [p, crate::g1::g1_affine_neg(&p), crate::g1::G1_AFFINE_INFINITY];
        let equal = [q, q, crate::g2::G2_AFFINE_INFINITY];
        let k = [scalars[0], scalars[0], scalars[1]];
        assert!(g1_eq(&crate::g1::g1_subgroup_msm(&opposite, &k), &G1_INFINITY));
        let single = g2_mul_scalar(&b, &k[0]);
        assert!(g2_eq(&crate::g2::g2_subgroup_msm(&equal, &k), &crate::g2::g2_double(&single)));
        i += 1;
    }
}

#[test]
fn full_batches_validate_even_zero_scalar_and_infinity_pairs() {
    let mut i = 0;
    while i < G1_MSM_CASES.len() {
        let (input, valid, _, _) = G1_MSM_CASES[i];
        if input.len() == 160 {
            let mut data = [0u8; 1280];
            data[7 * 160..].copy_from_slice(input);
            assert!(crate::g1_msm_precompile(&data).is_some() == valid);
            data[1248..].copy_from_slice(&[0u8; 32]);
            assert!(crate::g1_msm_precompile(&data).is_some() == valid);
        }
        i += 1;
    }
    i = 0;
    while i < G2_MSM_CASES.len() {
        let (input, valid, _, _) = G2_MSM_CASES[i];
        if input.len() == 288 {
            let mut data = [0u8; 2304];
            data[2 * 288..3 * 288].copy_from_slice(input);
            assert!(crate::g2_msm_precompile(&data).is_some() == valid);
            data[832..864].copy_from_slice(&[0u8; 32]);
            assert!(crate::g2_msm_precompile(&data).is_some() == valid);
        }
        i += 1;
    }
    i = 0;
    while i < PAIRING_CASES.len() {
        let (input, valid, _, _) = PAIRING_CASES[i];
        if input.len() == 384 {
            let mut data = [0u8; 3072];
            data[3 * 384..4 * 384].copy_from_slice(input);
            assert!(crate::pairing_check_precompile(&data).is_some() == valid);
        }
        i += 1;
    }
}

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
#[test]
fn packed_miller_and_cyclotomic_powers_match_scalar_towers() {
    use crate::fp12::{fp12_eq, fp12_square};
    use crate::pairing::{final_exponentiation, miller_loop};
    let mut points = [G1_GENERATOR; 17];
    let mut twists = [G2_GENERATOR; 17];
    for i in 0..17 {
        let k = mixed_scalar(i + 7);
        points[i] = g1_to_affine(&g1_mul_scalar(&g1_from_affine(&G1_GENERATOR), &k));
        twists[i] = g2_to_affine(&g2_mul_scalar(&g2_from_affine(&G2_GENERATOR), &mixed_scalar(i)));
    }
    assert!(crate::batch::g1_valid(points[..8].try_into().unwrap()));
    assert!(crate::batch::g2_valid(twists[..8].try_into().unwrap()));
    for n in [4, 5, 7, 8, 9, 16, 17] {
        let a = final_exponentiation(&miller_loop(&points[..n], &twists[..n]));
        let b = final_exponentiation(&crate::lanes::miller(&points[..n], &twists[..n]));
        assert!(fp12_eq(&a, &b));
        let mut v = a;
        for _ in 0..32 {
            v = fp12_square(&v);
        }
        assert!(fp12_eq(&v, &crate::ifma::cyclotomic_run(&a, 32)));
    }
}

#[test]
fn loose_products_at_twice_the_modulus() {
    use crate::fp::{Fp, fp_add_loose, fp_eq, portable_mul, FP_ZERO};
    let mut limbs = crate::constants::FP_MODULUS;
    limbs[0] -= 1;
    let high = Fp { limbs };
    let loose = fp_add_loose(&high, &high);
    let canonical = fp_add(&high, &high);
    let expected = portable_mul(&canonical, &canonical);
    assert!(fp_eq(&fp_mul(&loose, &loose), &expected));
    assert!(fp_eq(&portable_mul(&loose, &loose), &expected));
    assert!(fp_eq(&fp_mul(&loose, &FP_ZERO), &FP_ZERO));
    assert!(fp_eq(&fp_mul(&high, &crate::fp::fp_inv(&high)), &crate::constants::FP_ONE));
}

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
#[test]
fn independent_lanes_and_montgomery_bounds() {
    use crate::fp::{Fp, fp_add_loose, fp_eq, portable_mul, FP_ZERO};
    use crate::ifma::{Wide, Field};
    let mut limbs = crate::constants::FP_MODULUS;
    limbs[0] -= 1;
    let high = Fp { limbs };
    let mut words = [FP_ZERO; 8];
    words[1] = crate::constants::FP_ONE;
    words[2] = high;
    for i in 3..8 {
        words[i] = fp_add(&words[i-1], &words[i-2]);
    }
    for _ in 0..64 {
        let left = Wide::pack(words);
        let mut others = words;
        others.rotate_left(3);
        let right = Wide::pack(others);
        let (a, b) = left.pair(right, right, right);
        let products = a.unpack();
        let squares = b.unpack();
        let diffs = left.sub(right).unpack();
        for i in 0..8 {
            assert!(fp_eq(&products[i], &portable_mul(&words[i], &others[i])));
            assert!(fp_eq(&squares[i], &portable_mul(&others[i], &others[i])));
            assert!(fp_eq(&diffs[i], &fp_sub(&words[i], &others[i])));
            let sum = fp_add_loose(&words[i], &others[i]);
            assert!(fp_eq(&fp_mul(&sum, &sum), &portable_mul(&sum, &sum)));
            words[i] = fp_add(&squares[i], &crate::constants::FP_ONE);
        }
    }
    let mut twice = fp_add_loose(&high, &high).limbs;
    twice[0] += 1;
    let mut edge = Wide::transpose([Fp { limbs: twice }; 8]);
    let mut expected = Wide::transpose([high; 8]).unpack()[0];
    for _ in 0..9 {
        edge = edge.twice();
        expected = fp_add(&expected, &expected);
    }
    let negative = Wide::pack([FP_ZERO; 8]).sub(edge);
    assert!(fp_eq(&edge.unpack()[0], &expected));
    assert!(fp_eq(&negative.unpack()[0], &fp_sub(&FP_ZERO, &expected)));
    assert!(fp_eq(&edge.mul(negative).unpack()[0], &fp_sub(&FP_ZERO, &portable_mul(&expected, &expected))));
}

#[test]
fn affine_buckets_handle_doubling_cancellation_and_empty_windows() {
    let mut points = [G1_GENERATOR; 129];
    let mut twists = [G2_GENERATOR; 129];
    let mut scalars = [[0u8; 32]; 129];
    let mut i = 0;
    while i < points.len() {
        if i % 4 == 0 {
            points[i] = crate::g1::g1_affine_neg(&G1_GENERATOR);
            twists[i] = crate::g2::g2_affine_neg(&G2_GENERATOR);
        } else if i % 7 == 0 {
            points[i] = crate::g1::G1_AFFINE_INFINITY;
            twists[i] = crate::g2::G2_AFFINE_INFINITY;
        } else if i % 5 == 0 {
            points[i] = g1_to_affine(&g1_mul_u64(&g1_from_affine(&G1_GENERATOR), i as u64));
            twists[i] = g2_to_affine(&g2_mul_u64(&g2_from_affine(&G2_GENERATOR), i as u64));
        }
        scalars[i][31] = 1;
        i += 1;
    }
    let mut round = 0;
    while round < 2 {
        let a = crate::g1::g1_subgroup_msm(&points, &scalars);
        let b = crate::g2::g2_subgroup_msm(&twists, &scalars);
        assert!(g1_eq(&a, &g1_msm_buckets(&points, &scalars, 129, 5)));
        assert!(g2_eq(&b, &g2_msm_buckets(&twists, &scalars, 129, 5)));
        i = 0;
        while i < scalars.len() {
            scalars[i] = mixed_scalar(i);
            i += 1;
        }
        round += 1;
    }
}

#[test]
fn subgroup_windows_match_buckets_through_the_crossover() {
    let mut g1 = [G1_GENERATOR; 16];
    let mut g2 = [G2_GENERATOR; 16];
    let mut scalars = [[0u8; 32]; 16];
    let mut i = 0;
    while i < 16 {
        g1[i] = g1_to_affine(&g1_mul_u64(&g1_from_affine(&G1_GENERATOR), 13 + i as u64));
        g2[i] = g2_to_affine(&g2_mul_u64(&g2_from_affine(&G2_GENERATOR), 19 + i as u64));
        scalars[i] = mixed_scalar(i + 71);
        i += 1;
    }
    scalars[1] = crate::constants::SCALAR_MODULUS_BE;
    scalars[4] = [0u8; 32];
    scalars[7] = [255u8; 32];
    i = 8;
    while i <= 16 {
        let left = crate::g1::g1_subgroup_msm(&g1[..i], &scalars[..i]);
        let right = crate::g2::g2_subgroup_msm(&g2[..i], &scalars[..i]);
        assert!(g1_eq(&left, &g1_msm_buckets(&g1, &scalars, i, 4)));
        assert!(g2_eq(&right, &g2_msm_buckets(&g2, &scalars, i, 4)));
        i += 1;
    }
}

#[test]
fn seed_runs_match_binary_doubling() {
    let mut p = g1_from_affine(&G1_GENERATOR);
    let mut q = g2_from_affine(&G2_GENERATOR);
    let mut i = 0;
    while i < 7 {
        let mut a = p;
        let mut b = q;
        let mut count = 0;
        while count < 63 {
            count += 1;
            a = crate::g1::g1_double(&a);
            b = crate::g2::g2_double(&b);
            if count == 5 || count == 6 || count == 16 || count == 32 || count == 63 {
                assert!(g1_eq(&a, &g1_mul_u64(&p, 1u64 << count)));
                assert!(g2_eq(&b, &g2_mul_u64(&q, 1u64 << count)));
            }
        }
        p = g1_add(&p, &a);
        q = crate::g2::g2_add(&q, &b);
        if i == 5 {
            p = G1_INFINITY;
            q = G2_INFINITY;
        }
        i += 1;
    }
}

#[test]
fn loose_square_at_triple_the_modulus() {
    use crate::fp::{fp_add_loose, fp_mul_loose, reduce_once};
    let mut high = crate::constants::FP_MODULUS;
    high[0] -= 1;
    let a = Fp { limbs: high };
    let triple = fp_add_loose(&fp_add_loose(&a, &a), &a);
    let canonical = fp_add(&fp_add(&a, &a), &a);
    let product = fp_mul_loose(&triple, &triple);
    assert!(fp_eq(&reduce_once(product.limbs), &fp_square(&canonical)));
}
