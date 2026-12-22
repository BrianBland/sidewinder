use crate::fp::{fp_add, fp_from_be_bytes, fp_mul, fp_neg, fp_square, fp_sub, fp_to_be_bytes};
use crate::vectors::{
    ADD_CASES, ADD_GAS, FP_CASES, MUL_CASES, MUL_GAS, PAIRING_CAP_CASES, PAIRING_CASES, PAIRING_GAS_CASES,
    RULES_GRANITE, RULES_JOVIAN, RULES_UNCAPPED, STATUS_COORDINATE_NOT_IN_FIELD,
    STATUS_INPUT_TOO_LONG, STATUS_INVALID_LENGTH, STATUS_OK, STATUS_POINT_NOT_IN_SUBGROUP,
    STATUS_POINT_NOT_ON_CURVE,
};
use crate::{
    ecadd, ecadd_gas, ecmul, ecmul_gas, ecpairing, ecpairing_gas, ecpairing_with_rules, Error,
    Rules,
};

fn status_of(error: Error) -> u8 {
    match error {
        Error::InputTooLong => STATUS_INPUT_TOO_LONG,
        Error::InvalidLength => STATUS_INVALID_LENGTH,
        Error::CoordinateNotInField => STATUS_COORDINATE_NOT_IN_FIELD,
        Error::PointNotOnCurve => STATUS_POINT_NOT_ON_CURVE,
        Error::PointNotInSubgroup => STATUS_POINT_NOT_IN_SUBGROUP,
    }
}

fn rules_of(code: u8) -> Rules {
    if code == RULES_GRANITE {
        Rules::Granite
    } else if code == RULES_JOVIAN {
        Rules::Jovian
    } else {
        assert!(code == RULES_UNCAPPED);
        Rules::Uncapped
    }
}

fn point_result_matches(result: Result<[u8; 64], Error>, expected: &[u8], status: u8) -> bool {
    match result {
        Ok(bytes) => {
            if status != STATUS_OK || expected.len() != 64 {
                return false;
            }
            let mut i = 0;
            while i < 64 {
                if bytes[i] != expected[i] {
                    return false;
                }
                i += 1;
            }
            true
        }
        Err(error) => status != STATUS_OK && status_of(error) == status,
    }
}

fn pairing_result_matches(result: Result<[u8; 32], Error>, expected: u8, status: u8) -> bool {
    match result {
        Ok(bytes) => {
            if status != STATUS_OK {
                return false;
            }
            let mut i = 0;
            while i < 31 {
                if bytes[i] != 0 {
                    return false;
                }
                i += 1;
            }
            bytes[31] == expected
        }
        Err(error) => status != STATUS_OK && status_of(error) == status,
    }
}

#[test]
fn ecadd_matches_oracle() {
    let mut i = 0;
    while i < ADD_CASES.len() {
        let (name, input, expected, status) = ADD_CASES[i];
        assert!(point_result_matches(ecadd(input), expected, status), "{}", name);
        i += 1;
    }
}

#[test]
fn ecmul_matches_oracle() {
    let mut i = 0;
    while i < MUL_CASES.len() {
        let (name, input, expected, status) = MUL_CASES[i];
        assert!(point_result_matches(ecmul(input), expected, status), "{}", name);
        i += 1;
    }
}

#[test]
fn ecpairing_matches_oracle() {
    let mut i = 0;
    while i < PAIRING_CASES.len() {
        let (name, input, expected, status) = PAIRING_CASES[i];
        assert!(pairing_result_matches(ecpairing(input), expected, status), "{}", name);
        assert!(
            pairing_result_matches(ecpairing_with_rules(input, Rules::Jovian), expected, status),
            "{}",
            name
        );
        i += 1;
    }
}

#[test]
fn ecpairing_input_caps_match_base_rules() {
    let mut i = 0;
    while i < PAIRING_CAP_CASES.len() {
        let (length, rules, status) = PAIRING_CAP_CASES[i];
        let mut input: Vec<u8> = Vec::with_capacity(length);
        let mut j = 0;
        while j < length {
            input.push(0);
            j += 1;
        }
        let result = ecpairing_with_rules(input.as_slice(), rules_of(rules));
        assert!(pairing_result_matches(result, 1, status), "{} {}", length, rules);
        i += 1;
    }
}

#[test]
fn gas_matches_eip_1108() {
    assert!(ecadd_gas() == ADD_GAS);
    assert!(ecmul_gas() == MUL_GAS);
    let mut i = 0;
    while i < PAIRING_GAS_CASES.len() {
        let (length, gas) = PAIRING_GAS_CASES[i];
        assert!(ecpairing_gas(length) == gas, "{}", length);
        i += 1;
    }
}

#[test]
fn field_arithmetic_matches_oracle() {
    let mut index = 0usize;
    while index < FP_CASES.len() {
        let (a_bytes, b_bytes, product, sum, difference) = FP_CASES[index];
        let a = fp_from_be_bytes(a_bytes.as_slice()).unwrap();
        let b = fp_from_be_bytes(b_bytes.as_slice()).unwrap();
        assert!(fp_to_be_bytes(&a) == a_bytes);
        assert!(fp_to_be_bytes(&fp_mul(&a, &b)) == product);
        assert!(fp_to_be_bytes(&fp_mul(&b, &a)) == product);
        assert!(fp_to_be_bytes(&fp_add(&a, &b)) == sum);
        assert!(fp_to_be_bytes(&fp_sub(&a, &b)) == difference);
        assert!(fp_to_be_bytes(&fp_add(&fp_neg(&b), &a)) == difference);
        if a_bytes == b_bytes {
            assert!(fp_to_be_bytes(&fp_square(&a)) == product);
        }
        index += 1;
    }
}

#[test]
fn batch_errors_keep_input_order() {
    let mut i = 0;
    let mut count = 0;
    while i < PAIRING_CASES.len() {
        let (_, input, _, status) = PAIRING_CASES[i];
        if input.len() == 192 && status != STATUS_OK {
            let mut data = [0u8; 1536];
            data[192..384].copy_from_slice(input);
            data[384..416].copy_from_slice(&[255u8; 32]);
            assert!(pairing_result_matches(ecpairing(&data), 0, status));
            count += 1;
        }
        i += 1;
    }
    assert!(count > 10);
}

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
#[test]
fn packed_miller_matches_scalar_for_full_batches_and_tail() {
    use crate::g1::g1_decode;
    use crate::g2::g2_decode;
    use crate::pairing::{miller_pair, multi_miller_loop};
    let mut pairs = Vec::new();
    let mut data = Vec::new();
    for &(_, input, _, status) in PAIRING_CASES {
        if status != STATUS_OK {
            continue;
        }
        for bytes in input.chunks_exact(192) {
            let p = g1_decode(&bytes[..64]).unwrap();
            let q = g2_decode(&bytes[64..]).unwrap();
            if !p.infinity && !q.infinity {
                pairs.push(miller_pair(&p, &q));
                data.extend_from_slice(bytes);
            }
        }
    }
    for n in [3, 4, 7, 8, 9, 16, 17] {
        let mut decoded = Vec::new();
        for chunk in data[..n * 192].chunks(1536) {
            assert!(crate::batch::decode(chunk, &mut decoded));
        }
        decoded.extend_from_slice(&pairs[decoded.len()..n]);
        let a = multi_miller_loop(&mut pairs[..n].to_vec());
        let b = crate::lanes::miller(&mut decoded);
        assert!(crate::fp6::fp6_eq(&a.c0, &b.c0));
        assert!(crate::fp6::fp6_eq(&a.c1, &b.c1));
    }
}

#[test]
fn loose_products_at_twice_the_modulus() {
    use crate::fp::{Fp, fp_add_loose, fp_eq, portable_mul, FP_ZERO};
    let mut limbs = crate::constants::FP_MODULUS;
    limbs[0] -= 1;
    let high = Fp(limbs);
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
    let high = Fp(limbs);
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
    let mut twice = fp_add_loose(&high, &high).0;
    twice[0] += 1;
    let mut edge = Wide::transpose([Fp(twice); 8]);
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

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
#[test]
fn packed_seed_runs_match_full_squares() {
    use crate::fp12::{fp12_conjugate, fp12_frobenius_2, fp12_inv, fp12_mul, fp12_square};
    use crate::g1::g1_decode;
    use crate::g2::g2_decode;
    use crate::pairing::{miller_pair, multi_miller_loop};
    let mut checked = 0;
    for &(_, input, _, status) in PAIRING_CASES {
        if status != STATUS_OK || input.len() < 192 {
            continue;
        }
        let p = g1_decode(&input[..64]).unwrap();
        let q = g2_decode(&input[64..192]).unwrap();
        if p.infinity || q.infinity {
            continue;
        }
        let f = multi_miller_loop(&mut [miller_pair(&p, &q)]);
        let t = fp12_mul(&fp12_conjugate(&f), &fp12_inv(&f));
        let g = fp12_mul(&fp12_frobenius_2(&t), &t);
        let mut a = g;
        for n in 1..10 {
            a = fp12_square(&a);
            let b = crate::ifma::cyclotomic_run(&g, n);
            assert!(crate::fp6::fp6_eq(&a.c0, &b.c0));
            assert!(crate::fp6::fp6_eq(&a.c1, &b.c1));
        }
        checked += 1;
    }
    assert!(checked > 8);
}

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
#[test]
fn prepared_lines_follow_both_inputs() {
    use crate::g1::{g1_decode, g1_encode};
    use crate::g2::g2_decode;
    let mut checked = Vec::new();
    for &(_, input, _, status) in PAIRING_CASES {
        if status != STATUS_OK {
            continue;
        }
        for chunk in input.chunks_exact(192) {
            let mut p = g1_decode(&chunk[..64]).unwrap();
            let q = g2_decode(&chunk[64..]).unwrap();
            if p.infinity || q.infinity || checked.iter().any(|key: &&[u8]| *key == &chunk[64..]) {
                continue;
            }
            checked.push(&chunk[64..]);
            let mut data = chunk.repeat(2);
            assert_eq!(ecpairing(chunk).unwrap()[31], 0);
            assert_eq!(crate::prepared::check(&data), Some(false));
            p.y = fp_neg(&p.y);
            data[192..256].copy_from_slice(&g1_encode(&p));
            assert_eq!(crate::prepared::check(&data), Some(true));
            assert_eq!(ecpairing(&data.repeat(2)).unwrap()[31], 1);
            data[192..256].fill(0);
            assert_eq!(ecpairing(&data).unwrap()[31], 0);
            for byte in [64, 95, 96, 127, 128, 159, 160, 191] {
                data[192 + byte] ^= 1;
                let error = g2_decode(&data[256..]).err().unwrap();
                assert_eq!(ecpairing(&data), Err(error));
                data[192 + byte] ^= 1;
            }
            if checked.len() >= 12 {
                return;
            }
        }
    }
    assert!(checked.len() > 8);
}

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "avx512ifma"))]
#[test]
fn repeated_bases_keep_distinct_scalars_and_signs() {
    use crate::g1::{g1_decode, g1_encode};
    let mut samples = 0;
    for &(_, bytes, expected, status) in MUL_CASES {
        if status != STATUS_OK || bytes.len() < 96 {
            continue;
        }
        let mut p = g1_decode(&bytes[..64]).unwrap();
        if p.infinity {
            continue;
        }
        let mut input = [0u8; 96];
        input[..64].copy_from_slice(&bytes[..64]);
        for _ in 0..8 {
            ecmul(&input).unwrap();
        }
        assert!(point_result_matches(ecmul(bytes), expected, status));
        p.y = fp_neg(&p.y);
        input[..64].copy_from_slice(&g1_encode(&p));
        input[64..].copy_from_slice(&bytes[64..96]);
        for _ in 0..9 {
            let mut negative = g1_decode(&ecmul(&input).unwrap()).unwrap();
            negative.y = fp_neg(&negative.y);
            assert_eq!(g1_encode(&negative), expected);
        }
        samples += 1;
    }
    assert!(samples >= 6);
}
