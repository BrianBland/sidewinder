use crate::consts::LAMBDA;
use crate::compress_pubkey;
use crate::decompress_pubkey;
use crate::ecdh;
use crate::ecdh_compressed;
use crate::ecrecover_precompile;
use crate::fast::ecmult as fast_ecmult;
use crate::fast::Ge;
use crate::field::Fe;
use crate::field4::Fe4;
use crate::recover_many;
use crate::group::ecmult;
use crate::group::ecmult_const;
use crate::group::Affine;
use crate::is_low_s;
use crate::public_key;
use crate::recover_address;
use crate::recover_batch;
use crate::recover_pubkey;
use crate::scalar::Scalar;
use crate::sign_recoverable;
use crate::vectors::COMPRESS_CASES;
use crate::vectors::ECDH_CASES;
use crate::vectors::ECDH_POINT_CASES;
use crate::vectors::ECMULT_CASES;
use crate::vectors::FIELD_CASES;
use crate::vectors::FIELD_PARSE_CASES;
use crate::vectors::LOW_S_CASES;
use crate::vectors::MAINNET_CASES;
use crate::vectors::PRECOMPILE_CASES;
use crate::vectors::RECOVER_CASES;
use crate::vectors::SCALAR_CASES;
use crate::vectors::SCALAR_PARSE_CASES;
use crate::vectors::SCALAR_WIDE_CASES;
use crate::vectors::SECRET_CASES;
use crate::vectors::SIGN_CASES;
use crate::vectors::VERIFY_CASES;
use crate::verify;
use crate::RecoverInput;

fn nibble(character: u8) -> u8 {
    if character >= 97 {
        character - 87
    } else {
        character - 48
    }
}

fn decode(text: &str) -> Vec<u8> {
    let characters = text.as_bytes();
    let mut bytes = Vec::new();
    let mut i = 0;
    while i + 1 < characters.len() {
        bytes.push((nibble(characters[i]) << 4) | nibble(characters[i + 1]));
        i += 2;
    }
    bytes
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    let bytes = decode(text);
    assert!(bytes.len() == N);
    let mut array = [0u8; N];
    let mut i = 0;
    while i < N {
        array[i] = bytes[i];
        i += 1;
    }
    array
}

fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut i = 0;
    while i < left.len() {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn field(text: &str) -> Fe {
    let bytes: [u8; 32] = fixed(text);
    match Fe::from_be_bytes(&bytes) {
        Some(value) => value,
        None => panic!(),
    }
}

fn scalar(text: &str) -> Scalar {
    let bytes: [u8; 32] = fixed(text);
    match Scalar::from_be_bytes_checked(&bytes) {
        Some(value) => value,
        None => panic!(),
    }
}

fn field_is(value: &Fe, text: &str) -> bool {
    same(&value.to_be_bytes(), &decode(text))
}

fn scalar_is(value: &Scalar, text: &str) -> bool {
    same(&value.to_be_bytes(), &decode(text))
}

fn matches_optional(actual: &Option<[u8; 64]>, expected: &str) -> bool {
    match actual {
        Some(bytes) => same(bytes, &decode(expected)),
        None => expected.len() == 0,
    }
}

fn matches_optional_address(actual: &Option<[u8; 20]>, expected: &str) -> bool {
    match actual {
        Some(bytes) => same(bytes, &decode(expected)),
        None => expected.len() == 0,
    }
}

#[test]
fn field_arithmetic_matches_oracle() {
    let mut index = 0;
    while index < FIELD_CASES.len() {
        let (a_text, b_text, sum, difference, product, inverse, root) = FIELD_CASES[index];
        let a = field(a_text);
        let b = field(b_text);
        assert!(field_is(&a.add(&b), sum));
        assert!(field_is(&a.sub(&b), difference));
        assert!(field_is(&b.sub(&a).neg(), difference));
        assert!(field_is(&a.mul(&b), product));
        assert!(field_is(&b.mul(&a), product));
        assert!(field_is(&a.inv_var(), inverse));
        assert!(field_is(&a.inv(), inverse));
        if same(a_text.as_bytes(), b_text.as_bytes()) {
            assert!(field_is(&a.sqr(), product));
            assert!(field_is(&a.double(), sum));
        }
        if b.0[1] == 0 && b.0[2] == 0 && b.0[3] == 0 {
            assert!(field_is(&a.mul_word(b.0[0]), product));
        }
        match a.sqrt() {
            Some(value) => assert!(field_is(&value, root)),
            None => assert!(root.len() == 0),
        }
        index += 1;
    }
}

#[test]
fn field_parsing_rejects_values_at_or_above_modulus() {
    let mut index = 0;
    while index < FIELD_PARSE_CASES.len() {
        let (text, valid) = FIELD_PARSE_CASES[index];
        let bytes: [u8; 32] = fixed(text);
        match Fe::from_be_bytes(&bytes) {
            Some(value) => assert!(valid && same(&value.to_be_bytes(), &bytes)),
            None => assert!(!valid),
        }
        index += 1;
    }
}

#[test]
fn scalar_arithmetic_matches_oracle() {
    let mut index = 0;
    while index < SCALAR_CASES.len() {
        let (a_text, b_text, sum, product, inverse, negated) = SCALAR_CASES[index];
        let a = scalar(a_text);
        let b = scalar(b_text);
        assert!(scalar_is(&a.add(&b), sum));
        assert!(scalar_is(&a.mul(&b), product));
        assert!(scalar_is(&b.mul(&a), product));
        assert!(scalar_is(&a.inv_var(), inverse));
        assert!(scalar_is(&a.inv(), inverse));
        assert!(scalar_is(&a.neg(), negated));
        index += 1;
    }
}

#[test]
fn scalar_wide_reduction_matches_oracle() {
    let mut index = 0;
    while index < SCALAR_WIDE_CASES.len() {
        let (wide_text, reduced) = SCALAR_WIDE_CASES[index];
        let bytes: [u8; 64] = fixed(wide_text);
        let mut wide = [0u64; 8];
        let mut i = 0;
        while i < 64 {
            wide[7 - i / 8] = (wide[7 - i / 8] << 8) | (bytes[i] as u64);
            i += 1;
        }
        assert!(scalar_is(&Scalar::from_wide(&wide), reduced));
        index += 1;
    }
}

#[test]
fn scalar_parsing_rejects_values_at_or_above_order() {
    let mut index = 0;
    while index < SCALAR_PARSE_CASES.len() {
        let (text, valid) = SCALAR_PARSE_CASES[index];
        let bytes: [u8; 32] = fixed(text);
        assert!(Scalar::from_be_bytes_checked(&bytes).is_some() == valid);
        index += 1;
    }
}

fn is_short(value: &Scalar) -> bool {
    let size = if value.is_high() { value.neg() } else { *value };
    size.0[2] == 0 && size.0[3] == 0
}

#[test]
fn lambda_split_recombines_into_short_halves() {
    let mut index = 0;
    while index < SCALAR_CASES.len() {
        let (a_text, b_text, _, _, _, _) = SCALAR_CASES[index];
        let texts = [a_text, b_text];
        let mut which = 0;
        while which < 2 {
            let value = scalar(texts[which]);
            let (first, second) = value.split_lambda();
            assert!(is_short(&first));
            assert!(is_short(&second));
            assert!(first.add(&second.mul(&Scalar(LAMBDA))).equals(&value));
            which += 1;
        }
        index += 1;
    }
}

fn point(text: &str) -> Affine {
    let bytes: [u8; 64] = fixed(text);
    match Affine::from_bytes(&bytes) {
        Some(value) => value,
        None => panic!(),
    }
}

#[test]
fn double_multiplication_matches_oracle() {
    let mut index = 0;
    while index < ECMULT_CASES.len() {
        let (na_text, a_text, ng_text, expected) = ECMULT_CASES[index];
        let na = scalar(na_text);
        let ng = scalar(ng_text);
        let a = point(a_text);
        let result = match ecmult(&na, &a, &ng).to_affine_var() {
            Some(value) => Some(value.to_bytes()),
            None => None,
        };
        assert!(matches_optional(&result, expected));
        let fixed_window = match ecmult_const(&a, &na).to_affine() {
            Some(value) => Some(value.to_bytes()),
            None => None,
        };
        let variable = match ecmult(&na, &a, &Scalar::zero()).to_affine_var() {
            Some(value) => Some(value.to_bytes()),
            None => None,
        };
        match variable {
            Some(bytes) => match fixed_window {
                Some(other) => assert!(same(&bytes, &other)),
                None => panic!(),
            },
            None => assert!(fixed_window.is_none()),
        }
        index += 1;
    }
}

#[test]
fn signing_matches_rfc6979_oracle() {
    let mut index = 0;
    while index < SIGN_CASES.len() {
        let (secret_text, msg_text, signature_text, recid, pubkey_text, address_text) = SIGN_CASES[index];
        let secret: [u8; 32] = fixed(secret_text);
        let msg: [u8; 32] = fixed(msg_text);
        match sign_recoverable(&secret, &msg) {
            Some((signature, actual_recid)) => {
                assert!(same(&signature, &decode(signature_text)));
                assert!(actual_recid == recid);
            }
            None => panic!(),
        }
        assert!(matches_optional(&public_key(&secret), pubkey_text));
        let expected_signature: [u8; 64] = fixed(signature_text);
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            r[i] = expected_signature[i];
            s[i] = expected_signature[32 + i];
            i += 1;
        }
        assert!(matches_optional_address(&recover_address(&msg, &r, &s, recid), address_text));
        index += 1;
    }
}

#[test]
fn secrets_outside_the_group_order_are_rejected() {
    let msg = [7u8; 32];
    let mut index = 0;
    while index < SECRET_CASES.len() {
        let (text, valid) = SECRET_CASES[index];
        let secret: [u8; 32] = fixed(text);
        assert!(public_key(&secret).is_some() == valid);
        assert!(sign_recoverable(&secret, &msg).is_some() == valid);
        index += 1;
    }
}

#[test]
fn recovery_matches_oracle() {
    let mut index = 0;
    while index < RECOVER_CASES.len() {
        let (msg_text, r_text, s_text, recid, pubkey_text, address_text) = RECOVER_CASES[index];
        let msg: [u8; 32] = fixed(msg_text);
        let r: [u8; 32] = fixed(r_text);
        let s: [u8; 32] = fixed(s_text);
        assert!(matches_optional(&recover_pubkey(&msg, &r, &s, recid), pubkey_text));
        assert!(matches_optional_address(&recover_address(&msg, &r, &s, recid), address_text));
        index += 1;
    }
}

#[test]
fn batch_recovery_matches_oracle() {
    let mut items = Vec::new();
    let mut index = 0;
    while index < RECOVER_CASES.len() {
        let (msg_text, r_text, s_text, recid, _, _) = RECOVER_CASES[index];
        items.push(RecoverInput { msg_hash: fixed(msg_text), r: fixed(r_text), s: fixed(s_text), recid });
        index += 1;
    }
    let mut out = Vec::new();
    index = 0;
    while index < items.len() {
        out.push(Some([0xeeu8; 20]));
        index += 1;
    }
    recover_batch(&items, &mut out);
    index = 0;
    while index < RECOVER_CASES.len() {
        let (_, _, _, _, _, address_text) = RECOVER_CASES[index];
        assert!(matches_optional_address(&out[index], address_text));
        index += 1;
    }
}

#[test]
fn mainnet_senders_are_recovered() {
    let mut items = Vec::new();
    let mut out = Vec::new();
    let mut index = 0;
    while index < MAINNET_CASES.len() {
        let (hash_text, r_text, s_text, recid, sender) = MAINNET_CASES[index];
        let msg: [u8; 32] = fixed(hash_text);
        let r: [u8; 32] = fixed(r_text);
        let s: [u8; 32] = fixed(s_text);
        assert!(matches_optional_address(&recover_address(&msg, &r, &s, recid), sender));
        assert!(is_low_s(&s));
        items.push(RecoverInput { msg_hash: msg, r, s, recid });
        out.push(None);
        index += 1;
    }
    recover_batch(&items, &mut out);
    index = 0;
    while index < MAINNET_CASES.len() {
        let (_, _, _, _, sender) = MAINNET_CASES[index];
        assert!(matches_optional_address(&out[index], sender));
        index += 1;
    }
}

#[test]
fn verification_matches_oracle() {
    let mut index = 0;
    while index < VERIFY_CASES.len() {
        let (msg_text, signature_text, pubkey_text, valid) = VERIFY_CASES[index];
        let msg: [u8; 32] = fixed(msg_text);
        let signature: [u8; 64] = fixed(signature_text);
        let pubkey: [u8; 64] = fixed(pubkey_text);
        assert!(verify(&msg, &signature, &pubkey) == valid);
        index += 1;
    }
}

#[test]
fn low_s_boundary_matches_oracle() {
    let mut index = 0;
    while index < LOW_S_CASES.len() {
        let (text, low) = LOW_S_CASES[index];
        let s: [u8; 32] = fixed(text);
        assert!(is_low_s(&s) == low);
        index += 1;
    }
}

#[test]
fn shared_secrets_match_oracle() {
    let mut index = 0;
    while index < ECDH_CASES.len() {
        let (secret_text, pubkey_text, expected) = ECDH_CASES[index];
        let secret: [u8; 32] = fixed(secret_text);
        let pubkey: [u8; 64] = fixed(pubkey_text);
        match ecdh(&secret, &pubkey) {
            Some(shared) => assert!(same(&shared, &decode(expected))),
            None => assert!(expected.len() == 0),
        }
        index += 1;
    }
}

#[test]
fn precompile_matches_oracle() {
    let mut index = 0;
    while index < PRECOMPILE_CASES.len() {
        let (input_text, expected) = PRECOMPILE_CASES[index];
        let input = decode(input_text);
        match ecrecover_precompile(&input) {
            Some(output) => assert!(same(&output, &decode(expected))),
            None => assert!(expected.len() == 0),
        }
        index += 1;
    }
}

#[test]
fn compressed_keys_match_oracle() {
    let mut index = 0;
    while index < COMPRESS_CASES.len() {
        let (compressed_text, pubkey_text) = COMPRESS_CASES[index];
        let compressed: [u8; 33] = fixed(compressed_text);
        let decoded = decompress_pubkey(&compressed);
        if pubkey_text.len() == 0 {
            assert!(decoded.is_none());
        } else {
            let pubkey: [u8; 64] = fixed(pubkey_text);
            match decoded {
                Some(value) => assert!(same(&value, &pubkey)),
                None => assert!(false),
            }
            match compress_pubkey(&pubkey) {
                Some(value) => assert!(same(&value, &compressed)),
                None => assert!(false),
            }
        }
        index += 1;
    }
}

#[test]
fn compressed_shared_points_match_oracle() {
    let mut index = 0;
    while index < ECDH_POINT_CASES.len() {
        let (secret_text, pubkey_text, expected_text) = ECDH_POINT_CASES[index];
        let secret: [u8; 32] = fixed(secret_text);
        let pubkey: [u8; 64] = fixed(pubkey_text);
        let expected = decode(expected_text);
        match ecdh_compressed(&secret, &pubkey) {
            Some(value) => assert!(same(&value, &expected)),
            None => assert!(false),
        }
        match ecdh(&secret, &pubkey) {
            Some(value) => assert!(same(&value, &expected[1..])),
            None => assert!(false),
        }
        index += 1;
    }
}

fn loose(text: &str) -> Fe4 {
    let bytes: [u8; 32] = fixed(text);
    match Fe4::from_be_bytes(&bytes) {
        Some(value) => value,
        None => panic!(),
    }
}

fn loose_is(value: &Fe4, text: &str) -> bool {
    same(&value.to_be_bytes(), &decode(text))
}

#[test]
fn loose_field_arithmetic_matches_oracle() {
    let mut index = 0;
    while index < FIELD_CASES.len() {
        let (a_text, b_text, sum, difference, product, inverse, root) = FIELD_CASES[index];
        let a = loose(a_text);
        let b = loose(b_text);
        assert!(loose_is(&a.add(&b), sum));
        assert!(loose_is(&a.sub(&b), difference));
        assert!(loose_is(&a.add(&b.neg()), difference));
        assert!(loose_is(&a.mul(&b), product));
        assert!(loose_is(&b.mul(&a), product));
        assert!(loose_is(&a.inv_var(), inverse));
        assert!(loose_is(&a.add(&b).half().twice(), sum));
        assert!(a.add(&b).sub(&loose(sum)).is_zero());
        if same(a_text.as_bytes(), b_text.as_bytes()) {
            assert!(loose_is(&a.sqr(), product));
        }
        match a.sqrt() {
            Some(value) => {
                assert!(root.len() != 0);
                assert!(loose_is(&value, root) || loose_is(&value.neg(), root));
            }
            None => assert!(root.len() == 0),
        }
        index += 1;
    }
}

fn step(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn random_bytes(state: &mut u64, offset: u64, modulus: u64) -> [u8; 32] {
    let shape = offset + step(state) % modulus;
    let mut bytes = [0u8; 32];
    let mut i = 0;
    while i < 4 {
        let word = match shape {
            0 => 0u64,
            1 => 0xffffffffffffffffu64,
            _ => step(state),
        };
        let chunk = word.to_be_bytes();
        let mut j = 0;
        while j < 8 {
            bytes[i * 8 + j] = chunk[j];
            j += 1;
        }
        i += 1;
    }
    if shape < 2 {
        bytes[31] = step(state) as u8;
        bytes[24] = step(state) as u8;
    }
    bytes
}

#[test]
fn lazy_field_matches_reduced_field_at_high_magnitude() {
    let mut state = 0x9e3779b97f4a7c15u64;
    let mut round = 0;
    while round < 4000 {
        let a_bytes = random_bytes(&mut state, 0, 6);
        let b_bytes = random_bytes(&mut state, 0, 6);
        let a = match Fe::from_be_bytes(&a_bytes) {
            Some(value) => value,
            None => {
                round += 1;
                continue;
            }
        };
        let b = match Fe::from_be_bytes(&b_bytes) {
            Some(value) => value,
            None => {
                round += 1;
                continue;
            }
        };
        let la = Fe4(a.0);
        let lb = Fe4(b.0);
        let left = la.twice().add(&la).sub(&lb).add(&la).add(&lb);
        let right = la.twice().sub(&lb.twice().add(&lb));
        let exact_left = a.double().double();
        let exact_right = a.double().sub(&b.double().add(&b));
        assert!(same(&left.to_be_bytes(), &exact_left.to_be_bytes()));
        assert!(same(&left.mul(&right).to_be_bytes(), &exact_left.mul(&exact_right).to_be_bytes()));
        assert!(same(&right.sqr().to_be_bytes(), &exact_right.sqr().to_be_bytes()));
        assert!(same(&right.sqr_times(3).to_be_bytes(), &exact_right.sqr().sqr().sqr().to_be_bytes()));
        assert!(same(&left.sqr().add(&right).half().to_be_bytes(), &exact_left.sqr().add(&exact_right).mul(&Fe::from_word(2).inv()).to_be_bytes()));
        assert!(left.sub(&right).is_zero() == exact_left.equals(&exact_right));
        round += 1;
    }
}

#[test]
fn fast_double_multiplication_matches_oracle() {
    let mut index = 0;
    while index < ECMULT_CASES.len() {
        let (na_text, a_text, ng_text, expected) = ECMULT_CASES[index];
        let na = scalar(na_text);
        let ng = scalar(ng_text);
        let a = point(a_text);
        let base = Ge::from_limbs4(&a.x.0, &a.y.0);
        let result = match fast_ecmult(&na, &base, &ng).to_ge_var() {
            Some(value) => Some(value.to_bytes()),
            None => None,
        };
        assert!(matches_optional(&result, expected));
        index += 1;
    }
}

fn slow_recover_pubkey(msg_hash: &[u8; 32], r: &[u8; 32], s: &[u8; 32], recid: u8) -> Option<[u8; 64]> {
    if recid > 3 {
        return None;
    }
    let r_scalar = match Scalar::from_be_bytes_nonzero(r) {
        Some(value) => value,
        None => return None,
    };
    let s_scalar = match Scalar::from_be_bytes_nonzero(s) {
        Some(value) => value,
        None => return None,
    };
    let mut x = r_scalar.0;
    if (recid & 2) != 0 {
        if !crate::limbs::less_than4(&x, &crate::consts::FIELD_P_MINUS_N) {
            return None;
        }
        let (sum, _) = crate::limbs::add4(&x, &crate::consts::ORDER_N);
        x = sum;
    }
    let lifted = match Affine::lift_x(&Fe(x), (recid & 1) == 1) {
        Some(value) => value,
        None => return None,
    };
    let z = Scalar::from_be_bytes_reduced(msg_hash);
    let r_inverse = r_scalar.inv();
    let u1 = z.mul(&r_inverse).neg();
    let u2 = s_scalar.mul(&r_inverse);
    match ecmult(&u2, &lifted, &u1).to_affine_var() {
        Some(value) => Some(value.to_bytes()),
        None => None,
    }
}

#[test]
fn fast_recovery_matches_reference_path_on_random_inputs() {
    let mut state = 0x243f6a8885a308d3u64;
    let mut items = Vec::new();
    let mut expected = Vec::new();
    let mut recovered = 0;
    let mut round = 0;
    while round < 3000 {
        let msg = random_bytes(&mut state, 2, 8);
        let r = random_bytes(&mut state, 0, 12);
        let s = random_bytes(&mut state, 0, 12);
        let recid = (step(&mut state) % 5) as u8;
        let slow = slow_recover_pubkey(&msg, &r, &s, recid);
        let fast = recover_pubkey(&msg, &r, &s, recid);
        match slow {
            Some(bytes) => {
                recovered += 1;
                match fast {
                    Some(other) => assert!(same(&bytes, &other)),
                    None => panic!(),
                }
                expected.push(Some(crate::address_of(&bytes)));
            }
            None => {
                assert!(fast.is_none());
                expected.push(None);
            }
        }
        items.push(RecoverInput { msg_hash: msg, r, s, recid });
        round += 1;
    }
    assert!(recovered > 500);
    let many = recover_many(&items);
    assert!(many.len() == expected.len());
    let mut index = 0;
    while index < many.len() {
        match expected[index] {
            Some(address) => match many[index] {
                Some(other) => assert!(same(&address, &other)),
                None => panic!(),
            },
            None => assert!(many[index].is_none()),
        }
        index += 1;
    }
}

#[test]
fn arithmetic_above_the_modulus_agrees_with_the_exact_field() {
    let edges: [u64; 7] = [0, 1, 0x1000003d0, 0x1000003d1, 0xfffffffefffffc2e, 0xfffffffefffffc2f, u64::MAX];
    let mut values: Vec<[u64; 4]> = Vec::new();
    let mut low = 0;
    while low < 7 {
        values.push([edges[low], u64::MAX, u64::MAX, u64::MAX]);
        values.push([edges[low], 0, 0, 0]);
        values.push([u64::MAX, edges[low], u64::MAX, u64::MAX]);
        values.push([edges[low], u64::MAX, u64::MAX, u64::MAX >> 1]);
        low += 1;
    }
    let mut i = 0;
    while i < values.len() {
        let mut j = 0;
        while j < values.len() {
            let (a, b) = (Fe4(values[i]), Fe4(values[j]));
            let (x, y) = (Fe(a.normalize().0), Fe(b.normalize().0));
            assert!(same(&a.add(&b).to_be_bytes(), &x.add(&y).to_be_bytes()));
            assert!(same(&a.sub(&b).to_be_bytes(), &x.sub(&y).to_be_bytes()));
            assert!(same(&a.mul(&b).to_be_bytes(), &x.mul(&y).to_be_bytes()));
            j += 1;
        }
        let (a, x) = (Fe4(values[i]), Fe(Fe4(values[i]).normalize().0));
        assert!(same(&a.sqr().to_be_bytes(), &x.sqr().to_be_bytes()));
        assert!(same(&a.half().twice().to_be_bytes(), &x.to_be_bytes()));
        assert!(same(&a.sqr_times(2).to_be_bytes(), &x.sqr().sqr().to_be_bytes()));
        i += 1;
    }
}

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2"))]
#[path = "kernel_plain.rs"]
mod plain;

#[cfg(all(not(feature = "rattle"), target_arch = "x86_64", target_feature = "adx", target_feature = "bmi2"))]
#[test]
fn adx_matches_portable_limbs_through_carry_chains() {
    use crate::kernel;

    let mut state = 0xe7037ed1a0b428db;
    let mut values = Vec::new();
    for mask in 0..16 {
        for edge in [0, 1, crate::consts::FIELD_COMPLEMENT, crate::consts::FIELD_P[0], u64::MAX] {
            let mut limbs = [edge; 4];
            for i in 0..4 {
                if mask & (1 << i) != 0 {
                    limbs[i] = !edge;
                }
            }
            values.push(limbs);
        }
    }
    for _ in 0..64 {
        values.push([step(&mut state), step(&mut state), step(&mut state), step(&mut state)]);
    }
    for a in &values {
        for b in &values {
            assert_eq!(kernel::add(a, b), plain::add(a, b));
            assert_eq!(kernel::sub(a, b), plain::sub(a, b));
            assert_eq!(kernel::mul(a, b), plain::mul(a, b));
        }
        assert_eq!(kernel::sqr(a), plain::sqr(a));
        for count in [0, 1, 2, 3, 6, 11, 22, 23, 44, 88] {
            assert_eq!(kernel::sqr_times(a, count), plain::sqr_times(a, count));
        }
    }
}
