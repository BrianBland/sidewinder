use crate::consts::LAMBDA;
use crate::compress_pubkey;
use crate::decompress_pubkey;
use crate::ecdh;
use crate::ecdh_compressed;
use crate::ecrecover_precompile;
use crate::field::Fe;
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
