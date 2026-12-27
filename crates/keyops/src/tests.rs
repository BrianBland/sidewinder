use crate::{KeyOps, Native};

fn bytes<const N: usize>(text: &str) -> [u8; N] {
    let digits = text.as_bytes();
    assert!(digits.len() == 2 * N);
    let mut out = [0u8; N];
    for index in 0..N {
        let pair = core::str::from_utf8(&digits[2 * index..2 * index + 2]).unwrap();
        out[index] = u8::from_str_radix(pair, 16).unwrap();
    }
    out
}

const GENERATOR_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const GENERATOR_Y: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

fn one() -> [u8; 32] {
    let mut secret = [0u8; 32];
    secret[31] = 1;
    secret
}

#[test]
fn the_secret_one_gives_the_generator() {
    let public = Native::public_key(&one()).unwrap();
    assert!(public[..32] == bytes::<32>(GENERATOR_X));
    assert!(public[32..] == bytes::<32>(GENERATOR_Y));
    let compressed = Native::compress(&public).unwrap();
    assert!(compressed[0] == 2);
    assert!(compressed[1..] == bytes::<32>(GENERATOR_X));
    assert!(Native::decompress(&compressed) == Some(public));
    assert!(Native::ecdh(&one(), &public) == Some(compressed));
    assert!(Native::public_key(&[0u8; 32]).is_none());
}

#[test]
fn a_signature_holds_for_its_digest_and_key_only() {
    let secret = bytes::<32>("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");
    let public = Native::public_key(&secret).unwrap();
    let digest = [7u8; 32];
    let signature = Native::sign(&secret, &digest).unwrap();
    let mut s_half = [0u8; 32];
    s_half.copy_from_slice(&signature[32..]);
    assert!(Native::is_low_s(&s_half));
    assert!(!Native::is_low_s(&[0xff; 32]));
    assert!(Native::verify(&digest, &signature, &public));
    assert!(!Native::verify(&[8u8; 32], &signature, &public));
    let generator = Native::public_key(&one()).unwrap();
    assert!(!Native::verify(&digest, &signature, &generator));
    let mut changed = signature;
    changed[5] ^= 1;
    assert!(!Native::verify(&digest, &changed, &public));
}

#[test]
fn a_recoverable_signature_gives_back_its_key_and_address() {
    let digest = [9u8; 32];
    let (signature, recovery_id) = Native::sign_recoverable(&one(), &digest).unwrap();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&signature[..32]);
    s.copy_from_slice(&signature[32..]);
    let generator = Native::public_key(&one()).unwrap();
    assert!(Native::recover_public_key(&digest, &r, &s, recovery_id) == Some(generator));
    let address = bytes::<20>("7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    assert!(Native::recover_address(&digest, &r, &s, recovery_id) == Some(address));
    let item = crate::RecoverInput { msg_hash: digest, r, s, recid: recovery_id };
    assert_eq!(Native::recover_many(&[item]), vec![Some(address)]);
    assert!(Native::recover_address(&digest, &r, &s, recovery_id ^ 1) != Some(address));
    assert!(Native::recover_address(&[8u8; 32], &r, &s, recovery_id) != Some(address));
    assert!(Native::verify(&digest, &signature, &generator));
}

#[test]
fn the_shared_point_of_the_secret_one_is_the_other_key() {
    let secret = bytes::<32>("b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");
    let public = Native::public_key(&secret).unwrap();
    let mut x = [0u8; 32];
    x.copy_from_slice(&public[..32]);
    assert!(Native::ecdh_x(&one(), &public) == Some(x));
    let generator = Native::public_key(&one()).unwrap();
    assert!(Native::ecdh_x(&secret, &generator) == Some(x));
    assert!(Native::ecdh_x(&[0u8; 32], &public).is_none());
}

#[test]
fn x25519_agrees_with_rfc_7748() {
    let alice = bytes::<32>("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob = bytes::<32>("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let alice_public = Native::x25519_public(&alice);
    let bob_public = Native::x25519_public(&bob);
    assert!(alice_public == bytes::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    assert!(bob_public == bytes::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    let shared = bytes::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert!(Native::x25519_shared(&alice, &bob_public) == Some(shared));
    assert!(Native::x25519_shared(&bob, &alice_public) == Some(shared));
    assert!(Native::x25519_shared(&alice, &[0u8; 32]).is_none());
}
