use crate::vectors::{AFTER_THOUSAND_ITERATIONS, CASES, PUBLIC_KEYS};
use crate::{public_key, shared_secret, x25519};

fn same(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    for index in 0..32 {
        difference |= left[index] ^ right[index];
    }
    difference == 0
}

#[test]
fn scalar_multiplication_matches_vectors() {
    for case in CASES {
        let product = x25519(&case.0, &case.1);
        assert!(same(&product, &case.2));
    }
}

#[test]
fn public_keys_match_openssl() {
    for case in PUBLIC_KEYS {
        let derived = public_key(&case.0);
        assert!(same(&derived, &case.1));
    }
}

#[test]
fn shared_secret_refuses_exactly_the_zero_results() {
    let zero = [0u8; 32];
    let mut refused = 0;
    for case in CASES {
        match shared_secret(&case.0, &case.1) {
            Some(shared) => {
                assert!(same(&shared, &case.2));
                assert!(!same(&case.2, &zero));
            }
            None => {
                assert!(same(&case.2, &zero));
                refused += 1;
            }
        }
    }
    assert!(refused >= 6);
}

#[test]
fn both_sides_agree_through_vector_public_keys() {
    let mut index = 0;
    while index + 1 < PUBLIC_KEYS.len() {
        let left = x25519(&PUBLIC_KEYS[index].0, &PUBLIC_KEYS[index + 1].1);
        let right = x25519(&PUBLIC_KEYS[index + 1].0, &PUBLIC_KEYS[index].1);
        assert!(same(&left, &right));
        index += 2;
    }
}

#[test]
fn thousand_iterations_match_rfc7748() {
    let mut k = [0u8; 32];
    k[0] = 9;
    let mut u = k;
    for _ in 0..1000 {
        let next = x25519(&k, &u);
        u = k;
        k = next;
    }
    assert!(same(&k, &AFTER_THOUSAND_ITERATIONS));
}
