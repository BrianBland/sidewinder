use beacon::signature::compressed;
use beacon::signature::hash_to_curve;
use bls12_381::g2::g2_affine_from_compressed;
use bls12_381::g2::g2_from_affine;
use bls12_381::g2::g2_mul_u64;
use bls12_381::g2::g2_to_affine;

use crate::batch;
use crate::batch::Factors;
use crate::tests::model::secret;

fn signed_by(signers: &[u64], root: &[u8; 32]) -> [u8; 96] {
    let total: u64 = signers.iter().map(|signer| secret(*signer)).sum();
    compressed(&g2_to_affine(&g2_mul_u64(&g2_from_affine(&hash_to_curve(root)), total)))
}

#[test]
fn a_point_of_the_curve_outside_the_subgroup_is_no_signature() {
    let mut on_curve = 0;
    for mark in 1..=80u8 {
        let mut bytes = [0u8; 96];
        bytes[0] = 0x80 | if mark % 2 == 0 { 0x20 } else { 0 };
        bytes[95] = mark;
        bytes[47] = mark / 3;
        if g2_affine_from_compressed(&bytes).is_some() {
            on_curve += 1;
            assert!(batch::signature_point(&bytes).is_none(), "x = {}", mark);
        }
    }
    assert!(on_curve >= 20, "only {} points on the curve", on_curve);
    let real = signed_by(&[5], &[9u8; 32]);
    assert!(batch::signature_point(&real).is_some());
    let mut nothing = [0u8; 96];
    nothing[0] = 0xc0;
    assert!(g2_affine_from_compressed(&nothing).is_some());
    assert!(batch::signature_point(&nothing).is_none());
}

#[test]
fn a_batch_of_any_size_finds_exactly_the_sets_that_do_not_hold() {
    use bls12_381::g1::g1_from_affine;
    use bls12_381::g1::g1_mul_u64;
    use bls12_381::g1::G1_GENERATOR;
    let set = |signer: u64, message: u8, by: u64| crate::claim::SignatureSet {
        key: g1_mul_u64(&g1_from_affine(&G1_GENERATOR), secret(signer)),
        message: [message; 32],
        signature: signed_by(&[by], &[message; 32]),
        reason: "bad",
    };
    for count in [1u64, 7, 8, 9, 20] {
        let good: Vec<crate::claim::SignatureSet> = (0..count).map(|at| set(at, (at % 3) as u8, at)).collect();
        assert!(batch::verify(&good, &mut Factors::new([count as u8; 32])).iter().all(|holds| *holds), "{count}");
        for bad in [0, count / 2, count - 1] {
            let mut sets = good.clone();
            sets[bad as usize] = set(bad, 1, bad + 1);
            let held = batch::verify(&sets, &mut Factors::new([bad as u8; 32]));
            assert!(held.iter().enumerate().all(|(at, holds)| *holds == (at as u64 != bad)), "{count} {bad}");
        }
    }
    let mut swapped = vec![set(1, 5, 2), set(2, 5, 1)];
    swapped.extend((3..12).map(|at| set(at, 5, at)));
    let held = batch::verify(&swapped, &mut Factors::new([3; 32]));
    assert!(!held[0] && !held[1] && held[2..].iter().all(|holds| *holds));
}
