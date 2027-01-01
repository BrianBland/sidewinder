use super::*;

#[cfg(all(
    target_arch = "x86_64",
    target_feature = "avx2",
    target_feature = "avx512f",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2",
))]
#[path = "tests/differential.rs"]
mod differential;

fn conversions(lanes: [u64; 4]) {
    let bytes: [u8; 32] = core::array::from_fn(|i| (lanes[i / 8] >> (i % 8 * 8)) as u8);
    let word = from_words(lanes);
    assert_eq!(to_words(word), lanes, "from_words/to_words");
    assert_eq!(to_bytes(word), bytes, "to_bytes");
    assert_eq!(to_words(from_bytes(bytes)), lanes, "from_bytes");
    assert_eq!(to_words(from_low(lanes[0])), [lanes[0], 0, 0, 0], "from_low");
    assert_eq!(to_low(word), lanes[0], "to_low");
}

#[test]
fn lane_order_and_wraparound() {
    use crate::vectors::*;

    let a = from_words(A);
    let b = from_words(B);
    assert_eq!(to_words(add_epi64(a, b)), ADDED);
    assert_eq!(to_words(mask_sub_epi64(a, MASK, a, b)), MASKED_SUBTRACTED);
    assert_eq!(cmplt_epu64_mask(a, b), LESS);
    assert_eq!(to_words(permute4x64_epi64::<27>(a)), REVERSED);
    conversions([u64::MAX, 2, 0x1234_5678, 0]);
}
