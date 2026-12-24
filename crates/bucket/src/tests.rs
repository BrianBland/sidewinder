use crate::size::{LARGEST, bucket, depth, first, fitting, last, many, order, pages, skip};
use crate::vectors::{BUCKETS, FITTING, SIZES};

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn sizes_and_buckets_match_exact_arithmetic() {
    for (size, count, skipped) in SIZES.iter() {
        assert_eq!(pages(*size), *count);
        assert_eq!(skip(*size), *skipped);
    }
    for (size, head, expected) in BUCKETS.iter() {
        assert_eq!(bucket(*size, *head), *expected);
    }
    for (wanted, size) in FITTING.iter() {
        assert_eq!(fitting(*wanted), *size);
    }
}

#[test]
fn sizes_rise_by_an_eighth_at_most_and_a_sixteenth_at_least() {
    let mut size = 0u8;
    while size < LARGEST {
        let (small, large) = (pages(size), pages(size + 1));
        assert!(large > small);
        if small >= 8 {
            assert!(large * 8 <= small * 9 && large * 16 >= small * 17, "{} {}", small, large);
        }
        assert!(many(size) >= 1 && many(size) <= 15);
        assert!(1u64 << order(size) >= small && (order(size) == 0 || 1u64 << (order(size) - 1) < small));
        size += 1;
    }
    assert_eq!(pages(LARGEST), 1 << 32);
    assert_eq!(depth(LARGEST), 29);
}

#[test]
fn first_and_last_key_of_every_bucket_bound_it() {
    let mut size = 0u8;
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    while size <= LARGEST {
        let count = pages(size);
        let mut tries = 0;
        while tries < 64 {
            let at = if tries < 16 { tries.min(count - 1) } else if tries < 32 { count - 1 - (tries - 16).min(count - 1) } else { next(&mut state) % count };
            let (low, high) = (first(size, at), last(size, at));
            assert!(low <= high);
            assert_eq!(bucket(size, low), at);
            assert_eq!(bucket(size, high), at);
            if at > 0 {
                assert_eq!(bucket(size, low - 1), at - 1);
            } else {
                assert_eq!(low, 0);
            }
            if at + 1 < count {
                assert_eq!(bucket(size, high + 1), at + 1);
            } else {
                assert_eq!(high, u64::MAX);
            }
            tries += 1;
        }
        size += 1;
    }
}

#[test]
fn a_larger_size_never_sends_a_key_to_a_lower_bucket() {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut round = 0;
    while round < 200_000 {
        let from = (next(&mut state) % 240) as u8;
        let size = from + (next(&mut state) % (240 - from as u64)) as u8;
        let head = if round % 3 == 0 { first(from, next(&mut state) % pages(from)) } else if round % 3 == 1 { last(size, next(&mut state) % pages(size)) } else { next(&mut state) };
        assert!(bucket(from, head) <= bucket(size, head), "{} {} {}", from, size, head);
        assert!(bucket(size, head) < pages(size));
        round += 1;
    }
}

#[test]
fn buckets_follow_the_order_of_keys() {
    let mut state = 0x1234_5678_9abc_def1u64;
    let mut round = 0;
    while round < 200_000 {
        let size = (next(&mut state) % 240) as u8;
        let low = next(&mut state);
        let high = low.saturating_add(next(&mut state) >> (next(&mut state) % 64));
        assert!(bucket(size, low) <= bucket(size, high));
        round += 1;
    }
}
