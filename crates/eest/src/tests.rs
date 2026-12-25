use crate::vectors::{FIXTURES, POST_COUNT};
use crate::{decode_fixture_file, run_post, run_post_by, ForkName, Way};
use u256::U256;

#[test]
fn embedded_fixture_posts_match_expected_roots() {
    let mut posts: usize = 0;
    let mut forks = [0usize; crate::FORKS];
    let mut rejections: usize = 0;
    let mut index: usize = 0;
    while index < FIXTURES.len() {
        let decoded = decode_fixture_file(FIXTURES[index].1);
        assert!(decoded.is_ok(), "{}", FIXTURES[index].0);
        let tests = decoded.unwrap();
        let mut at: usize = 0;
        while at < tests.len() {
            let test = match &tests[at].test {
                Ok(test) => test,
                Err(error) => panic!("{} {}", FIXTURES[index].0, error),
            };
            let mut entry: usize = 0;
            while entry < test.posts.len() {
                let outcome = run_post(test, &test.posts[entry], 0, &evm::NoNatives);
                assert!(outcome.passed, "{} case {} post {}", FIXTURES[index].0, at, entry);
                for haze in 1..4 {
                    let hazed = run_post(test, &test.posts[entry], haze, &evm::NoNatives);
                    assert!(hazed.passed, "{} case {} post {} haze {}", FIXTURES[index].0, at, entry, haze);
                }
                for way in [Way::Absolute, Way::Committed, Way::Traced] {
                    let apart = run_post_by(way, test, &test.posts[entry], 0, &evm::NoNatives);
                    assert!(apart.passed, "{} case {} post {} {:?}", FIXTURES[index].0, at, entry, way);
                }
                if outcome.result.is_err() {
                    rejections += 1;
                }
                forks[test.posts[entry].fork.ordinal()] += 1;
                posts += 1;
                entry += 1;
            }
            at += 1;
        }
        index += 1;
    }
    assert_eq!(posts, POST_COUNT);
    assert!(forks[ForkName::Cancun.ordinal()] > 20);
    assert!(forks[ForkName::Prague.ordinal()] > 20);
    assert!(forks[ForkName::Osaka.ordinal()] > 20);
    assert!(rejections > 10);
}

#[test]
fn perturbed_pre_state_changes_the_root() {
    let mut detected: usize = 0;
    let mut checked: usize = 0;
    let mut index: usize = 0;
    while index < FIXTURES.len() && checked < 12 {
        let mut tests = decode_fixture_file(FIXTURES[index].1).unwrap();
        let test = match &mut tests[0].test {
            Ok(test) => test,
            Err(error) => panic!("{}", error),
        };
        let last = test.pre.len() - 1;
        test.pre[last].balance = test.pre[last].balance.add(U256::ONE);
        let outcome = run_post(test, &test.posts[0], 0, &evm::NoNatives);
        if !outcome.passed && outcome.state_root != test.posts[0].hash {
            detected += 1;
        }
        checked += 1;
        index += 1;
    }
    assert_eq!(detected, checked);
}

#[test]
fn tampered_signature_is_rejected() {
    let mut checked: usize = 0;
    let mut index: usize = 0;
    while index < FIXTURES.len() && checked < 6 {
        let mut tests = decode_fixture_file(FIXTURES[index].1).unwrap();
        let test = match &mut tests[0].test {
            Ok(test) => test,
            Err(error) => panic!("{}", error),
        };
        let accepted = match &test.posts[0].expect_exception {
            Some(_) => false,
            None => true,
        };
        let has_bytes = match &test.posts[0].tx_bytes {
            Some(_) => true,
            None => false,
        };
        if accepted && has_bytes {
            match &mut test.posts[0].tx_bytes {
                Some(raw) => {
                    let position = raw.len() - 1;
                    raw[position] ^= 1;
                }
                None => {}
            }
            let outcome = run_post(test, &test.posts[0], 0, &evm::NoNatives);
            assert!(outcome.result.is_err(), "{}", FIXTURES[index].0);
            checked += 1;
        }
        index += 1;
    }
    assert_eq!(checked, 6);
}

#[test]
fn malformed_fixtures_are_reported() {
    assert!(decode_fixture_file(b"{\"a\":").is_err());
    assert!(decode_fixture_file(b"[]").is_err());
    let missing = decode_fixture_file(b"{\"name\":{\"env\":{}}}").unwrap();
    assert_eq!(missing.len(), 1);
    assert!(missing[0].test.is_err());
    let bytes = FIXTURES[0].1;
    let truncated = &bytes[0..bytes.len() / 2];
    assert!(decode_fixture_file(truncated).is_err());
    let needle = b"\"balance\":\"0x";
    let mut found: usize = 0;
    while found + needle.len() <= bytes.len() && &bytes[found..found + needle.len()] != needle.as_slice() {
        found += 1;
    }
    assert!(found + needle.len() <= bytes.len());
    let mut widened: Vec<u8> = Vec::new();
    widened.extend_from_slice(&bytes[0..found + needle.len()]);
    widened.push(b'1');
    let mut zeros: usize = 0;
    while zeros < 64 {
        widened.push(b'0');
        zeros += 1;
    }
    widened.extend_from_slice(&bytes[found + needle.len()..]);
    let tests = decode_fixture_file(widened.as_slice()).unwrap();
    assert!(tests[0].test.is_err());
    assert!(decode_fixture_file(bytes).unwrap()[0].test.is_ok());
}

#[test]
fn a_fixture_without_signed_bytes_runs_from_its_fields() {
    let mut checked: usize = 0;
    for (name, bytes) in FIXTURES {
        for named in decode_fixture_file(bytes).unwrap().iter_mut() {
            let Ok(test) = &mut named.test else { continue };
            for at in 0..test.posts.len() {
                let post = &test.posts[at];
                let legacy = post.tx_bytes.as_ref().is_some_and(|raw| raw[0] >= 0xc0);
                if !legacy || post.expect_exception.is_some() {
                    continue;
                }
                test.posts[at].tx_bytes = None;
                assert!(run_post(test, &test.posts[at], 0, &evm::NoNatives).passed, "{name}");
                checked += 1;
            }
        }
    }
    assert!(checked >= 6, "{checked}");
}
