use chainspec::EthereumFork;
use evm::NoNatives;
use u256::U256;

use crate::vectors::{FIXTURES, POST_COUNT};
use crate::{decode_fixture_file, run_post, StateTest, Way};

fn embedded() -> Vec<(&'static str, StateTest)> {
    FIXTURES.iter().flat_map(|(name, bytes)| decode_fixture_file(bytes).unwrap().into_iter().map(|decoded| (*name, decoded.test.unwrap()))).collect()
}

fn firsts() -> Vec<StateTest> {
    FIXTURES.iter().map(|(_, bytes)| decode_fixture_file(bytes).unwrap().remove(0).test.unwrap()).collect()
}

#[test]
fn embedded_fixture_posts_match_expected_roots() {
    let (mut forks, mut rejections) = (Vec::new(), 0);
    for (name, test) in embedded() {
        for (at, post) in test.posts.iter().enumerate() {
            for way in [Way::Direct, Way::Absolute, Way::Committed, Way::Traced] {
                let outcome = run_post(way, &test, post, &NoNatives);
                assert!(outcome.passed, "{name} post {at} {way:?}");
                rejections += usize::from(way == Way::Direct && outcome.result.is_err());
            }
            forks.push(post.fork);
        }
    }
    assert_eq!(forks.len(), POST_COUNT);
    for wanted in [EthereumFork::Cancun, EthereumFork::Prague, EthereumFork::Osaka] {
        assert!(forks.iter().filter(|fork| **fork == wanted).count() > 20);
    }
    assert!(rejections > 10);
}

#[test]
fn perturbed_pre_state_changes_the_root() {
    for mut test in firsts().into_iter().take(12) {
        let account = test.pre.last_mut().unwrap();
        account.balance = account.balance.add(U256::ONE);
        let outcome = run_post(Way::Direct, &test, &test.posts[0], &NoNatives);
        assert!(!outcome.passed && outcome.state_root != test.posts[0].hash);
    }
}

#[test]
fn tampered_signature_is_rejected() {
    let mut checked = 0;
    for mut test in firsts() {
        let post = &mut test.posts[0];
        let Some(raw) = post.tx_bytes.as_mut().filter(|_| post.expect_exception.is_none()) else { continue };
        *raw.last_mut().unwrap() ^= 1;
        assert!(run_post(Way::Direct, &test, &test.posts[0], &NoNatives).result.is_err());
        checked += 1;
    }
    assert!(checked >= 6);
}

#[test]
fn malformed_fixtures_are_reported() {
    assert!(decode_fixture_file(b"{\"a\":").is_err());
    assert!(decode_fixture_file(b"[]").is_err());
    let missing = decode_fixture_file(b"{\"name\":{\"env\":{}}}").unwrap();
    assert!(missing.len() == 1 && missing[0].test.is_err());
    let text = std::str::from_utf8(FIXTURES[0].1).unwrap();
    assert!(decode_fixture_file(&text.as_bytes()[..text.len() / 2]).is_err());
    let needle = "\"balance\":\"0x";
    let widened = text.replacen(needle, &format!("{needle}1{}", "0".repeat(64)), 1);
    assert!(widened.len() > text.len() && decode_fixture_file(widened.as_bytes()).unwrap()[0].test.is_err());
    assert!(decode_fixture_file(text.as_bytes()).unwrap()[0].test.is_ok());
}

#[test]
fn a_fixture_with_no_case_to_run_or_to_skip_is_an_error() {
    let text = std::str::from_utf8(FIXTURES[0].1).unwrap();
    let (before, rest) = text.split_once("\"post\":{").unwrap();
    let (fork, _) = rest.split_once(':').unwrap();
    let with = |post: &str| decode_fixture_file(format!("{before}\"post\":{post},\"old\":{{{rest}").as_bytes()).unwrap().remove(0).test;
    assert!(with(&format!("{{{fork}:[]}}")).is_err());
    assert!(with(&format!("{{{fork}:{{}},\"London\":[{{}}]}}")).is_err());
    assert!(with("{}").is_err());
    assert!(with("{\"Unheard\":[{}],\"London\":[{}]}").is_err());
    assert_eq!(with("{\"London\":[{},{}]}").unwrap().skipped, [(b"London".to_vec(), 2)]);
}

#[test]
fn a_fixture_without_signed_bytes_runs_from_its_fields() {
    let mut checked = 0;
    for (name, mut test) in embedded() {
        for at in 0..test.posts.len() {
            let post = &mut test.posts[at];
            if post.expect_exception.is_none() && post.tx_bytes.take_if(|raw| raw[0] >= 0xc0).is_some() {
                assert!(run_post(Way::Direct, &test, &test.posts[at], &NoNatives).passed, "{name}");
                checked += 1;
            }
        }
    }
    assert!(checked >= 6, "{checked}");
}
