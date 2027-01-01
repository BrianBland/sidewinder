use super::calls_vectors::{BASE_CLIENT_ENGINE_METHODS, BASE_ENGINE_CAPABILITIES, CALLS, CUSTOM_ERRORS, FAULTS};
use super::{asked_with, code_in, text};
use crate::answer::{render, INVALID_REQUEST};
use http::Scope;
use crate::{decode_body, Answer, Call, Refusal, INVALID_PARAMS, METHOD_NOT_FOUND};

#[test]
fn calls_are_classified_like_the_python_reference() {
    for (body, valid, notification, echo, _, _) in CALLS.iter().copied().filter(|row| row.0[0] != b'[') {
        match decode_body(Scope::Public, body, 0).calls.pop().unwrap() {
            Call::Open { id, .. } => {
                assert!(valid && notification == id.is_none());
                assert!(id.is_none_or(|id| id == echo));
            }
            Call::Settled(chunks) => {
                let answer = text(chunks);
                if valid && notification {
                    assert!(answer.is_empty());
                    continue;
                }
                assert!((code_in(&answer) == Some(INVALID_REQUEST)) != valid);
                let document = json::Document::parse(&answer).unwrap();
                assert!(document.root().get(b"id").unwrap().raw() == echo);
            }
        }
    }
}

#[test]
fn refusals_match_expected_wire_bytes() {
    for (id, code, expected) in FAULTS.iter().copied() {
        assert!(text(render(id, Answer::Refused(Refusal::of(code)))) == expected);
    }
    for (code, message, expected) in CUSTOM_ERRORS.iter().copied() {
        let message = std::str::from_utf8(message).unwrap();
        assert!(text(render(b"7", Answer::Refused(Refusal::new(code, message)))) == expected);
    }
}

#[test]
fn the_capabilities_are_the_engine_methods_of_the_base_client_that_are_answered() {
    let listed = json::Document::parse(crate::engine::CAPABILITIES).unwrap();
    assert!(listed.root().len() == 7);
    for at in 0..listed.root().len() {
        let name = listed.root().index(at).unwrap().as_str_raw().unwrap();
        assert!(BASE_CLIENT_ENGINE_METHODS.contains(&name) && BASE_ENGINE_CAPABILITIES.contains(&name));
        assert!(asked_with(Scope::Engine, std::str::from_utf8(name).unwrap(), "[7,7,7,7,7,7]").err() == Some(INVALID_PARAMS));
    }
    let listed = json::Document::parse(crate::engine::ETHEREUM_CAPABILITIES).unwrap();
    for at in 0..listed.root().len() {
        let name = std::str::from_utf8(listed.root().index(at).unwrap().as_str_raw().unwrap()).unwrap();
        assert!(asked_with(Scope::EthereumEngine, name, "[7,7,7,7,7,7]").err() == Some(INVALID_PARAMS), "{name}");
        assert!(asked_with(Scope::Ethereum, name, "[]").err() == Some(METHOD_NOT_FOUND), "{name}");
    }
}

#[test]
fn a_batch_is_answered_in_order_within_its_limits() {
    let one = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\"}";
    let silent = "{\"jsonrpc\":\"2.0\",\"method\":\"eth_chainId\"}";
    let batch = format!("[{}]", [one, silent, "7", one].join(","));
    let mut asked = 0;
    let answers = decode_body(Scope::Public, batch.as_bytes(), 4).answered(usize::MAX, |_| {
        asked += 1;
        Answer::Quantity(asked)
    });
    let refused = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}";
    let result = |value: u64| format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"{value:#x}\"}}");
    assert!(text(answers) == format!("[{},{},{}]", result(1), refused, result(3)).into_bytes());
    assert!(code_in(&text(decode_body(Scope::Public, batch.as_bytes(), 3).answered(usize::MAX, |_| Answer::Null))) == Some(INVALID_REQUEST));
    assert!(text(decode_body(Scope::Public, format!("[{silent}]").as_bytes(), 0).answered(usize::MAX, |_| Answer::Null)).is_empty());
    let mut asked = 0;
    let answers = decode_body(Scope::Public, batch.as_bytes(), 0).answered(60, |_| {
        asked += 1;
        Answer::Text(vec![b'a'; 100])
    });
    assert!(asked == 1 && String::from_utf8(text(answers)).unwrap().matches("-32005").count() == 2);
}
