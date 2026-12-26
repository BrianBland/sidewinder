use crate::vectors::{BASE_CLIENT_ENGINE_METHODS, BASE_ENGINE_CAPABILITIES, CALLS, CUSTOM_ERRORS, FAULTS, RESPONSES};
use crate::{
    begin_request, begin_result, end_request, end_result, parse_call, parse_response, write_error, write_fault, Fault,
    Method, Namespace, Outcome, INVALID_REQUEST, METHODS,
};
use json::{Document, Kind, Writer};

fn contains(list: &[&[u8]], name: &[u8]) -> bool {
    let mut index: usize = 0;
    while index < list.len() {
        if list[index] == name {
            return true;
        }
        index += 1;
    }
    false
}

#[test]
fn calls_are_classified_like_the_python_reference() {
    let mut index: usize = 0;
    while index < CALLS.len() {
        let (text, valid, notification, echo, name, params_kind) = CALLS[index];
        let document = Document::parse(text).unwrap();
        match parse_call(document.root()) {
            Ok(call) => {
                assert!(valid);
                assert!(call.id.is_notification() == notification);
                assert!(call.id.raw_or_null() == echo);
                assert!(call.method.str_equals(name));
                let mut unescaped: Vec<u8> = Vec::new();
                assert!(call.method.unescape_into(&mut unescaped));
                assert!(unescaped.as_slice() == name);
                let kind: u8 = match call.params {
                    None => 0,
                    Some(params) => {
                        if params.kind() == Kind::Array {
                            1
                        } else {
                            2
                        }
                    }
                };
                assert!(kind == params_kind);
            }
            Err(fault) => {
                assert!(!valid);
                assert!(fault.id == echo);
                assert!(fault.code == INVALID_REQUEST);
            }
        }
        index += 1;
    }
}

#[test]
fn fault_responses_match_expected_wire_bytes() {
    let mut index: usize = 0;
    while index < FAULTS.len() {
        let (id, code, expected) = FAULTS[index];
        let mut writer = Writer::new();
        write_fault(&mut writer, &Fault { id, code });
        assert!(writer.as_slice() == expected);
        index += 1;
    }
}

#[test]
fn custom_errors_match_python_json_encoding() {
    let mut index: usize = 0;
    while index < CUSTOM_ERRORS.len() {
        let (code, message, expected) = CUSTOM_ERRORS[index];
        let mut writer = Writer::new();
        write_error(&mut writer, b"7", code, message);
        assert!(writer.as_slice() == expected);
        index += 1;
    }
}

#[test]
fn responses_from_python_are_understood() {
    let mut index: usize = 0;
    while index < RESPONSES.len() {
        let (text, id, is_result, code, message, result) = RESPONSES[index];
        let document = Document::parse(text).unwrap();
        let response = parse_response(document.root()).unwrap();
        assert!(response.id == id);
        match response.outcome {
            Outcome::Result(value) => {
                assert!(is_result);
                assert!(value.raw() == result);
            }
            Outcome::Error { code: seen_code, message: seen_message } => {
                assert!(!is_result);
                assert!(seen_code == code);
                assert!(seen_message.str_equals(message));
            }
        }
        index += 1;
    }
}

#[test]
fn written_results_and_requests_parse_back() {
    let mut writer = Writer::new();
    writer.begin_array();
    begin_result(&mut writer, b"\"k\"");
    writer.quantity_u64(8453);
    end_result(&mut writer);
    begin_request(&mut writer, 42, Method::EthChainId.name());
    writer.begin_array();
    writer.end_array();
    end_request(&mut writer);
    writer.end_array();
    let document = Document::parse(writer.as_slice()).unwrap();
    let root = document.root();
    assert!(root.len() == 2);
    let response = parse_response(root.index(0).unwrap()).unwrap();
    assert!(response.id == b"\"k\"");
    match response.outcome {
        Outcome::Result(value) => assert!(value.str_equals(b"0x2105")),
        Outcome::Error { code: _, message: _ } => assert!(false),
    }
    let call = parse_call(root.index(1).unwrap()).ok().unwrap();
    assert!(call.id.raw_or_null() == b"42");
    assert!(Method::from_value(call.method) == Some(Method::EthChainId));
    assert!(call.params.unwrap().len() == 0);
}

#[test]
fn responses_with_both_or_neither_member_are_rejected() {
    let both = Document::parse(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1,\"error\":{\"code\":1,\"message\":\"m\"}}").unwrap();
    assert!(parse_response(both.root()).is_none());
    let neither = Document::parse(b"{\"jsonrpc\":\"2.0\",\"id\":1}").unwrap();
    assert!(parse_response(neither.root()).is_none());
    let fractional = Document::parse(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":1.5,\"message\":\"m\"}}").unwrap();
    assert!(parse_response(fractional.root()).is_none());
}

#[test]
fn engine_method_names_exist_in_the_base_client_and_capabilities() {
    let mut index: usize = 0;
    let mut engine_methods: usize = 0;
    while index < METHODS.len() {
        let method = METHODS[index];
        if method.namespace() == Namespace::Engine && !method.only_on_ethereum() {
            engine_methods += 1;
            assert!(contains(BASE_CLIENT_ENGINE_METHODS, method.name()));
            if method != Method::EngineExchangeCapabilities {
                assert!(contains(BASE_ENGINE_CAPABILITIES, method.name()));
            }
        }
        index += 1;
    }
    assert!(engine_methods == 8);
}

#[test]
fn method_lookup_is_exact() {
    let mut index: usize = 0;
    while index < METHODS.len() {
        let method = METHODS[index];
        let name = method.name();
        assert!(Method::from_name(name) == Some(method));
        assert!(Method::from_name(&name[0..name.len() - 1]).is_none());
        let mut longer: Vec<u8> = Vec::new();
        longer.extend_from_slice(name);
        longer.push(b'0');
        assert!(Method::from_name(longer.as_slice()).is_none());
        let mut swapped: Vec<u8> = Vec::new();
        swapped.extend_from_slice(name);
        swapped[0] = swapped[0] ^ 0x20;
        assert!(Method::from_name(swapped.as_slice()).is_none());
        index += 1;
    }
    let escaped = Document::parse(b"\"engine_getPayload\\u00565\"").unwrap();
    assert!(Method::from_value(escaped.root()) == Some(Method::EngineGetPayloadV5));
}

#[test]
fn an_error_code_of_a_response_has_at_most_eighteen_digits() {
    let cases: [(&str, Option<i64>); 5] = [
        ("999999999999999999", Some(999_999_999_999_999_999)),
        ("-999999999999999999", Some(-999_999_999_999_999_999)),
        ("-0", Some(0)),
        ("1000000000000000000", None),
        ("1.5", None),
    ];
    for (code, expected) in cases {
        let text = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{{\"code\":{code},\"message\":\"m\"}}}}");
        let document = Document::parse(text.as_bytes()).unwrap();
        let seen = match parse_response(document.root()) {
            Some(response) => match response.outcome {
                Outcome::Error { code, .. } => Some(code),
                Outcome::Result(_) => None,
            },
            None => None,
        };
        assert!(seen == expected, "{code}");
    }
}
