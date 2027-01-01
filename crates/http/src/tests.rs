mod connection;
mod jwt;
mod jwt_vectors;
mod server;
mod vectors;
mod ws;
mod ws_vectors;

use self::vectors::{CLIENT_REQUESTS, HOST, REQUESTS, RESPONSES};
use crate::{
    has_token, parse_request, parse_response, status_for_error, write_request, write_response, Error, Headers,
    Limits, Method, Span, DEFAULT_LIMITS,
};

fn joined(input: &[u8], headers: &Headers) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for header in headers.0.iter() {
        out.extend_from_slice(header.name.of(input));
        out.push(0);
        out.extend_from_slice(header.value.of(input));
        out.push(0);
    }
    out
}

fn split_joined(joined_headers: &[u8]) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut start: usize = 0;
    let mut index: usize = 0;
    while index < joined_headers.len() {
        if joined_headers[index] == 0 {
            parts.push(&joined_headers[start..index]);
            start = index + 1;
        }
        index += 1;
    }
    parts
}

#[test]
fn requests_from_python_client_parse_as_python_server_sees_them() {
    let mut index: usize = 0;
    while index < REQUESTS.len() {
        let (wire, method, target, headers, body, keep_alive) = REQUESTS[index];
        let request = parse_request(wire, &DEFAULT_LIMITS).unwrap().unwrap();
        assert!(request.target.of(wire) == target);
        assert!(joined(wire, &request.headers).as_slice() == headers);
        assert!(request.body.of(wire) == body);
        assert!(request.keep_alive == keep_alive);
        assert!(request.total_len == wire.len());
        index += 1;
    }
}

#[test]
fn method_classification_agrees_with_method_text() {
    let mut index: usize = 0;
    while index < REQUESTS.len() {
        let (wire, method, _, _, _, _) = REQUESTS[index];
        let request = parse_request(wire, &DEFAULT_LIMITS).unwrap().unwrap();
        let expected: &[u8] = match request.method {
            Method::Get => b"GET",
            Method::Post => b"POST",
            Method::Options => b"OPTIONS",
            Method::Other => method,
        };
        assert!(expected == method);
        assert!(request.method != Method::Other || ![&b"GET"[..], b"POST", b"OPTIONS"].contains(&method));
        index += 1;
    }
}

#[test]
fn every_strict_prefix_of_a_request_is_incomplete() {
    let mut index: usize = 0;
    while index < REQUESTS.len() {
        let (wire, _, _, _, _, _) = REQUESTS[index];
        let mut length: usize = 0;
        while length < wire.len() {
            assert!(parse_request(&wire[0..length], &DEFAULT_LIMITS).unwrap().is_none());
            length += 1;
        }
        index += 1;
    }
}

#[test]
fn pipelined_requests_are_consumed_one_at_a_time() {
    let mut stream: Vec<u8> = Vec::new();
    let mut index: usize = 0;
    while index < REQUESTS.len() {
        stream.extend_from_slice(REQUESTS[index].0);
        index += 1;
    }
    let mut position: usize = 0;
    index = 0;
    while index < REQUESTS.len() {
        let (wire, _, target, headers, body, _) = REQUESTS[index];
        let rest = &stream[position..];
        let request = parse_request(rest, &DEFAULT_LIMITS).unwrap().unwrap();
        assert!(request.total_len == wire.len());
        assert!(request.target.of(rest) == target);
        assert!(joined(rest, &request.headers).as_slice() == headers);
        assert!(request.body.of(rest) == body);
        position += request.total_len;
        index += 1;
    }
    assert!(position == stream.len());
}

#[test]
fn header_lookup_ignores_case() {
    let (wire, _, _, _, _, _) = REQUESTS[1];
    let request = parse_request(wire, &DEFAULT_LIMITS).unwrap().unwrap();
    assert!(request.headers.value(wire, b"authorization") == Some(b"Bearer aaa.bbb.ccc".as_slice()));
    assert!(request.headers.value(wire, b"AUTHORIZATION") == Some(b"Bearer aaa.bbb.ccc".as_slice()));
    assert!(request.headers.value(wire, b"authorizatio").is_none());
}

#[test]
fn written_requests_match_python_client_bytes() {
    let mut index: usize = 0;
    while index < CLIENT_REQUESTS.len() {
        let (method, target, headers, body, wire) = CLIENT_REQUESTS[index];
        let parts = split_joined(headers);
        let mut pairs: Vec<(&[u8], &[u8])> = Vec::new();
        let mut part: usize = 0;
        while part + 1 < parts.len() {
            pairs.push((parts[part], parts[part + 1]));
            part += 2;
        }
        let mut out: Vec<u8> = Vec::new();
        write_request(&mut out, method, target, HOST, pairs.as_slice(), body);
        assert!(out.as_slice() == wire);
        index += 1;
    }
}

#[test]
fn written_responses_match_python_server_bytes() {
    let mut index: usize = 0;
    while index < RESPONSES.len() {
        let (wire, status, content_type, body, keep_alive, _, _, _) = RESPONSES[index];
        let mut out: Vec<u8> = Vec::new();
        write_response(&mut out, status, content_type, &[], body, keep_alive);
        assert!(out.as_slice() == wire);
        index += 1;
    }
}

#[test]
fn responses_parse_as_python_client_sees_them() {
    let mut index: usize = 0;
    while index < RESPONSES.len() {
        let (wire, status, _, body, _, _, headers, keep_alive) = RESPONSES[index];
        let response = parse_response(wire, &DEFAULT_LIMITS).unwrap().unwrap();
        assert!(response.status == status);
        assert!(joined(wire, &response.headers).as_slice() == headers);
        assert!(response.body.of(wire) == body);
        assert!(response.keep_alive == keep_alive);
        assert!(response.total_len == wire.len());
        let mut length: usize = 0;
        while length < wire.len() {
            assert!(parse_response(&wire[0..length], &DEFAULT_LIMITS).unwrap().is_none());
            length += 7;
        }
        index += 1;
    }
}

fn request_error(wire: &[u8]) -> Option<Error> {
    match parse_request(wire, &DEFAULT_LIMITS) {
        Ok(_) => None,
        Err(error) => Some(error),
    }
}

#[test]
fn malformed_requests_are_rejected() {
    assert!(request_error(b"\r\n\r\n") == Some(Error::BadRequestLine));
    assert!(request_error(b"GET /\r\n\r\n") == Some(Error::BadRequestLine));
    assert!(request_error(b"GET  / HTTP/1.1\r\n\r\n") == Some(Error::BadRequestLine));
    assert!(request_error(b"G(T / HTTP/1.1\r\n\r\n") == Some(Error::BadRequestLine));
    assert!(request_error(b"GET /a\x00b HTTP/1.1\r\n\r\n") == Some(Error::BadRequestLine));
    assert!(request_error(b"GET / HTTP/2.0\r\n\r\n") == Some(Error::BadVersion));
    assert!(request_error(b"GET / HTTP/1.1 \r\n\r\n") == Some(Error::BadVersion));
    assert!(request_error(b"GET / http/1.1\r\n\r\n") == Some(Error::BadVersion));
    assert!(request_error(b"GET / HTTP/1.1\r\nHost : a\r\n\r\n") == Some(Error::BadHeader));
    assert!(request_error(b"GET / HTTP/1.1\r\n: a\r\n\r\n") == Some(Error::BadHeader));
    assert!(request_error(b"GET / HTTP/1.1\r\nHost\r\n\r\n") == Some(Error::BadHeader));
    assert!(request_error(b"GET / HTTP/1.1\r\nA: b\r\n folded\r\n\r\n") == Some(Error::BadHeader));
    assert!(request_error(b"GET / HTTP/1.1\r\nA: b\nB: c\r\n\r\n") == Some(Error::BadHeader));
    assert!(request_error(b"GET / HTTP/1.1\r\nA: b\rc\r\n\r\n") == Some(Error::BadHeader));
    assert!(request_error(b"POST / HTTP/1.1\r\nContent-Length: 1x\r\n\r\n") == Some(Error::BadContentLength));
    assert!(request_error(b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n") == Some(Error::BadContentLength));
    assert!(request_error(b"POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n") == Some(Error::BadContentLength));
    assert!(request_error(b"POST / HTTP/1.1\r\nContent-Length:\r\n\r\n") == Some(Error::BadContentLength));
    assert!(
        request_error(b"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n") == Some(Error::BadContentLength)
    );
    assert!(request_error(b"POST / HTTP/1.1\r\nContent-Length: 999999999999999999\r\n\r\n") == Some(Error::BodyTooLarge));
    assert!(request_error(b"POST / HTTP/1.1\r\nContent-Length: 1000000000000000000\r\n\r\n") == Some(Error::BadContentLength));
    assert!(
        request_error(b"POST / HTTP/1.1\r\nContent-Length: 1\r\ncontent-length: 2\r\n\r\nab")
            == Some(Error::ConflictingContentLength)
    );
    assert!(
        request_error(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            == Some(Error::UnsupportedTransferEncoding)
    );
    assert!(
        request_error(b"POST / HTTP/1.1\r\nContent-Length: 300000000\r\n\r\n") == Some(Error::BodyTooLarge)
    );
}

#[test]
fn repeated_equal_content_length_is_accepted() {
    let wire = b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nab";
    let request = parse_request(wire, &DEFAULT_LIMITS).unwrap().unwrap();
    assert!(request.body.of(wire) == b"ab");
}

#[test]
fn limits_are_enforced_at_the_boundary() {
    let wire = b"POST /abc HTTP/1.1\r\nA: 1\r\nB: 2\r\nContent-Length: 4\r\n\r\nbody";
    let head_len = wire.len() - 4;
    let exact = Limits { max_head_bytes: head_len, max_headers: 3, max_body_bytes: 4 };
    assert!(parse_request(wire, &exact).unwrap().is_some());
    let short_head = Limits { max_head_bytes: head_len - 1, max_headers: 3, max_body_bytes: 4 };
    assert!(parse_request(wire, &short_head).err() == Some(Error::HeadTooLarge));
    let few_headers = Limits { max_head_bytes: head_len, max_headers: 2, max_body_bytes: 4 };
    assert!(parse_request(wire, &few_headers).err() == Some(Error::TooManyHeaders));
    let small_body = Limits { max_head_bytes: head_len, max_headers: 3, max_body_bytes: 3 };
    assert!(parse_request(wire, &small_body).err() == Some(Error::BodyTooLarge));
    let endless = [b'a'; 64];
    let tiny = Limits { max_head_bytes: 64, max_headers: 3, max_body_bytes: 4 };
    assert!(parse_request(&endless[0..63], &tiny).unwrap().is_none());
    assert!(parse_request(&endless, &tiny).err() == Some(Error::HeadTooLarge));
}

#[test]
fn a_header_beyond_the_limit_is_an_error() {
    let mut wire: Vec<u8> = Vec::new();
    wire.extend_from_slice(b"GET / HTTP/1.1\r\n");
    let mut count: usize = 0;
    while count < 1001 {
        wire.extend_from_slice(b"X: y\r\n");
        count += 1;
    }
    wire.extend_from_slice(b"\r\n");
    let limits = Limits { max_head_bytes: 16_384, max_headers: 1000, max_body_bytes: 0 };
    assert!(parse_request(wire.as_slice(), &limits).err() == Some(Error::TooManyHeaders));
}

#[test]
fn error_statuses_distinguish_size_and_framing_failures() {
    assert!(status_for_error(Error::HeadTooLarge) == 431);
    assert!(status_for_error(Error::BodyTooLarge) == 413);
    assert!(status_for_error(Error::UnsupportedTransferEncoding) == 501);
    assert!(status_for_error(Error::BadHeader) == 400);
}

#[test]
fn connection_tokens_are_matched_whole() {
    assert!(has_token(b"close", b"close"));
    assert!(has_token(b"TE ,\tClose", b"close"));
    assert!(!has_token(b"closed", b"close"));
    assert!(!has_token(b"keep-alive", b"close"));
    assert!(!has_token(b"", b"close"));
}

#[test]
fn malformed_responses_are_rejected() {
    assert!(parse_response(b"HTTP/1.1 20 OK\r\n\r\n", &DEFAULT_LIMITS).err() == Some(Error::BadStatusLine));
    assert!(parse_response(b"HTTP/1.1 2000 OK\r\n\r\n", &DEFAULT_LIMITS).err() == Some(Error::BadStatusLine));
    assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\n", &DEFAULT_LIMITS).err() == Some(Error::MissingContentLength));
    assert!(parse_response(b"HTTP/3.0 200 OK\r\n\r\n", &DEFAULT_LIMITS).err() == Some(Error::BadVersion));
    assert!(parse_response(b"HTTP/1.1 204 No Content\r\n\r\n", &DEFAULT_LIMITS).unwrap().is_some());
}

#[test]
fn a_span_that_does_not_fit_its_input_is_empty() {
    let input = b"abcdef";
    assert!(Span { start: 2, end: 4 }.of(input) == b"cd" && Span { start: 2, end: 4 }.len() == 2);
    assert!(Span { start: 4, end: 2 }.of(input).is_empty() && Span { start: 4, end: 2 }.len() == 0);
    assert!(Span { start: 2, end: 9 }.of(input).is_empty());
}
