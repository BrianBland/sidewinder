use crate::vectors::{CLIENT_REQUESTS, HOST, REQUESTS, RESPONSES};
use crate::{
    has_token, parse_request, parse_response, status_for_error, write_request, write_response, Download, Error, Headers,
    Limits, Method, Span, Version, DEFAULT_LIMITS,
};

fn joined(input: &[u8], headers: &Headers) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut index: usize = 0;
    while index < headers.len() {
        let header = headers.get(index).unwrap();
        out.extend_from_slice(header.name.of(input));
        out.push(0);
        out.extend_from_slice(header.value.of(input));
        out.push(0);
        index += 1;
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
        assert!(request.method_name.of(wire) == method);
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
            Method::Head => b"HEAD",
            Method::Post => b"POST",
            Method::Put => b"PUT",
            Method::Delete => b"DELETE",
            Method::Options => b"OPTIONS",
            Method::Other => b"PATCH",
        };
        assert!(expected == method);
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
        write_response(&mut out, status, content_type, body, keep_alive);
        assert!(out.as_slice() == wire);
        index += 1;
    }
}

#[test]
fn responses_parse_as_python_client_sees_them() {
    let mut index: usize = 0;
    while index < RESPONSES.len() {
        let (wire, status, _, body, _, reason, headers, keep_alive) = RESPONSES[index];
        let response = parse_response(wire, &DEFAULT_LIMITS).unwrap().unwrap();
        assert!(response.status == status);
        assert!(response.reason.of(wire) == reason);
        assert!(joined(wire, &response.headers).as_slice() == headers);
        assert!(response.body.of(wire) == body);
        assert!(response.keep_alive == keep_alive);
        assert!(response.version == Version::Http11);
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
fn header_table_overflow_is_an_error_not_a_panic() {
    let mut wire: Vec<u8> = Vec::new();
    wire.extend_from_slice(b"GET / HTTP/1.1\r\n");
    let mut count: usize = 0;
    while count < 65 {
        wire.extend_from_slice(b"X: y\r\n");
        count += 1;
    }
    wire.extend_from_slice(b"\r\n");
    let limits = Limits { max_head_bytes: 4096, max_headers: 1000, max_body_bytes: 0 };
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

fn download(input: &[u8], at_once: usize, limits: Limits) -> Result<(Download, Vec<u8>), Error> {
    let mut body = Vec::new();
    let mut download = Download::new(limits);
    for part in input.chunks(at_once) {
        download.receive(part, &mut body)?;
    }
    Ok((download, body))
}

#[test]
fn a_download_hands_on_the_same_body_however_it_is_framed_and_cut() {
    let chunked = b"HTTP/1.1 200 OK\r\ntransfer-encoding: Chunked\r\n\r\n4\r\nWiki\r\n6 ;name=value\r\npedia \r\n0E\r\nin \r\n\r\nchunks.\r\n0\r\nExpires: never\r\n\r\nmore";
    let counted = b"HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\nWikipedia in \r\n\r\nchunks.more";
    let early = b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\nWikipedia in \r\n\r\nchunks.";
    for input in [chunked.as_slice(), counted, early] {
        for at_once in 1..input.len() + 1 {
            let (mut download, body) = download(input, at_once, DEFAULT_LIMITS).unwrap();
            assert!(body == b"Wikipedia in \r\n\r\nchunks.");
            assert!(download.is_done() && download.ended() == Ok(()) && download.status() == Some(200));
        }
    }
    let open = b"HTTP/1.0 200 OK\r\n\r\nuntil the end";
    let (mut whole, body) = download(open, 5, DEFAULT_LIMITS).unwrap();
    assert!(!whole.is_done() && whole.ended() == Ok(()) && whole.is_done() && body == b"until the end");
    let moved = b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/state\r\nContent-Length: 0\r\n\r\n";
    let (moved, body) = download(moved, 9, DEFAULT_LIMITS).unwrap();
    assert!(moved.is_done() && body.is_empty() && moved.location() == b"https://elsewhere.example/state");
    for cut in [0, 10, 40, 55, 70, 80] {
        let (mut short, _) = download(&chunked[..cut], usize::MAX, DEFAULT_LIMITS).unwrap();
        assert!(short.ended() == Err(Error::CutShort));
        assert!(short.status().is_some() == (cut > 50));
    }
}

#[test]
fn a_download_refuses_broken_chunks_and_bodies_beyond_the_limit() {
    let small = Limits { max_head_bytes: 200, max_headers: 8, max_body_bytes: 10 };
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let cases: [(String, Error); 14] = [
        (format!("{head}xyz\r\n"), Error::BadChunk),
        (format!("{head}\r\n"), Error::BadChunk),
        (format!("{head}4 4\r\n"), Error::BadChunk),
        (format!("{head}-4\r\n"), Error::BadChunk),
        (format!("{head}4\nWiki\r\n"), Error::BadChunk),
        (format!("{head}4\r\nWikipedia\r\n"), Error::BadChunk),
        (format!("{head}{}\r\n", "f".repeat(16)), Error::BadChunk),
        (format!("{head}4;{}", "x".repeat(4200)), Error::BadChunk),
        (format!("{head}B\r\n01234567890\r\n"), Error::BodyTooLarge),
        (format!("{head}6\r\n012345\r\n6\r\n012345\r\n"), Error::BodyTooLarge),
        ("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n".to_string(), Error::UnsupportedTransferEncoding),
        ("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n".to_string(), Error::UnsupportedTransferEncoding),
        ("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n".to_string(), Error::BodyTooLarge),
        (format!("HTTP/1.1 200 OK\r\nLong: {}", "x".repeat(200)), Error::HeadTooLarge),
    ];
    for (input, fault) in cases {
        for at_once in [1, 3, usize::MAX] {
            assert!(download(input.as_bytes(), at_once, small).err() == Some(fault), "{input}");
        }
    }
    let endless = "HTTP/1.1 200 OK\r\n\r\n0123456789X";
    assert!(download(endless.as_bytes(), 1, small).err() == Some(Error::BodyTooLarge));
}

#[test]
fn a_span_that_does_not_fit_its_input_is_empty() {
    let input = b"abcdef";
    assert!(Span { start: 2, end: 4 }.of(input) == b"cd" && Span { start: 2, end: 4 }.len() == 2);
    assert!(Span { start: 4, end: 2 }.of(input).is_empty() && Span { start: 4, end: 2 }.len() == 0);
    assert!(Span { start: 2, end: 9 }.of(input).is_empty());
}

#[test]
fn a_chunk_size_has_at_most_fifteen_digits_and_may_carry_an_extension() {
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let fine = format!("{head}00000000000000a \t;name=value\r\n0123456789\r\n0\r\n\r\n");
    for at_once in [1, 7, usize::MAX] {
        let (state, body) = download(fine.as_bytes(), at_once, DEFAULT_LIMITS).unwrap();
        assert!(state.is_done() && body == b"0123456789");
    }
    for size in ["000000000000000A", "A x", " A", "", "G"] {
        let input = format!("{head}{size}\r\n0123456789\r\n0\r\n\r\n");
        assert!(download(input.as_bytes(), usize::MAX, DEFAULT_LIMITS).err() == Some(Error::BadChunk), "{size}");
    }
}
