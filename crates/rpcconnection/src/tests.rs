use crate::vectors::{ACCEPT_CASES, RFC_FRAMES, SHA1_CASES};
use crate::ws;
use crate::{Chunk, Connection, Cors, Desk, Policy, Scope, Submitted};

fn masked_frame(fin: bool, opcode: u8, payload: &[u8], key: [u8; 4]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(14 + payload.len());
    out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
    if payload.len() < 126 {
        out.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= 65535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&key);
    let mut index: usize = 0;
    while index < payload.len() {
        out.push(payload[index] ^ key[index & 3]);
        index += 1;
    }
    out
}

#[test]
fn sha1_and_accept_key_match_official_vectors() {
    let mut index: usize = 0;
    while index < SHA1_CASES.len() {
        let (input, expected) = SHA1_CASES[index];
        assert!(ws::sha1_digest_for_test(input) == expected);
        index += 1;
    }
    index = 0;
    while index < ACCEPT_CASES.len() {
        let (key, expected) = ACCEPT_CASES[index];
        assert!(ws::is_valid_ws_key(key));
        let got = ws::accept_key(key);
        assert!(got.as_slice() == expected);
        index += 1;
    }
    assert!(!ws::is_valid_ws_key(b"short"));
    assert!(!ws::is_valid_ws_key(b"dGhlIHNhbXBsZSBub25jZR=="));
    assert!(!ws::is_valid_ws_key(b"dGhlIHNhbXBsZSBub25jZQ=a"));
    assert!(!ws::is_valid_ws_key(b"dGhlIHNhbXBsZSBub25jZ!=="));
}

#[test]
fn rfc_6455_frame_examples_and_64k_binary_parse_exact() {
    let mut index: usize = 0;
    while index < RFC_FRAMES.len() {
        let (wire, fin, opcode, masked, expected) = RFC_FRAMES[index];
        let mut cut: usize = 0;
        while cut < wire.len() {
            assert!(ws::parse_frame(&wire[0..cut], 1024 * 1024, masked) == ws::FrameStep::NeedMore);
            cut += 1;
        }
        match ws::parse_frame(wire, 1024 * 1024, masked) {
            ws::FrameStep::Frame(frame) => {
                assert!(frame.fin == fin);
                assert!(frame.opcode == opcode);
                assert!(frame.mask.is_some() == masked);
                assert!(frame.total_len == wire.len());
                let mut unmasked: Vec<u8> = Vec::new();
                ws::unmask_into(&wire[frame.payload_start..frame.payload_end], frame.mask, &mut unmasked);
                assert!(unmasked.as_slice() == expected);
            }
            other => panic!("expected frame at {}, got {:?}", index, other),
        }
        index += 1;
    }

    let mut big_payload: Vec<u8> = Vec::with_capacity(65536);
    let mut i: usize = 0;
    while i < 65536 {
        big_payload.push((i & 0xff) as u8);
        i += 1;
    }
    let big_wire = masked_frame(true, ws::OPCODE_BINARY, big_payload.as_slice(), [0x11, 0x22, 0x33, 0x44]);
    assert!(big_wire[0] == 0x82 && big_wire[1] == 0xff);
    assert!(ws::parse_frame(&big_wire[0..big_wire.len() - 1], 100_000, true) == ws::FrameStep::NeedMore);
    match ws::parse_frame(big_wire.as_slice(), 100_000, true) {
        ws::FrameStep::Frame(frame) => {
            assert!(frame.total_len == big_wire.len());
            let mut decoded: Vec<u8> = Vec::new();
            ws::unmask_into(&big_wire[frame.payload_start..frame.payload_end], frame.mask, &mut decoded);
            assert!(decoded == big_payload);
        }
        other => panic!("expected 64k frame, got {:?}", other),
    }
}

#[test]
fn wrong_oversized_and_non_minimal_frames_fail_with_rfc_close_codes() {
    assert!(ws::parse_frame(&[0x81, 0x05, 1, 2, 3, 4, 5], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0xc1, 0x80, 0, 0, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0xa1, 0x80, 0, 0, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x91, 0x80, 0, 0, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x83, 0x80, 0, 0, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x8b, 0x80, 0, 0, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x09, 0x80, 0, 0, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x89, 0xfe, 0x00, 0x7e, 0, 0, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x81, 0xfe, 0x00, 0x7d, 0, 0, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x81, 0xff, 0, 0, 0, 0, 0, 0, 0xff, 0xff], 100_000, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x81, 0xff, 0x80, 0, 0, 0, 0, 1, 0, 0], 100_000, true) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x81, 0xfe, 0x04, 0x01], 1024, true) == ws::FrameStep::Error(ws::CLOSE_MESSAGE_TOO_BIG));
    assert!(ws::parse_frame(&[0x82, 0xff, 0, 0, 0, 0, 0, 1, 0, 0], 1024, true) == ws::FrameStep::Error(ws::CLOSE_MESSAGE_TOO_BIG));
}

#[test]
fn utf8_and_close_code_validators_reject_invalid_cases() {
    assert!(ws::is_valid_utf8(b"hello"));
    assert!(ws::is_valid_utf8("caf\u{00e9} \u{20ac} \u{1f600}".as_bytes()));
    assert!(!ws::is_valid_utf8(&[0xc0, 0xaf]));
    assert!(!ws::is_valid_utf8(&[0xe0, 0x80, 0xaf]));
    assert!(!ws::is_valid_utf8(&[0xed, 0xa0, 0x80]));
    assert!(!ws::is_valid_utf8(&[0xf4, 0x90, 0x80, 0x80]));
    assert!(!ws::is_valid_utf8(&[0x80]));
    assert!(!ws::is_valid_utf8(&[0xe2, 0x82]));

    assert!(ws::is_valid_close_code(1000));
    assert!(ws::is_valid_close_code(1003));
    assert!(ws::is_valid_close_code(1007));
    assert!(ws::is_valid_close_code(1011));
    assert!(ws::is_valid_close_code(3000));
    assert!(ws::is_valid_close_code(4999));
    assert!(!ws::is_valid_close_code(0));
    assert!(!ws::is_valid_close_code(999));
    assert!(!ws::is_valid_close_code(1004));
    assert!(!ws::is_valid_close_code(1005));
    assert!(!ws::is_valid_close_code(1006));
    assert!(!ws::is_valid_close_code(1012));
    assert!(!ws::is_valid_close_code(1015));
    assert!(!ws::is_valid_close_code(2999));
    assert!(!ws::is_valid_close_code(5000));
}

struct Same {
    asked: usize,
}

impl Desk for Same {
    fn submit(&mut self, _client: u64, _scope: Scope, body: &[u8]) -> Submitted {
        self.asked += 1;
        Submitted::Now(vec![Chunk::Owned(body.to_vec())])
    }
}

fn post(body: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    http::write_request(&mut out, b"POST", b"/", b"localhost", &[], body);
    out
}

#[test]
fn an_advance_past_what_is_pending_stops_at_its_end() {
    let policy = Policy::public(http::DEFAULT_LIMITS);
    let mut desk = Same { asked: 0 };
    let mut connection = Connection::numbered(1);
    let large = vec![b'7'; 100_000];
    let mut wire = post(b"first");
    wire.extend_from_slice(post(large.as_slice()).as_slice());
    connection.receive_for(&mut desk, &policy, 0, wire.as_slice());
    assert!(desk.asked == 2);
    let queued = connection.held_bytes();
    assert!(queued > 100_000);
    let first = connection.pending().len();
    assert!(first > 0 && first < queued);
    connection.advance(usize::MAX);
    assert!(connection.held_bytes() == queued - first);
    let second = connection.pending().to_vec();
    assert!(second.len() == queued - first && second.as_slice() == large.as_slice());
    connection.advance(second.len() - 1);
    assert!(connection.pending() == b"7" && connection.held_bytes() == 1);
    connection.advance(usize::MAX);
    assert!(connection.pending().is_empty() && connection.held_bytes() == 0 && connection.drained() == 1);
    connection.advance(1);
    assert!(connection.pending().is_empty() && connection.held_bytes() == 0 && connection.drained() == 1);
}

#[test]
fn an_origin_longer_than_its_buffer_matches_nothing() {
    let kept = Cors::from_origin(b"https://app.example").unwrap();
    assert!(kept.allow_header() == Some(b"https://app.example".as_slice()));
    assert!(kept.matches_origin(b"https://app.example") && !kept.matches_origin(b"https://app.exampl"));
    assert!(Cors::from_origin(&[b'a'; 256]).unwrap().allow_header().unwrap().len() == 256);
    assert!(Cors::from_origin(&[b'a'; 257]).is_none());
    let broken = Cors::Origin { bytes: [b'a'; 256], len: 257 };
    assert!(broken.allow_header().is_none());
    assert!(!broken.matches_origin(&[b'a'; 256]) && !broken.matches_origin(&[b'a'; 257]));
}

#[test]
fn the_longest_frame_length_waits_for_its_bytes_whatever_the_limit() {
    let mut wire: Vec<u8> = vec![0x82, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert!(ws::parse_frame(wire.as_slice(), usize::MAX, false) == ws::FrameStep::NeedMore);
    wire[1] = 0x7f;
    assert!(ws::parse_frame(wire.as_slice(), usize::MAX, false) == ws::FrameStep::NeedMore);
    assert!(ws::parse_frame(wire.as_slice(), usize::MAX - 1, false) == ws::FrameStep::NeedMore);
    assert!(ws::parse_frame(wire.as_slice(), 1 << 62, false) == ws::FrameStep::Error(ws::CLOSE_MESSAGE_TOO_BIG));
    wire[2] = 0xff;
    assert!(ws::parse_frame(wire.as_slice(), usize::MAX, false) == ws::FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
}

#[test]
fn a_request_is_asked_and_answered_in_two_steps_with_its_body_in_between() {
    let policy = Policy::public(http::DEFAULT_LIMITS);
    let wire = post(b"{\"a\":1}");
    let mut out: Vec<u8> = Vec::new();
    let mut cut: usize = 0;
    while cut < wire.len() {
        assert!(matches!(crate::ask_http(&policy, 0, &wire[0..cut], &mut out), crate::Asked::NeedMore) && out.is_empty());
        cut += 1;
    }
    let ticket = match crate::ask_http(&policy, 0, wire.as_slice(), &mut out) {
        crate::Asked::Body { start, end, ticket } => {
            assert!(&wire[start..end] == b"{\"a\":1}" && end == wire.len());
            ticket
        }
        _ => panic!("no body"),
    };
    assert!(out.is_empty());
    assert!(crate::answer_http(&policy, ticket, b"[1,2]", &mut out) == crate::Step::Replied { consumed: wire.len(), close: false });
    let reply = http::parse_response(out.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap();
    assert!(reply.status == 200 && reply.body.of(out.as_slice()) == b"[1,2]" && reply.total_len == out.len());
    let mut refused: Vec<u8> = Vec::new();
    let get = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nrest";
    assert!(matches!(crate::ask_http(&policy, 0, get, &mut refused), crate::Asked::Replied { consumed, close: false } if consumed == get.len() - 4));
    assert!(http::parse_response(refused.as_slice(), &http::DEFAULT_LIMITS).unwrap().unwrap().status == 405);
}
