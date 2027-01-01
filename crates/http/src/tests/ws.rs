use super::ws_vectors::{ACCEPT_CASES, RFC_FRAMES, SHA1_CASES};
use crate::ws::{self, FrameStep, Opcode};

pub(super) fn masked_frame(fin: bool, opcode: u8, payload: &[u8], key: [u8; 4]) -> Vec<u8> {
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
    out.extend(payload.iter().zip(key.iter().cycle()).map(|(byte, mask)| byte ^ mask));
    out
}

fn opcode_of(bits: u8) -> Opcode {
    match bits {
        0x0 => Opcode::Continuation,
        0x1 => Opcode::Text,
        0x2 => Opcode::Binary,
        0x8 => Opcode::Close,
        0x9 => Opcode::Ping,
        _ => Opcode::Pong,
    }
}

#[test]
fn sha1_and_accept_key_match_official_vectors() {
    let mut index: usize = 0;
    while index < SHA1_CASES.len() {
        let (input, expected) = SHA1_CASES[index];
        assert!(ws::sha1_for_ws_accept_key_not_for_security(input) == expected);
        index += 1;
    }
    index = 0;
    while index < ACCEPT_CASES.len() {
        let (key, expected) = ACCEPT_CASES[index];
        assert!(ws::is_valid_key(key));
        let got = ws::accept_key(key);
        assert!(got.as_slice() == expected);
        index += 1;
    }
    assert!(!ws::is_valid_key(b"short"));
    assert!(!ws::is_valid_key(b"dGhlIHNhbXBsZSBub25jZR=="));
    assert!(!ws::is_valid_key(b"dGhlIHNhbXBsZSBub25jZQ=a"));
    assert!(!ws::is_valid_key(b"dGhlIHNhbXBsZSBub25jZ!=="));
}

#[test]
fn rfc_6455_frame_examples_and_64k_binary_parse_exact() {
    let mut index: usize = 0;
    while index < RFC_FRAMES.len() {
        let (wire, fin, opcode, masked, expected) = RFC_FRAMES[index];
        if !masked {
            assert!(ws::parse_frame(wire, 1024 * 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
            index += 1;
            continue;
        }
        let mut cut: usize = 0;
        while cut < wire.len() {
            assert!(ws::parse_frame(&wire[0..cut], 1024 * 1024) == FrameStep::NeedMore);
            cut += 1;
        }
        match ws::parse_frame(wire, 1024 * 1024) {
            FrameStep::Frame(frame) => {
                assert!(frame.fin == fin);
                assert!(frame.opcode == opcode_of(opcode));
                assert!(frame.total_len == wire.len());
                assert!(ws::unmask(&wire[frame.payload_start..frame.total_len], frame.mask) == expected);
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
    let big_wire = masked_frame(true, 0x2, big_payload.as_slice(), [0x11, 0x22, 0x33, 0x44]);
    assert!(big_wire[0] == 0x82 && big_wire[1] == 0xff);
    assert!(ws::parse_frame(&big_wire[0..big_wire.len() - 1], 100_000) == FrameStep::NeedMore);
    match ws::parse_frame(big_wire.as_slice(), 100_000) {
        FrameStep::Frame(frame) => {
            assert!(frame.total_len == big_wire.len());
            assert!(ws::unmask(&big_wire[frame.payload_start..frame.total_len], frame.mask) == big_payload);
        }
        other => panic!("expected 64k frame, got {:?}", other),
    }
}

#[test]
fn wrong_oversized_and_non_minimal_frames_fail_with_rfc_close_codes() {
    assert!(ws::parse_frame(&[0x81, 0x05, 1, 2, 3, 4, 5], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0xc1, 0x80, 0, 0, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0xa1, 0x80, 0, 0, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x91, 0x80, 0, 0, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x83, 0x80, 0, 0, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x8b, 0x80, 0, 0, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x09, 0x80, 0, 0, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x89, 0xfe, 0x00, 0x7e, 0, 0, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x81, 0xfe, 0x00, 0x7d, 0, 0, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x81, 0xff, 0, 0, 0, 0, 0, 0, 0xff, 0xff], 100_000) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x81, 0xff, 0x80, 0, 0, 0, 0, 1, 0, 0], 100_000) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
    assert!(ws::parse_frame(&[0x81, 0xfe, 0x04, 0x01], 1024) == FrameStep::Error(ws::CLOSE_MESSAGE_TOO_BIG));
    assert!(ws::parse_frame(&[0x82, 0xff, 0, 0, 0, 0, 0, 1, 0, 0], 1024) == FrameStep::Error(ws::CLOSE_MESSAGE_TOO_BIG));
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

    for code in [1000u16, 1003, 1007, 1011, 3000, 4999] {
        assert_eq!(ws::close_code(&code.to_be_bytes()), code);
    }
    for code in [0u16, 999, 1004, 1005, 1006, 1012, 1015, 2999, 5000] {
        assert_eq!(ws::close_code(&code.to_be_bytes()), ws::CLOSE_PROTOCOL_ERROR);
    }
    assert_eq!((ws::close_code(&[]), ws::close_code(&[3])), (ws::CLOSE_NORMAL, ws::CLOSE_PROTOCOL_ERROR));
    assert_eq!(ws::close_code(&[0x03, 0xe8, 0xff]), ws::CLOSE_INVALID_DATA);
}

#[test]
fn the_longest_frame_length_waits_for_its_bytes_whatever_the_limit() {
    let mut wire: Vec<u8> = vec![0x82, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert!(ws::parse_frame(wire.as_slice(), usize::MAX) == FrameStep::NeedMore);
    assert!(ws::parse_frame(wire.as_slice(), usize::MAX - 1) == FrameStep::NeedMore);
    assert!(ws::parse_frame(wire.as_slice(), 1 << 62) == FrameStep::Error(ws::CLOSE_MESSAGE_TOO_BIG));
    wire[2] = 0xff;
    assert!(ws::parse_frame(wire.as_slice(), usize::MAX) == FrameStep::Error(ws::CLOSE_PROTOCOL_ERROR));
}
