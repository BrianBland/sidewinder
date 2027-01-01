use crate::protobuf_vectors::{FRAMES, MALFORMED, MESSAGES, VARINTS};
use crate::protobuf::{put_bytes_field, put_uint_field, put_varint, read_frame, read_varint, varint_len, Body, Malformed, Reader};

#[test]
fn varints_match_oracle() {
    for (value, bytes) in VARINTS {
        let mut encoded = Vec::new();
        put_varint(&mut encoded, *value);
        assert_eq!(encoded.as_slice(), *bytes);
        assert_eq!(varint_len(*value), bytes.len());
        assert_eq!(read_varint(bytes), Some((*value, [].as_slice())));
        for cut in 0..bytes.len() {
            assert_eq!(read_varint(&bytes[..cut]), None);
        }
    }
}

#[test]
fn messages_decode_and_reencode_to_oracle_bytes() {
    for (message, fields) in MESSAGES {
        let mut reader = Reader::new(message);
        let mut encoded = Vec::new();
        for (number, wire_type, value, bytes) in *fields {
            match reader.next().unwrap().unwrap() {
                (found, Body::Bytes(body)) => {
                    assert_eq!((found, 2, body), (*number, *wire_type, *bytes));
                    put_bytes_field(&mut encoded, found, body);
                }
                (found, Body::Varint(body)) => {
                    assert_eq!((found, 0, body), (*number, *wire_type, *value));
                    put_uint_field(&mut encoded, found, body);
                }
                (found, Body::Fixed) => {
                    assert_eq!(found, *number);
                    put_varint(&mut encoded, (found as u64) << 3 | *wire_type as u64);
                    encoded.extend_from_slice(&value.to_le_bytes()[..if *wire_type == 1 { 8 } else { 4 }]);
                }
            }
        }
        assert_eq!(reader.next(), Ok(None));
        assert_eq!(encoded.as_slice(), *message);
    }
}

#[test]
fn malformed_messages_are_rejected() {
    for (expected, message) in MALFORMED {
        let mut reader = Reader::new(message);
        let outcome = loop {
            match reader.next() {
                Ok(Some(_)) => {}
                Ok(None) => break "Accepted",
                Err(Malformed) => break "Malformed",
            }
        };
        assert_eq!(outcome == "Accepted", *expected == "Accepted");
    }
}

#[test]
fn frames_match_oracle() {
    for (expected, input, most, start, end) in FRAMES {
        let limit = usize::try_from(*most).unwrap_or(usize::MAX);
        match read_frame(input, limit) {
            Ok(Some((body, rest))) => assert_eq!((*expected, body, rest), ("Complete", &input[*start..*end], &input[*end..])),
            Ok(None) => assert_eq!(*expected, "Incomplete"),
            Err(Malformed) => assert!(*expected != "Complete" && *expected != "Incomplete"),
        }
    }
}
