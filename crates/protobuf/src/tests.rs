use crate::vectors::{FRAMES, MALFORMED, MESSAGES, VARINTS};
use crate::{
    put_bytes_field, put_tag, put_uint_field, put_varint, read_frame, read_varint, varint_len, Error, Reader, WIRE_BYTES, WIRE_FIXED32,
    WIRE_FIXED64, WIRE_VARINT,
};

fn error_name(error: Error) -> &'static str {
    match error {
        Error::Truncated => "Truncated",
        Error::VarintOverflow => "VarintOverflow",
        Error::NonMinimalLength => "NonMinimalLength",
        Error::UnsupportedWireType => "UnsupportedWireType",
        Error::InvalidFieldNumber => "InvalidFieldNumber",
        Error::LengthBeyondInput => "LengthBeyondInput",
        Error::FrameTooLarge => "FrameTooLarge",
    }
}

#[test]
fn varints_match_oracle() {
    for case in VARINTS {
        let mut encoded = Vec::new();
        put_varint(&mut encoded, case.0);
        assert_eq!(encoded.as_slice(), case.1);
        assert_eq!(varint_len(case.0), case.1.len());
        assert_eq!(read_varint(case.1, 0), Ok((case.0, case.1.len())));
        for cut in 0..case.1.len() {
            assert_eq!(read_varint(&case.1[0..cut], 0), Err(Error::Truncated));
        }
    }
}

#[test]
fn messages_decode_and_reencode_to_oracle_bytes() {
    for case in MESSAGES {
        let mut reader = Reader::new(case.0);
        let mut encoded = Vec::new();
        for expected in case.1 {
            let field = reader.next().unwrap().unwrap();
            assert_eq!(field.number, expected.0);
            assert_eq!(field.wire_type, expected.1);
            if field.wire_type == WIRE_BYTES {
                assert_eq!(field.span.of(case.0), expected.3);
                put_bytes_field(&mut encoded, field.number, field.span.of(case.0));
            } else if field.wire_type == WIRE_VARINT {
                assert_eq!(field.value, expected.2);
                put_uint_field(&mut encoded, field.number, field.value);
            } else {
                assert_eq!(field.value, expected.2);
                put_tag(&mut encoded, field.number, field.wire_type);
                let width = if field.wire_type == WIRE_FIXED64 { 8 } else { 4 };
                assert!(field.wire_type == WIRE_FIXED64 || field.wire_type == WIRE_FIXED32);
                encoded.extend_from_slice(&field.value.to_le_bytes()[0..width]);
            }
        }
        assert_eq!(reader.next(), Ok(None));
        assert_eq!(encoded.as_slice(), case.0);
    }
}

#[test]
fn malformed_messages_are_rejected_with_the_expected_error() {
    for case in MALFORMED {
        let mut reader = Reader::new(case.1);
        let mut outcome = "Accepted";
        loop {
            match reader.next() {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(error) => {
                    outcome = error_name(error);
                    break;
                }
            }
        }
        assert_eq!(outcome, case.0);
    }
}

#[test]
fn frames_match_oracle() {
    for case in FRAMES {
        let limit = if case.2 > usize::MAX as u64 { usize::MAX } else { case.2 as usize };
        match read_frame(case.1, 0, limit) {
            Ok(Some(span)) => {
                assert_eq!(case.0, "Complete");
                assert_eq!((span.start, span.end), (case.3, case.4));
            }
            Ok(None) => assert_eq!(case.0, "Incomplete"),
            Err(error) => assert_eq!(error_name(error), case.0),
        }
    }
}

#[test]
fn nested_reader_stays_inside_its_span() {
    let mut inner = Vec::new();
    put_uint_field(&mut inner, 1, 7);
    let mut outer = Vec::new();
    put_bytes_field(&mut outer, 3, &inner);
    put_uint_field(&mut outer, 9, 99);
    let mut reader = Reader::new(&outer);
    let nested = reader.next().unwrap().unwrap();
    let mut nested_reader = Reader::within(&outer, nested.span);
    let first = nested_reader.next().unwrap().unwrap();
    assert_eq!((first.number, first.value), (1, 7));
    assert_eq!(nested_reader.next(), Ok(None));
    let mut widened = nested.span;
    widened.end -= 1;
    let mut cut_reader = Reader::within(&outer, widened);
    assert_eq!(cut_reader.next(), Err(Error::Truncated));
}
