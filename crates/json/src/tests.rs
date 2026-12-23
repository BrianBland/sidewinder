use super::*;
use crate::vectors;

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

fn kind_code(kind: Kind) -> u8 {
    match kind {
        Kind::Null => 0,
        Kind::False => 1,
        Kind::True => 2,
        Kind::Number => 3,
        Kind::String => 4,
        Kind::Array => 5,
        Kind::Object => 6,
    }
}

fn emit(value: Value<'_>, writer: &mut Writer, scratch: &mut Vec<u8>) {
    match value.kind() {
        Kind::Null => {
            assert!(value.is_null());
            writer.null();
        }
        Kind::False | Kind::True => match value.as_bool() {
            Some(flag) => writer.boolean(flag),
            None => assert!(false),
        },
        Kind::Number => match value.as_number_raw() {
            Some(raw) => writer.raw(raw),
            None => assert!(false),
        },
        Kind::String => {
            scratch.clear();
            assert!(value.unescape_into(scratch));
            assert!(value.str_equals(scratch.as_slice()));
            writer.string(scratch.as_slice());
        }
        Kind::Array => {
            writer.begin_array();
            let mut cursor = value.iter_array();
            let mut seen = 0;
            loop {
                match cursor.next() {
                    Some(item) => emit(item, writer, scratch),
                    None => break,
                }
                seen += 1;
            }
            assert!(seen == value.len());
            writer.end_array();
        }
        Kind::Object => {
            writer.begin_object();
            let mut cursor = value.iter_object();
            let mut seen = 0;
            loop {
                match cursor.next() {
                    Some((name, member)) => {
                        scratch.clear();
                        assert!(name.unescape_into(scratch));
                        writer.key(scratch.as_slice());
                        emit(member, writer, scratch);
                    }
                    None => break,
                }
                seen += 1;
            }
            assert!(seen == value.len());
            writer.end_object();
        }
    }
}

fn canonical(value: Value<'_>) -> Vec<u8> {
    let mut writer = Writer::new();
    let mut scratch = Vec::new();
    emit(value, &mut writer, &mut scratch);
    writer.into_bytes()
}

#[test]
fn reproduces_python_canonical_form() {
    let mut index = 0;
    while index < vectors::VALID.len() {
        let (input, expected, kind, length) = vectors::VALID[index];
        match Document::parse(input) {
            Ok(document) => {
                let root = document.root();
                assert!(kind_code(root.kind()) == kind);
                assert!(root.len() == length);
                assert!(same_bytes(canonical(root).as_slice(), expected));
            }
            Err(_) => assert!(false),
        }
        index += 1;
    }
}

#[test]
fn canonical_form_is_a_fixed_point() {
    let mut index = 0;
    while index < vectors::VALID.len() {
        let (_, expected, kind, length) = vectors::VALID[index];
        match Document::parse(expected) {
            Ok(document) => {
                let root = document.root();
                assert!(kind_code(root.kind()) == kind);
                assert!(root.len() == length);
                assert!(same_bytes(canonical(root).as_slice(), expected));
                assert!(same_bytes(root.raw(), expected));
            }
            Err(_) => assert!(false),
        }
        index += 1;
    }
}

#[test]
fn rejects_what_python_rejects() {
    let mut index = 0;
    while index < vectors::INVALID.len() {
        assert!(Document::parse(vectors::INVALID[index]).is_err());
        index += 1;
    }
}

#[test]
fn looks_up_members_like_python() {
    let mut index = 0;
    while index < vectors::LOOKUPS.len() {
        let (input, key, expected) = vectors::LOOKUPS[index];
        match Document::parse(input) {
            Ok(document) => match document.root().get(key) {
                Some(member) => assert!(same_bytes(canonical(member).as_slice(), expected)),
                None => assert!(expected.len() == 0),
            },
            Err(_) => assert!(false),
        }
        index += 1;
    }
}

#[test]
fn indexes_elements_like_python() {
    let mut index = 0;
    while index < vectors::ELEMENTS.len() {
        let (input, position, expected) = vectors::ELEMENTS[index];
        match Document::parse(input) {
            Ok(document) => match document.root().index(position) {
                Some(element) => assert!(same_bytes(canonical(element).as_slice(), expected)),
                None => assert!(expected.len() == 0),
            },
            Err(_) => assert!(false),
        }
        index += 1;
    }
}

#[test]
fn reads_unsigned_decimals_like_python() {
    let mut index = 0;
    while index < vectors::NUMBERS.len() {
        let (input, fits, expected) = vectors::NUMBERS[index];
        match Document::parse(input) {
            Ok(document) => {
                let root = document.root();
                match root.as_u64() {
                    Some(value) => assert!(fits && value == expected),
                    None => assert!(!fits),
                }
                match root.as_number_raw() {
                    Some(raw) => assert!(same_bytes(raw, input)),
                    None => assert!(false),
                }
            }
            Err(_) => assert!(false),
        }
        index += 1;
    }
}

#[test]
fn writes_like_python() {
    let mut index = 0;
    while index < vectors::WRITTEN.len() {
        let (payload, note, quantity, number, flag, expected) = vectors::WRITTEN[index];
        let mut name = Vec::new();
        name.push(b'n');
        name.extend_from_slice(note);
        let mut writer = Writer::new();
        writer.begin_object();
        writer.key(b"data");
        writer.hex_bytes(payload);
        writer.key(name.as_slice());
        writer.string(note);
        writer.key(b"quantities");
        writer.begin_array();
        writer.quantity_u64(quantity);
        writer.quantity_u64(number);
        writer.end_array();
        writer.key(b"id");
        writer.number_u64(number);
        writer.key(b"flag");
        writer.boolean(flag);
        writer.key(b"nothing");
        writer.null();
        writer.key(b"empty");
        writer.begin_object();
        writer.end_object();
        writer.key(b"list");
        writer.begin_array();
        writer.begin_array();
        writer.end_array();
        writer.begin_object();
        writer.end_object();
        writer.boolean(flag);
        writer.null();
        writer.number_u64(number);
        writer.end_array();
        writer.end_object();
        assert!(same_bytes(writer.as_slice(), expected));
        match Document::parse(writer.as_slice()) {
            Ok(document) => {
                let root = document.root();
                match root.get(b"id") {
                    Some(id) => assert!(id.as_u64() == Some(number)),
                    None => assert!(false),
                }
                match root.get(name.as_slice()) {
                    Some(text) => assert!(text.str_equals(note)),
                    None => assert!(false),
                }
            }
            Err(_) => assert!(false),
        }
        index += 1;
    }
}

fn nested(depth: usize, opener: u8, closer: u8) -> Vec<u8> {
    let mut input = Vec::with_capacity(depth * 2);
    let mut index = 0;
    while index < depth {
        input.push(opener);
        index += 1;
    }
    index = 0;
    while index < depth {
        input.push(closer);
        index += 1;
    }
    input
}

#[test]
fn enforces_the_depth_limit_exactly() {
    let mut depth = 1;
    while depth <= 40 {
        let input = nested(depth, b'[', b']');
        assert!(Document::parse_with_max_depth(input.as_slice(), depth).is_ok());
        match Document::parse_with_max_depth(input.as_slice(), depth - 1) {
            Ok(_) => assert!(false),
            Err(error) => assert!(error.kind == ErrorKind::TooDeep && error.offset == depth - 1),
        }
        depth += 1;
    }
    assert!(Document::parse_with_max_depth(b"7", 0).is_ok());
    assert!(Document::parse_with_max_depth(b"{\"a\":[{\"b\":[]}]}", 4).is_ok());
    assert!(Document::parse_with_max_depth(b"{\"a\":[{\"b\":[]}]}", 3).is_err());
    assert!(Document::parse(nested(DEFAULT_MAX_DEPTH, b'[', b']').as_slice()).is_ok());
    assert!(Document::parse(nested(DEFAULT_MAX_DEPTH + 1, b'[', b']').as_slice()).is_err());
}

#[test]
fn survives_a_million_levels_without_recursion() {
    let depth = 1000000;
    let input = nested(depth, b'[', b']');
    match Document::parse_with_max_depth(input.as_slice(), depth) {
        Ok(document) => {
            let mut value = document.root();
            let mut levels = 1;
            loop {
                match value.index(0) {
                    Some(inner) => value = inner,
                    None => break,
                }
                levels += 1;
            }
            assert!(levels == depth);
            assert!(document.nodes().len() == depth);
        }
        Err(_) => assert!(false),
    }
    let mut unclosed = nested(depth, b'[', b']');
    unclosed.truncate(depth + depth / 2);
    assert!(Document::parse_with_max_depth(unclosed.as_slice(), depth).is_err());
    let mut mismatched = nested(depth, b'[', b']');
    mismatched[depth] = b'}';
    assert!(Document::parse_with_max_depth(mismatched.as_slice(), depth).is_err());
}

#[test]
fn walks_a_large_array_built_by_the_writer() {
    let count: u64 = 200000;
    let mut writer = Writer::new();
    writer.begin_array();
    let mut item: u64 = 0;
    while item < count {
        writer.begin_object();
        writer.key(b"number");
        writer.number_u64(item * 3);
        writer.key(b"hash");
        writer.quantity_u64(item);
        writer.end_object();
        item += 1;
    }
    writer.end_array();
    match Document::parse(writer.as_slice()) {
        Ok(document) => {
            let root = document.root();
            assert!(root.len() == count as usize);
            assert!(same_bytes(root.raw(), writer.as_slice()));
            let mut cursor = root.iter_array();
            let mut seen: u64 = 0;
            let mut total: u64 = 0;
            loop {
                match cursor.next() {
                    Some(entry) => match entry.get(b"number") {
                        Some(number) => match number.as_u64() {
                            Some(value) => {
                                assert!(value == seen * 3);
                                total += value;
                            }
                            None => assert!(false),
                        },
                        None => assert!(false),
                    },
                    None => break,
                }
                seen += 1;
            }
            assert!(seen == count);
            assert!(total == 3 * (count * (count - 1) / 2));
            match root.index(count as usize - 1) {
                Some(last) => match last.get(b"number") {
                    Some(number) => assert!(number.as_u64() == Some((count - 1) * 3)),
                    None => assert!(false),
                },
                None => assert!(false),
            }
            assert!(root.index(count as usize).is_none());
        }
        Err(_) => assert!(false),
    }
}

#[test]
fn reports_where_it_stopped() {
    match Document::parse(b"[1, 2, x]") {
        Ok(_) => assert!(false),
        Err(error) => assert!(error.kind == ErrorKind::UnexpectedByte && error.offset == 7),
    }
    match Document::parse(b"[1] 2") {
        Ok(_) => assert!(false),
        Err(error) => assert!(error.kind == ErrorKind::TrailingData && error.offset == 4),
    }
    match Document::parse(b"{\"a\" 1}") {
        Ok(_) => assert!(false),
        Err(error) => assert!(error.kind == ErrorKind::ExpectedColon && error.offset == 5),
    }
}

#[test]
fn a_string_ends_at_the_first_byte_that_may_not_stand_in_it() {
    for length in [1usize, 7, 63, 64, 65, 130, 200] {
        for at in 0..length {
            for byte in 0..=255u8 {
                let mut text = vec![b'k'; length + 2];
                text[0] = b'"';
                text[length + 1] = b'"';
                text[at + 1] = byte;
                let found = match Document::parse(&text) {
                    Ok(document) => {
                        assert!(document.root().raw() == text.as_slice());
                        None
                    }
                    Err(error) => Some((error.kind, error.offset)),
                };
                let expected = match byte {
                    b'"' => Some((ErrorKind::TrailingData, at + 2)),
                    b'\\' if at + 1 == length => Some((ErrorKind::UnexpectedEnd, length + 2)),
                    b'\\' => Some((ErrorKind::InvalidEscape, at + 1)),
                    0..=0x1f => Some((ErrorKind::ControlCharacter, at + 1)),
                    0x80..=0xff => Some((ErrorKind::InvalidUtf8, at + 1)),
                    _ => None,
                };
                assert!(found == expected);
            }
        }
    }
}
