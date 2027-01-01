use crate::vectors::{
    BASE64, BASE64_REJECTED, BASE_BOOTNODES, EIP778_IP, EIP778_NODE_ID, EIP778_PUBLIC_KEY, EIP778_RAW, EIP778_SECRET,
    EIP778_TEXT, EIP778_UDP, MUTATION_BASE, MUTATION_BASE_NODE_ID, REJECTED, SIGNED,
};
use crate::{base64, Enr, EnrError, MAX_RECORD_BYTES};

fn hex_digit(digit: u8) -> u8 {
    if digit >= b'0' && digit <= b'9' {
        digit - b'0'
    } else if digit >= b'a' && digit <= b'f' {
        digit - b'a' + 10
    } else {
        panic!("vector holds a character that is not a lowercase hex digit");
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let digits = text.as_bytes();
    assert!(digits.len() % 2 == 0);
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    let mut index = 0;
    while index < digits.len() {
        bytes.push(hex_digit(digits[index]) * 16 + hex_digit(digits[index + 1]));
        index += 2;
    }
    bytes
}

fn unhex32(text: &str) -> [u8; 32] {
    let bytes = unhex(text);
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(bytes.as_slice());
    fixed
}

fn check(raw: &[u8]) -> Result<[u8; 32], EnrError> {
    Ok(*Enr::decode_by::<keyops::Native>(raw)?.node_id())
}

#[test]
fn eip778_example_record_decodes_and_verifies() {
    let record = Enr::from_text_by::<keyops::Native>(EIP778_TEXT.as_bytes()).unwrap();
    assert_eq!(record.raw(), unhex(EIP778_RAW));
    assert_eq!(record.seq(), 1);
    assert_eq!(record.public_key().as_slice(), unhex(EIP778_PUBLIC_KEY));
    assert_eq!(record.node_id(), &unhex32(EIP778_NODE_ID));
    assert_eq!(record.ip4().unwrap().as_slice(), unhex(EIP778_IP));
    assert_eq!((record.udp4(), record.tcp4()), (Some(EIP778_UDP), None));
    let mut text = Vec::new();
    record.to_text(&mut text);
    assert_eq!(text, EIP778_TEXT.as_bytes());
}

#[test]
fn signing_reproduces_the_eip778_example_record() {
    let ip = [0x84u8, 127, 0, 0, 1];
    let udp = [0x82u8, (EIP778_UDP >> 8) as u8, EIP778_UDP as u8];
    let record = Enr::sign_by::<keyops::Native>(&unhex32(EIP778_SECRET), 1, &[(b"udp", &udp), (b"ip", &ip)]).unwrap();
    assert_eq!(record.raw(), unhex(EIP778_RAW));
}

#[test]
fn base_mainnet_consensus_bootnodes_verify() {
    for &(text, node_id, sequence, ip, tcp, udp, opstack) in BASE_BOOTNODES {
        let record = Enr::from_text_by::<keyops::Native>(text.as_bytes()).unwrap();
        assert_eq!(record.node_id(), &unhex32(node_id));
        assert_eq!(record.seq(), sequence);
        assert_eq!(record.ip4().unwrap().as_slice(), unhex(ip));
        assert_eq!((record.tcp4(), record.udp4()), (Some(tcp), Some(udp)));
        assert_eq!(record.get(b"opstack").unwrap(), unhex(opstack));
        assert!(record.get(b"opstac").is_none());
        assert!(record.get(b"opstack0").is_none());
    }
}

#[test]
fn signing_matches_the_python_oracle_and_round_trips() {
    for &(secret, sequence, extra, expected, node_id, _, _) in SIGNED {
        let pairs: Vec<(Vec<u8>, Vec<u8>)> = extra.iter().map(|(key, value)| (unhex(key), unhex(value))).collect();
        let entries: Vec<(&[u8], &[u8])> = pairs.iter().map(|(key, value)| (key.as_slice(), value.as_slice())).collect();
        let record = Enr::sign_by::<keyops::Native>(&unhex32(secret), sequence, &entries).unwrap();
        assert_eq!(record.raw(), unhex(expected));
        assert_eq!((record.seq(), record.node_id()), (sequence, &unhex32(node_id)));
        for (key, value) in entries {
            assert_eq!(record.get(key), Some(value));
        }
    }
}

#[test]
fn malformed_and_forged_records_are_rejected() {
    assert_eq!(check(&unhex(MUTATION_BASE)), Ok(unhex32(MUTATION_BASE_NODE_ID)));
    for &(expected, raw) in REJECTED {
        assert_eq!(check(&unhex(raw)).map_err(|error| format!("{:?}", error)), Err(expected.to_string()));
    }
}

#[test]
fn every_truncation_of_a_valid_record_is_rejected() {
    let raw = unhex(MUTATION_BASE);
    let mut length = 0;
    while length < raw.len() {
        assert!(check(&raw[0..length]).is_err());
        length += 1;
    }
}

#[test]
fn every_single_bit_flip_breaks_verification_or_changes_identity() {
    let raw = unhex(MUTATION_BASE);
    let identity = unhex32(MUTATION_BASE_NODE_ID);
    let mut position = 0;
    while position < raw.len() {
        let mut bit = 0;
        while bit < 8 {
            let mut mutated = raw.clone();
            mutated[position] ^= 1u8 << bit;
            match check(mutated.as_slice()) {
                Ok(node_id) => assert!(node_id != identity),
                Err(_) => {}
            }
            bit += 1;
        }
        position += 1;
    }
}

#[test]
fn oversized_and_clashing_content_is_refused_when_signing() {
    let mut value = Vec::new();
    rlp::encode_bytes(&mut value, &[7u8; 200]);
    assert_eq!(Enr::sign_by::<keyops::Native>(&[1; 32], 1, &[(b"pad", &value)]).err(), Some(EnrError::TooLarge));
    assert_eq!(Enr::sign_by::<keyops::Native>(&[1; 32], 1, &[(b"id", &[0x80])]).err(), Some(EnrError::KeyOrder));
    assert_eq!(MAX_RECORD_BYTES, 300);
}

#[test]
fn base64url_matches_python_and_rejects_bad_text() {
    for &(data, text) in BASE64 {
        let mut encoded = Vec::new();
        base64::encode_url(&unhex(data), &mut encoded);
        assert_eq!(encoded, text.as_bytes());
        let mut decoded = Vec::new();
        assert!(base64::decode_url(text.as_bytes(), &mut decoded));
        assert_eq!(decoded, unhex(data));
    }
    for text in BASE64_REJECTED {
        assert!(!base64::decode_url(text.as_bytes(), &mut Vec::new()));
    }
    assert_eq!(Enr::from_text_by::<keyops::Native>(b"enr").err(), Some(EnrError::Text));
    assert_eq!(Enr::from_text_by::<keyops::Native>(b"ENR:AAAA").err(), Some(EnrError::Text));
}
