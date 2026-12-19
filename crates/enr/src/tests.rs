use crate::vectors::{
    BASE64, BASE64_REJECTED, BASE_BOOTNODES, EIP778_IP, EIP778_NODE_ID, EIP778_PUBLIC_KEY, EIP778_RAW, EIP778_SECRET,
    EIP778_TEXT, EIP778_UDP, MUTATION_BASE, MUTATION_BASE_NODE_ID, REJECTED, SIGNED,
};
use crate::{base64url, from_text, sign_record, to_text, Error, Pair, Record, MAX_RECORD_BYTES};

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

fn error_name(error: Error) -> &'static str {
    match error {
        Error::TooLarge => "TooLarge",
        Error::Rlp(_) => "Rlp",
        Error::MissingSignature => "MissingSignature",
        Error::SignatureLength => "SignatureLength",
        Error::MissingSequence => "MissingSequence",
        Error::KeyWithoutValue => "KeyWithoutValue",
        Error::KeysNotSorted => "KeysNotSorted",
        Error::UnknownIdentityScheme => "UnknownIdentityScheme",
        Error::MissingPublicKey => "MissingPublicKey",
        Error::InvalidPublicKey => "InvalidPublicKey",
        Error::InvalidSignature => "InvalidSignature",
        Error::InvalidSecret => "InvalidSecret",
        Error::MissingTextPrefix => "MissingTextPrefix",
        Error::InvalidBase64 => "InvalidBase64",
    }
}

fn check(raw: &[u8]) -> Result<[u8; 32], Error> {
    let record = Record::decode(raw)?;
    record.node_id()
}

#[test]
fn eip778_example_record_decodes_and_verifies() {
    let mut raw = Vec::new();
    assert!(from_text(EIP778_TEXT.as_bytes(), &mut raw).is_ok());
    assert!(raw == unhex(EIP778_RAW));
    let record = Record::decode(raw.as_slice()).unwrap();
    assert!(record.sequence() == 1);
    assert!(record.verify().unwrap().as_slice() == unhex(EIP778_PUBLIC_KEY).as_slice());
    assert!(record.node_id().unwrap() == unhex32(EIP778_NODE_ID));
    assert!(record.ip4().unwrap().as_slice() == unhex(EIP778_IP).as_slice());
    assert!(record.udp_port() == Some(EIP778_UDP));
    assert!(record.tcp_port().is_none());
    assert!(record.eth_fork_id().is_none());
    let mut text = Vec::new();
    to_text(raw.as_slice(), &mut text);
    assert!(text.as_slice() == EIP778_TEXT.as_bytes());
}

#[test]
fn signing_reproduces_the_eip778_example_record() {
    let ip = [0x84u8, 127, 0, 0, 1];
    let udp = [0x82u8, (EIP778_UDP >> 8) as u8, EIP778_UDP as u8];
    let pairs = [Pair { key: b"udp", encoded_value: &udp }, Pair { key: b"ip", encoded_value: &ip }];
    let mut raw = Vec::new();
    assert!(sign_record(&unhex32(EIP778_SECRET), 1, &pairs, &mut raw).is_ok());
    assert!(raw == unhex(EIP778_RAW));
}

#[test]
fn base_mainnet_consensus_bootnodes_verify() {
    let mut index = 0;
    while index < BASE_BOOTNODES.len() {
        let (text, node_id, sequence, ip, tcp, udp, opstack) = BASE_BOOTNODES[index];
        let mut raw = Vec::new();
        assert!(from_text(text.as_bytes(), &mut raw).is_ok());
        let record = Record::decode(raw.as_slice()).unwrap();
        assert!(record.node_id().unwrap() == unhex32(node_id));
        assert!(record.sequence() == sequence);
        assert!(record.ip4().unwrap().as_slice() == unhex(ip).as_slice());
        assert!(record.tcp_port() == Some(tcp));
        assert!(record.udp_port() == Some(udp));
        assert!(record.get(b"opstack").unwrap().raw() == unhex(opstack).as_slice());
        assert!(record.get(b"opstac").is_none());
        assert!(record.get(b"opstack0").is_none());
        index += 1;
    }
}

#[test]
fn signing_matches_the_python_oracle_and_round_trips() {
    let mut index = 0;
    while index < SIGNED.len() {
        let (secret, sequence, extra, expected, node_id, fork_hash, fork_next) = SIGNED[index];
        let mut keys: Vec<Vec<u8>> = Vec::new();
        let mut values: Vec<Vec<u8>> = Vec::new();
        let mut at = 0;
        while at < extra.len() {
            keys.push(unhex(extra[at].0));
            values.push(unhex(extra[at].1));
            at += 1;
        }
        let mut pairs: Vec<Pair> = Vec::new();
        at = 0;
        while at < keys.len() {
            pairs.push(Pair { key: keys[at].as_slice(), encoded_value: values[at].as_slice() });
            at += 1;
        }
        let mut raw = Vec::new();
        assert!(sign_record(&unhex32(secret), sequence, pairs.as_slice(), &mut raw).is_ok());
        assert!(raw == unhex(expected));
        let record = Record::decode(raw.as_slice()).unwrap();
        assert!(record.sequence() == sequence);
        assert!(record.node_id().unwrap() == unhex32(node_id));
        at = 0;
        while at < keys.len() {
            assert!(record.get(keys[at].as_slice()).unwrap().raw() == values[at].as_slice());
            at += 1;
        }
        match record.eth_fork_id() {
            Some((hash, next)) => {
                assert!(hash.as_slice() == unhex(fork_hash).as_slice());
                assert!(next == fork_next);
            }
            None => assert!(fork_hash.len() == 0),
        }
        index += 1;
    }
}

#[test]
fn malformed_and_forged_records_are_rejected() {
    assert!(check(unhex(MUTATION_BASE).as_slice()).unwrap() == unhex32(MUTATION_BASE_NODE_ID));
    let mut index = 0;
    while index < REJECTED.len() {
        let (expected, raw) = REJECTED[index];
        match check(unhex(raw).as_slice()) {
            Ok(_) => panic!("accepted a rejected record"),
            Err(error) => assert!(error_name(error) == expected),
        }
        index += 1;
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
fn oversized_content_is_refused_when_signing() {
    let mut value = Vec::new();
    rlp::encode_bytes(&mut value, &[7u8; 200]);
    let pairs = [Pair { key: b"pad", encoded_value: value.as_slice() }];
    let mut raw = Vec::new();
    assert!(sign_record(&[1u8; 32], 1, &pairs, &mut raw) == Err(Error::TooLarge));
    assert!(raw.len() == 0);
    let clash = [Pair { key: b"id", encoded_value: &[0x80u8] }];
    assert!(sign_record(&[1u8; 32], 1, &clash, &mut raw) == Err(Error::KeysNotSorted));
    assert!(MAX_RECORD_BYTES == 300);
}

#[test]
fn base64url_matches_python_and_rejects_bad_text() {
    let mut index = 0;
    while index < BASE64.len() {
        let (data, text) = BASE64[index];
        let mut encoded = Vec::new();
        base64url::encode(unhex(data).as_slice(), &mut encoded);
        assert!(encoded.as_slice() == text.as_bytes());
        let mut decoded = Vec::new();
        assert!(base64url::decode(text.as_bytes(), &mut decoded).is_ok());
        assert!(decoded == unhex(data));
        index += 1;
    }
    index = 0;
    while index < BASE64_REJECTED.len() {
        let mut decoded = Vec::new();
        assert!(base64url::decode(BASE64_REJECTED[index].as_bytes(), &mut decoded) == Err(Error::InvalidBase64));
        index += 1;
    }
    let mut decoded = Vec::new();
    assert!(from_text(b"enr", &mut decoded) == Err(Error::MissingTextPrefix));
    assert!(from_text(b"ENR:AAAA", &mut decoded) == Err(Error::MissingTextPrefix));
}
