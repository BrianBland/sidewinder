use super::jwt_vectors::{BASE64URL, MINTED, NOW, SECRET, SECRET_FILES, TOKENS};
use crate::jwt::{base64url_decode, bearer_token, parse_secret, validate, Error};

fn outcome_code(result: Result<(), Error>) -> u8 {
    match result {
        Ok(_) => 0,
        Err(Error::Malformed) => 1,
        Err(Error::BadEncoding) => 2,
        Err(Error::BadHeader) => 3,
        Err(Error::UnsupportedAlgorithm) => 4,
        Err(Error::BadSignature) => 5,
        Err(Error::BadClaims) => 6,
        Err(Error::StaleIat) => 7,
        Err(Error::Expired) => 8,
        Err(_) => 255,
    }
}

#[test]
fn validation_agrees_with_python_reference() {
    let mut index: usize = 0;
    while index < TOKENS.len() {
        let (token, expected) = TOKENS[index];
        assert!(outcome_code(validate(&SECRET, token, NOW)) == expected);
        index += 1;
    }
}

#[test]
fn python_tokens_validate_at_the_time_they_were_made() {
    for (secret, iat, token) in MINTED {
        let header = [b"Bearer ", *token].concat();
        assert!(bearer_token(&header) == Some(*token) && validate(secret, token, *iat).is_ok());
    }
}

#[test]
fn base64url_decodes_as_python_does() {
    for (data, text) in BASE64URL {
        assert!(base64url_decode(text).as_deref() == Some(*data));
    }
}

#[test]
fn base64url_rejects_padding_foreign_alphabets_and_stray_bits() {
    assert!(base64url_decode(b"QQ==").is_none());
    assert!(base64url_decode(b"Q").is_none());
    assert!(base64url_decode(b"QUJDR").is_none());
    assert!(base64url_decode(b"QR").is_none());
    assert!(base64url_decode(b"QUF").is_none());
    assert!(base64url_decode(b"ab+/").is_none());
    assert!(base64url_decode(b"ab c").is_none());
}

#[test]
fn secret_files_parse_to_the_same_key() {
    let mut index: usize = 0;
    while index < SECRET_FILES.len() {
        assert!(parse_secret(SECRET_FILES[index]) == Ok(SECRET));
        index += 1;
    }
    let plain = SECRET_FILES[0];
    assert!(parse_secret(&plain[0..63]) == Err(Error::SecretLength));
    assert!(parse_secret(&plain[0..62]) == Err(Error::SecretLength));
    assert!(parse_secret(b"") == Err(Error::SecretLength));
    let mut long: Vec<u8> = Vec::new();
    long.extend_from_slice(plain);
    long.extend_from_slice(b"00");
    assert!(parse_secret(long.as_slice()) == Err(Error::SecretLength));
    let mut bad: Vec<u8> = Vec::new();
    bad.extend_from_slice(plain);
    bad[10] = b'g';
    assert!(parse_secret(bad.as_slice()) == Err(Error::SecretDigit));
    bad[10] = b' ';
    assert!(parse_secret(bad.as_slice()) == Err(Error::SecretDigit));
}

#[test]
fn bearer_scheme_is_required() {
    assert!(bearer_token(b"Bearer abc") == Some(b"abc".as_slice()));
    assert!(bearer_token(b"Bearer  abc ") == Some(b"abc".as_slice()));
    assert!(bearer_token(b"bearer abc").is_none());
    assert!(bearer_token(b"Basic abc").is_none());
    assert!(bearer_token(b"Bearer").is_none());
    assert!(bearer_token(b"").is_none());
}

#[test]
fn window_moves_with_now() {
    let (token, _) = TOKENS[5];
    assert!(validate(&SECRET, token, NOW + 60).is_ok());
    assert!(validate(&SECRET, token, NOW + 61) == Err(Error::StaleIat));
    assert!(validate(&SECRET, token, NOW - 60).is_ok());
    assert!(validate(&SECRET, token, NOW - 61) == Err(Error::StaleIat));
    assert!(validate(&SECRET, token, 0) == Err(Error::StaleIat));
    assert!(validate(&SECRET, token, u64::MAX) == Err(Error::StaleIat));
}
