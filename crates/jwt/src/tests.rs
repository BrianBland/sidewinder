use crate::vectors::{BASE64URL, MINTED, NOW, SECRET, SECRET_FILES, TOKENS};
use crate::{base64url_decode, base64url_encode, bearer_token, mint, parse_secret, validate, Error};

fn outcome_code(result: Result<crate::Claims, Error>) -> u8 {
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
fn minted_tokens_equal_python_tokens_and_validate() {
    let mut index: usize = 0;
    while index < MINTED.len() {
        let (secret, iat, expected) = MINTED[index];
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"Bearer ");
        mint(&secret, iat, &mut out);
        assert!(&out[7..] == expected);
        let token = bearer_token(out.as_slice()).unwrap();
        let claims = validate(&secret, token, iat).unwrap();
        assert!(claims.iat == iat && claims.exp.is_none());
        index += 1;
    }
}

#[test]
fn base64url_matches_python_in_both_directions() {
    let mut index: usize = 0;
    while index < BASE64URL.len() {
        let (data, text) = BASE64URL[index];
        let mut encoded: Vec<u8> = Vec::new();
        base64url_encode(data, &mut encoded);
        assert!(encoded.as_slice() == text);
        let mut decoded: Vec<u8> = Vec::new();
        decoded.push(0xaa);
        assert!(base64url_decode(text, &mut decoded));
        assert!(decoded[0] == 0xaa && &decoded[1..] == data);
        index += 1;
    }
}

#[test]
fn base64url_rejects_padding_foreign_alphabets_and_stray_bits() {
    let mut out: Vec<u8> = Vec::new();
    out.push(7);
    assert!(!base64url_decode(b"QQ==", &mut out));
    assert!(!base64url_decode(b"Q", &mut out));
    assert!(!base64url_decode(b"QUJDR", &mut out));
    assert!(!base64url_decode(b"QR", &mut out));
    assert!(!base64url_decode(b"QUF", &mut out));
    assert!(!base64url_decode(b"ab+/", &mut out));
    assert!(!base64url_decode(b"ab c", &mut out));
    assert!(out.as_slice() == [7u8].as_slice());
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
