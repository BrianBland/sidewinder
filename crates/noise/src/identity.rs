use crate::der::{decode_ecdsa_signature, encode_ecdsa_signature};
use crate::payload::{decode_handshake_payload, encode_handshake_payload, static_key_signing_digest};
use crate::Error;
use multiaddr::{decode_public_key, encode_public_key, PeerId, KEY_TYPE_SECP256K1};

pub fn encode_identity_payload(identity_secret: &[u8; 32], static_public: &[u8; 32], out: &mut Vec<u8>) -> Result<(), Error> {
    let public = match secp256k1::public_key(identity_secret) {
        Some(value) => value,
        None => return Err(Error::InvalidIdentity),
    };
    let compressed = match secp256k1::compress_pubkey(&public) {
        Some(value) => value,
        None => return Err(Error::InvalidIdentity),
    };
    let digest = static_key_signing_digest(static_public);
    let (signature, _) = match secp256k1::sign_recoverable(identity_secret, &digest) {
        Some(value) => value,
        None => return Err(Error::InvalidIdentity),
    };
    let mut key = Vec::new();
    encode_public_key(KEY_TYPE_SECP256K1, &compressed, &mut key);
    let mut der = Vec::new();
    encode_ecdsa_signature(&signature, &mut der);
    encode_handshake_payload(&key, &der, out);
    Ok(())
}

pub fn verify_identity_payload(payload: &[u8], remote_static: &[u8; 32]) -> Result<PeerId, Error> {
    let view = decode_handshake_payload(payload)?;
    let key = view.identity_key.of(payload);
    let key_view = match decode_public_key(key) {
        Ok(value) => value,
        Err(_) => return Err(Error::InvalidIdentity),
    };
    if key_view.key_type != KEY_TYPE_SECP256K1 || key_view.data.len() != 33 {
        return Err(Error::InvalidIdentity);
    }
    let key_data = key_view.data.of(key);
    let mut compressed = [0u8; 33];
    let mut index = 0;
    while index < 33 {
        compressed[index] = key_data[index];
        index += 1;
    }
    let public = match secp256k1::decompress_pubkey(&compressed) {
        Some(value) => value,
        None => return Err(Error::InvalidIdentity),
    };
    let signature = match decode_ecdsa_signature(view.identity_sig.of(payload)) {
        Some(value) => value,
        None => return Err(Error::InvalidIdentity),
    };
    let digest = static_key_signing_digest(remote_static);
    if !secp256k1::verify(&digest, &signature, &public) {
        return Err(Error::InvalidIdentity);
    }
    Ok(PeerId::from_public_key_protobuf(key))
}
