use crate::ecies;
use crate::mac::KeccakState;
use crate::Error;
use keccak::Keccak256;
use rlp::ListCursor;
use rlp::Rlp;

pub const AUTH_VERSION: u64 = 4;
pub const LEGACY_AUTH_BYTES: usize = 307;
pub const LEGACY_ACK_BYTES: usize = 210;
pub const MIN_PADDING: usize = 100;

pub struct Random {
    pub ephemeral_secret: [u8; 32],
    pub nonce: [u8; 32],
    pub ecies_secret: [u8; 32],
    pub ecies_iv: [u8; 16],
    pub padding_len: usize,
}

#[derive(Clone, Copy)]
pub struct Auth {
    pub remote_key: [u8; 64],
    pub remote_ephemeral_key: [u8; 64],
    pub remote_nonce: [u8; 32],
    pub version: u64,
    pub legacy: bool,
    pub wire_len: usize,
}

#[derive(Clone, Copy)]
pub struct Ack {
    pub remote_ephemeral_key: [u8; 64],
    pub remote_nonce: [u8; 32],
    pub version: u64,
    pub legacy: bool,
    pub wire_len: usize,
}

#[derive(Clone, Copy)]
pub struct Secrets {
    pub aes_secret: [u8; 32],
    pub mac_secret: [u8; 32],
    pub egress_mac: KeccakState,
    pub ingress_mac: KeccakState,
}

fn rlp_error(error: rlp::Error) -> Error {
    Error::Rlp(error)
}

fn required<'a>(cursor: &mut ListCursor<'a>) -> Result<Rlp<'a>, Error> {
    match cursor.next() {
        None => Err(Error::MissingField),
        Some(Err(error)) => Err(Error::Rlp(error)),
        Some(Ok(item)) => Ok(item),
    }
}

fn fixed32(bytes: &[u8]) -> Result<[u8; 32], Error> {
    if bytes.len() != 32 {
        return Err(Error::Rlp(rlp::Error::WrongLength));
    }
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(bytes);
    Ok(fixed)
}

fn fixed64(bytes: &[u8]) -> Result<[u8; 64], Error> {
    if bytes.len() != 64 {
        return Err(Error::Rlp(rlp::Error::WrongLength));
    }
    let mut fixed = [0u8; 64];
    fixed.copy_from_slice(bytes);
    Ok(fixed)
}

fn xor32(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut mixed = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        mixed[index] = left[index] ^ right[index];
        index += 1;
    }
    mixed
}

fn static_shared(static_secret: &[u8; 32], remote_key: &[u8; 64]) -> Result<[u8; 32], Error> {
    match secp256k1::ecdh(static_secret, remote_key) {
        Some(shared) => Ok(shared),
        None => Err(Error::InvalidKey),
    }
}

fn recover_ephemeral(static_secret: &[u8; 32], remote_key: &[u8; 64], nonce: &[u8; 32], signature: &[u8]) -> Result<[u8; 64], Error> {
    if signature.len() != 65 {
        return Err(Error::Rlp(rlp::Error::WrongLength));
    }
    let shared = static_shared(static_secret, remote_key)?;
    let signed = xor32(&shared, nonce);
    let r = fixed32(&signature[0..32])?;
    let s = fixed32(&signature[32..64])?;
    match secp256k1::recover_pubkey(&signed, &r, &s, signature[64]) {
        Some(key) => Ok(key),
        None => Err(Error::InvalidSignature),
    }
}

pub fn eip8_packet_len(prefix: &[u8]) -> usize {
    2 + (((prefix[0] as usize) << 8) | (prefix[1] as usize))
}

fn open(static_secret: &[u8; 32], received: &[u8], legacy_len: usize, plain: &mut Vec<u8>) -> Result<(bool, usize), Error> {
    if received.len() < 2 {
        return Err(Error::NeedMore(2));
    }
    if received[0] == 4 {
        if received.len() < legacy_len {
            return Err(Error::NeedMore(legacy_len));
        }
        if ecies::decrypt(static_secret, &received[0..legacy_len], &[], plain).is_ok() {
            return Ok((true, legacy_len));
        }
        plain.clear();
    }
    let total = eip8_packet_len(received);
    if received.len() < total {
        return Err(Error::NeedMore(total));
    }
    ecies::decrypt(static_secret, &received[2..total], &received[0..2], plain)?;
    Ok((false, total))
}

pub fn read_auth(static_secret: &[u8; 32], received: &[u8]) -> Result<Auth, Error> {
    let mut plain = Vec::with_capacity(512);
    let (legacy, wire_len) = open(static_secret, received, LEGACY_AUTH_BYTES, &mut plain)?;
    let body = plain.as_slice();
    if legacy {
        if body.len() != 194 {
            return Err(Error::MalformedCiphertext);
        }
        let remote_key = fixed64(&body[97..161])?;
        let remote_nonce = fixed32(&body[161..193])?;
        let remote_ephemeral_key = recover_ephemeral(static_secret, &remote_key, &remote_nonce, &body[0..65])?;
        if keccak::keccak256_64(&remote_ephemeral_key).as_slice() != &body[65..97] {
            return Err(Error::EphemeralKeyMismatch);
        }
        return Ok(Auth {
            remote_key: remote_key,
            remote_ephemeral_key: remote_ephemeral_key,
            remote_nonce: remote_nonce,
            version: AUTH_VERSION,
            legacy: true,
            wire_len: wire_len,
        });
    }
    let (list, _) = rlp::decode_prefix(body, 0).map_err(rlp_error)?;
    let mut fields = list.items().map_err(rlp_error)?;
    let signature_item = required(&mut fields)?;
    let signature = signature_item.as_bytes().map_err(rlp_error)?;
    let remote_key = fixed64(required(&mut fields)?.as_bytes().map_err(rlp_error)?)?;
    let remote_nonce = fixed32(required(&mut fields)?.as_bytes().map_err(rlp_error)?)?;
    let version = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    let remote_ephemeral_key = recover_ephemeral(static_secret, &remote_key, &remote_nonce, signature)?;
    Ok(Auth {
        remote_key: remote_key,
        remote_ephemeral_key: remote_ephemeral_key,
        remote_nonce: remote_nonce,
        version: version,
        legacy: false,
        wire_len: wire_len,
    })
}

pub fn read_ack(static_secret: &[u8; 32], received: &[u8]) -> Result<Ack, Error> {
    let mut plain = Vec::with_capacity(512);
    let (legacy, wire_len) = open(static_secret, received, LEGACY_ACK_BYTES, &mut plain)?;
    let body = plain.as_slice();
    if legacy {
        if body.len() != 97 {
            return Err(Error::MalformedCiphertext);
        }
        return Ok(Ack {
            remote_ephemeral_key: fixed64(&body[0..64])?,
            remote_nonce: fixed32(&body[64..96])?,
            version: AUTH_VERSION,
            legacy: true,
            wire_len: wire_len,
        });
    }
    let (list, _) = rlp::decode_prefix(body, 0).map_err(rlp_error)?;
    let mut fields = list.items().map_err(rlp_error)?;
    let remote_ephemeral_key = fixed64(required(&mut fields)?.as_bytes().map_err(rlp_error)?)?;
    let remote_nonce = fixed32(required(&mut fields)?.as_bytes().map_err(rlp_error)?)?;
    let version = required(&mut fields)?.as_u64().map_err(rlp_error)?;
    Ok(Ack { remote_ephemeral_key: remote_ephemeral_key, remote_nonce: remote_nonce, version: version, legacy: false, wire_len: wire_len })
}

fn seal(remote_key: &[u8; 64], random: &Random, body: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<(), Error> {
    let mut padding: usize = 0;
    while padding < random.padding_len {
        body.push(0);
        padding += 1;
    }
    let size = body.len() + ecies::OVERHEAD_BYTES;
    if size > 0xffff {
        return Err(Error::MessageTooLarge);
    }
    let prefix = [(size >> 8) as u8, size as u8];
    out.extend_from_slice(&prefix);
    ecies::encrypt(remote_key, &random.ecies_secret, &random.ecies_iv, body.as_slice(), &prefix, out)
}

pub fn write_auth(static_secret: &[u8; 32], remote_key: &[u8; 64], random: &Random, out: &mut Vec<u8>) -> Result<(), Error> {
    let local_key = match secp256k1::public_key(static_secret) {
        Some(key) => key,
        None => return Err(Error::InvalidSecret),
    };
    let shared = static_shared(static_secret, remote_key)?;
    let signed = xor32(&shared, &random.nonce);
    let (signature, recovery_id) = match secp256k1::sign_recoverable(&random.ephemeral_secret, &signed) {
        Some(signed) => signed,
        None => return Err(Error::InvalidSecret),
    };
    let mut full_signature = [0u8; 65];
    full_signature[0..64].copy_from_slice(&signature);
    full_signature[64] = recovery_id;
    let mut body = Vec::with_capacity(512);
    let marker = rlp::begin_list(&mut body);
    rlp::encode_bytes(&mut body, &full_signature);
    rlp::encode_bytes(&mut body, &local_key);
    rlp::encode_bytes(&mut body, &random.nonce);
    rlp::encode_u64(&mut body, AUTH_VERSION);
    rlp::end_list(&mut body, marker);
    seal(remote_key, random, &mut body, out)
}

pub fn write_ack(remote_key: &[u8; 64], random: &Random, out: &mut Vec<u8>) -> Result<(), Error> {
    let ephemeral_key = match secp256k1::public_key(&random.ephemeral_secret) {
        Some(key) => key,
        None => return Err(Error::InvalidSecret),
    };
    let mut body = Vec::with_capacity(512);
    let marker = rlp::begin_list(&mut body);
    rlp::encode_bytes(&mut body, &ephemeral_key);
    rlp::encode_bytes(&mut body, &random.nonce);
    rlp::encode_u64(&mut body, AUTH_VERSION);
    rlp::end_list(&mut body, marker);
    seal(remote_key, random, &mut body, out)
}

fn keccak_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(left);
    hasher.update(right);
    hasher.finalize()
}

pub fn derive_secrets(
    initiator: bool,
    ephemeral_secret: &[u8; 32],
    remote_ephemeral_key: &[u8; 64],
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
    auth_wire: &[u8],
    ack_wire: &[u8],
) -> Result<Secrets, Error> {
    let ephemeral = match secp256k1::ecdh(ephemeral_secret, remote_ephemeral_key) {
        Some(shared) => shared,
        None => return Err(Error::InvalidKey),
    };
    let nonces = keccak_pair(responder_nonce, initiator_nonce);
    let shared = keccak_pair(&ephemeral, &nonces);
    let aes_secret = keccak_pair(&ephemeral, &shared);
    let mac_secret = keccak_pair(&ephemeral, &aes_secret);
    let mut from_initiator = KeccakState::new();
    from_initiator.update(&xor32(&mac_secret, responder_nonce));
    from_initiator.update(auth_wire);
    let mut from_responder = KeccakState::new();
    from_responder.update(&xor32(&mac_secret, initiator_nonce));
    from_responder.update(ack_wire);
    if initiator {
        Ok(Secrets { aes_secret: aes_secret, mac_secret: mac_secret, egress_mac: from_initiator, ingress_mac: from_responder })
    } else {
        Ok(Secrets { aes_secret: aes_secret, mac_secret: mac_secret, egress_mac: from_responder, ingress_mac: from_initiator })
    }
}
