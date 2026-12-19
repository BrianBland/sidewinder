use crate::base58;
use crate::Error;
use protobuf::{put_bytes_field, put_uint_field, Reader, Span, WIRE_BYTES, WIRE_VARINT};

pub const KEY_TYPE_RSA: u64 = 0;
pub const KEY_TYPE_ED25519: u64 = 1;
pub const KEY_TYPE_SECP256K1: u64 = 2;
pub const KEY_TYPE_ECDSA: u64 = 3;

pub const MULTIHASH_IDENTITY: u8 = 0x00;
pub const MULTIHASH_SHA2_256: u8 = 0x12;
pub const MAX_INLINE_KEY_BYTES: usize = 42;
pub const MAX_PEER_ID_BYTES: usize = 44;
pub const SECP256K1_PEER_ID_BYTES: usize = 39;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKeyView {
    pub key_type: u64,
    pub data: Span,
}

pub fn encode_public_key(key_type: u64, data: &[u8], out: &mut Vec<u8>) {
    put_uint_field(out, 1, key_type);
    put_bytes_field(out, 2, data);
}

pub fn decode_public_key(input: &[u8]) -> Result<PublicKeyView, Error> {
    let mut reader = Reader::new(input);
    let mut key_type: Option<u64> = None;
    let mut data: Option<Span> = None;
    loop {
        let field = match reader.next() {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => return Err(Error::InvalidPublicKey),
        };
        if field.number == 1 && field.wire_type == WIRE_VARINT {
            key_type = Some(field.value);
        } else if field.number == 2 && field.wire_type == WIRE_BYTES {
            data = Some(field.span);
        }
    }
    match (key_type, data) {
        (Some(key_type), Some(data)) => Ok(PublicKeyView { key_type, data }),
        _ => Err(Error::InvalidPublicKey),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerId {
    length: u8,
    bytes: [u8; MAX_PEER_ID_BYTES],
}

impl PeerId {
    pub fn from_multihash(input: &[u8]) -> Result<PeerId, Error> {
        if input.len() < 2 || input.len() > MAX_PEER_ID_BYTES {
            return Err(Error::InvalidPeerId);
        }
        let digest_len = input[1] as usize;
        if input.len() != 2 + digest_len {
            return Err(Error::InvalidPeerId);
        }
        let valid = if input[0] == MULTIHASH_IDENTITY {
            digest_len <= MAX_INLINE_KEY_BYTES
        } else if input[0] == MULTIHASH_SHA2_256 {
            digest_len == 32
        } else {
            false
        };
        if !valid {
            return Err(Error::InvalidPeerId);
        }
        let mut bytes = [0u8; MAX_PEER_ID_BYTES];
        for index in 0..input.len() {
            bytes[index] = input[index];
        }
        Ok(PeerId { length: input.len() as u8, bytes })
    }

    pub fn from_public_key_protobuf(encoded: &[u8]) -> PeerId {
        let mut bytes = [0u8; MAX_PEER_ID_BYTES];
        if encoded.len() <= MAX_INLINE_KEY_BYTES {
            bytes[0] = MULTIHASH_IDENTITY;
            bytes[1] = encoded.len() as u8;
            for index in 0..encoded.len() {
                bytes[2 + index] = encoded[index];
            }
            PeerId { length: (2 + encoded.len()) as u8, bytes }
        } else {
            let digest = sha256::sha256(encoded);
            bytes[0] = MULTIHASH_SHA2_256;
            bytes[1] = 32;
            for index in 0..32 {
                bytes[2 + index] = digest[index];
            }
            PeerId { length: 34, bytes }
        }
    }

    pub fn from_secp256k1(compressed: &[u8; 33]) -> PeerId {
        let mut encoded = Vec::new();
        encode_public_key(KEY_TYPE_SECP256K1, compressed, &mut encoded);
        PeerId::from_public_key_protobuf(&encoded)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[0..self.length as usize]
    }

    pub fn public_key_protobuf(&self) -> Option<&[u8]> {
        if self.bytes[0] == MULTIHASH_IDENTITY {
            Some(&self.bytes[2..self.length as usize])
        } else {
            None
        }
    }

    pub fn secp256k1_key(&self) -> Option<[u8; 33]> {
        let encoded = self.public_key_protobuf()?;
        let view = match decode_public_key(encoded) {
            Ok(view) => view,
            Err(_) => return None,
        };
        if view.key_type != KEY_TYPE_SECP256K1 || view.data.len() != 33 {
            return None;
        }
        let mut key = [0u8; 33];
        for index in 0..33 {
            key[index] = encoded[view.data.start + index];
        }
        Some(key)
    }

    pub fn to_base58(&self, out: &mut Vec<u8>) {
        base58::encode(self.as_bytes(), out);
    }

    pub fn from_base58(text: &[u8]) -> Result<PeerId, Error> {
        if text.len() > 64 {
            return Err(Error::InvalidPeerId);
        }
        let mut decoded = Vec::new();
        base58::decode(text, &mut decoded)?;
        PeerId::from_multihash(&decoded)
    }
}
