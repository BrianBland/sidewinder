pub mod base64url;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use keccak::Keccak256;
use rlp::Rlp;

pub const MAX_RECORD_BYTES: usize = 300;
pub const TEXT_PREFIX: &[u8] = b"enr:";
pub const KEY_ID: &[u8] = b"id";
pub const KEY_SECP256K1: &[u8] = b"secp256k1";
pub const KEY_IP: &[u8] = b"ip";
pub const KEY_IP6: &[u8] = b"ip6";
pub const KEY_TCP: &[u8] = b"tcp";
pub const KEY_UDP: &[u8] = b"udp";
pub const KEY_ETH: &[u8] = b"eth";
pub const SCHEME_V4: &[u8] = b"v4";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    TooLarge,
    Rlp(rlp::Error),
    MissingSignature,
    SignatureLength,
    MissingSequence,
    KeyWithoutValue,
    KeysNotSorted,
    UnknownIdentityScheme,
    MissingPublicKey,
    InvalidPublicKey,
    InvalidSignature,
    InvalidSecret,
    MissingTextPrefix,
    InvalidBase64,
}

fn rlp_error(error: rlp::Error) -> Error {
    Error::Rlp(error)
}

fn less_than(left: &[u8], right: &[u8]) -> bool {
    let mut i: usize = 0;
    while i < left.len() && i < right.len() {
        if left[i] != right[i] {
            return left[i] < right[i];
        }
        i += 1;
    }
    left.len() < right.len()
}

fn equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < left.len() {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub fn node_id_of(public_key: &[u8; 64]) -> [u8; 32] {
    keccak::keccak256_64(public_key)
}

pub fn compress_public_key(public_key: &[u8; 64]) -> [u8; 33] {
    let mut compressed = [0u8; 33];
    compressed[0] = 2 + (public_key[63] & 1);
    let mut i: usize = 0;
    while i < 32 {
        compressed[1 + i] = public_key[i];
        i += 1;
    }
    compressed
}

fn content_hash(content: &[u8]) -> [u8; 32] {
    let mut header = Vec::with_capacity(9);
    rlp::encode_list_header(&mut header, content.len());
    let mut hasher = Keccak256::new();
    hasher.update(header.as_slice());
    hasher.update(content);
    hasher.finalize()
}

#[derive(Clone, Copy)]
pub struct Record<'a> {
    raw: &'a [u8],
    signature: [u8; 64],
    sequence: u64,
    content: &'a [u8],
    pairs: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct PairCursor<'a> {
    pairs: &'a [u8],
    at: usize,
}

impl<'a> PairCursor<'a> {
    pub fn next(&mut self) -> Option<(&'a [u8], Rlp<'a>)> {
        if self.at >= self.pairs.len() {
            return None;
        }
        let (key, after_key) = match rlp::decode_prefix(self.pairs, self.at) {
            Ok(found) => found,
            Err(_) => return None,
        };
        let (value, after_value) = match rlp::decode_prefix(self.pairs, after_key) {
            Ok(found) => found,
            Err(_) => return None,
        };
        self.at = after_value;
        Some((key.payload(), value))
    }
}

impl<'a> Record<'a> {
    pub fn decode(raw: &'a [u8]) -> Result<Record<'a>, Error> {
        if raw.len() > MAX_RECORD_BYTES {
            return Err(Error::TooLarge);
        }
        let outer = rlp::decode_exact(raw).map_err(rlp_error)?;
        if !outer.is_list() {
            return Err(Error::Rlp(rlp::Error::ExpectedList));
        }
        let body = outer.payload();
        if body.len() == 0 {
            return Err(Error::MissingSignature);
        }
        let (signature_item, content_start) = rlp::decode_prefix(body, 0).map_err(rlp_error)?;
        let signature_bytes = signature_item.as_bytes().map_err(rlp_error)?;
        if signature_bytes.len() != 64 {
            return Err(Error::SignatureLength);
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(signature_bytes);
        if content_start >= body.len() {
            return Err(Error::MissingSequence);
        }
        let (sequence_item, pairs_start) = rlp::decode_prefix(body, content_start).map_err(rlp_error)?;
        let sequence = sequence_item.as_u64().map_err(rlp_error)?;
        let pairs = &body[pairs_start..];
        let mut at: usize = 0;
        let mut previous: &[u8] = &[];
        let mut first = true;
        while at < pairs.len() {
            let (key, after_key) = rlp::decode_prefix(pairs, at).map_err(rlp_error)?;
            let key_bytes = key.as_bytes().map_err(rlp_error)?;
            if after_key >= pairs.len() {
                return Err(Error::KeyWithoutValue);
            }
            let (_, after_value) = rlp::decode_prefix(pairs, after_key).map_err(rlp_error)?;
            if !first && !less_than(previous, key_bytes) {
                return Err(Error::KeysNotSorted);
            }
            previous = key_bytes;
            first = false;
            at = after_value;
        }
        Ok(Record { raw: raw, signature: signature, sequence: sequence, content: &body[content_start..], pairs: pairs })
    }

    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn signature(&self) -> [u8; 64] {
        self.signature
    }

    pub fn pairs(&self) -> PairCursor<'a> {
        PairCursor { pairs: self.pairs, at: 0 }
    }

    pub fn get(&self, key: &[u8]) -> Option<Rlp<'a>> {
        let mut cursor = self.pairs();
        loop {
            match cursor.next() {
                None => return None,
                Some((found, value)) => {
                    if equal(found, key) {
                        return Some(value);
                    }
                }
            }
        }
    }

    pub fn get_bytes(&self, key: &[u8]) -> Option<&'a [u8]> {
        match self.get(key) {
            Some(value) => match value.as_bytes() {
                Ok(bytes) => Some(bytes),
                Err(_) => None,
            },
            None => None,
        }
    }

    fn port(&self, key: &[u8]) -> Option<u16> {
        match self.get(key) {
            Some(value) => match value.as_u64() {
                Ok(port) => {
                    if port <= 0xffff {
                        Some(port as u16)
                    } else {
                        None
                    }
                }
                Err(_) => None,
            },
            None => None,
        }
    }

    pub fn tcp_port(&self) -> Option<u16> {
        self.port(KEY_TCP)
    }

    pub fn udp_port(&self) -> Option<u16> {
        self.port(KEY_UDP)
    }

    pub fn ip4(&self) -> Option<[u8; 4]> {
        match self.get_bytes(KEY_IP) {
            Some(bytes) => {
                if bytes.len() != 4 {
                    return None;
                }
                let mut ip = [0u8; 4];
                ip.copy_from_slice(bytes);
                Some(ip)
            }
            None => None,
        }
    }

    pub fn ip6(&self) -> Option<[u8; 16]> {
        match self.get_bytes(KEY_IP6) {
            Some(bytes) => {
                if bytes.len() != 16 {
                    return None;
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(bytes);
                Some(ip)
            }
            None => None,
        }
    }

    pub fn eth_fork_id(&self) -> Option<([u8; 4], u64)> {
        let entry = match self.get(KEY_ETH) {
            Some(value) => value,
            None => return None,
        };
        let mut outer = match entry.items() {
            Ok(cursor) => cursor,
            Err(_) => return None,
        };
        let fork_id = match outer.next() {
            Some(Ok(item)) => item,
            _ => return None,
        };
        let mut fields = match fork_id.items() {
            Ok(cursor) => cursor,
            Err(_) => return None,
        };
        let hash_bytes = match fields.next() {
            Some(Ok(item)) => match item.as_bytes() {
                Ok(bytes) => bytes,
                Err(_) => return None,
            },
            _ => return None,
        };
        if hash_bytes.len() != 4 {
            return None;
        }
        let next = match fields.next() {
            Some(Ok(item)) => match item.as_u64() {
                Ok(value) => value,
                Err(_) => return None,
            },
            _ => return None,
        };
        let mut hash = [0u8; 4];
        hash.copy_from_slice(hash_bytes);
        Some((hash, next))
    }

    pub fn compressed_public_key(&self) -> Option<[u8; 33]> {
        match self.get_bytes(KEY_SECP256K1) {
            Some(bytes) => {
                if bytes.len() != 33 || (bytes[0] != 2 && bytes[0] != 3) {
                    return None;
                }
                let mut key = [0u8; 33];
                key.copy_from_slice(bytes);
                Some(key)
            }
            None => None,
        }
    }

    pub fn signing_hash(&self) -> [u8; 32] {
        content_hash(self.content)
    }

    pub fn verify(&self) -> Result<[u8; 64], Error> {
        match self.get_bytes(KEY_ID) {
            Some(scheme) => {
                if !equal(scheme, SCHEME_V4) {
                    return Err(Error::UnknownIdentityScheme);
                }
            }
            None => return Err(Error::UnknownIdentityScheme),
        }
        if self.get(KEY_SECP256K1).is_none() {
            return Err(Error::MissingPublicKey);
        }
        let claimed = match self.compressed_public_key() {
            Some(key) => key,
            None => return Err(Error::InvalidPublicKey),
        };
        let public_key = match secp256k1::decompress_pubkey(&claimed) {
            Some(key) => key,
            None => return Err(Error::InvalidPublicKey),
        };
        if secp256k1::verify(&self.signing_hash(), &self.signature, &public_key) {
            Ok(public_key)
        } else {
            Err(Error::InvalidSignature)
        }
    }

    pub fn node_id(&self) -> Result<[u8; 32], Error> {
        let public_key = self.verify()?;
        Ok(node_id_of(&public_key))
    }
}

pub struct Pair<'a> {
    pub key: &'a [u8],
    pub encoded_value: &'a [u8],
}

pub fn sign_record<'a>(secret: &[u8; 32], sequence: u64, pairs: &[Pair<'a>], out: &mut Vec<u8>) -> Result<(), Error> {
    let public_key = match secp256k1::public_key(secret) {
        Some(key) => key,
        None => return Err(Error::InvalidSecret),
    };
    let compressed = compress_public_key(&public_key);
    let mut scheme_value = Vec::with_capacity(3);
    rlp::encode_bytes(&mut scheme_value, SCHEME_V4);
    let mut key_value = Vec::with_capacity(35);
    rlp::encode_bytes(&mut key_value, &compressed);
    let total = pairs.len() + 2;
    let mut order: Vec<usize> = Vec::with_capacity(total);
    let mut index: usize = 0;
    while index < total {
        order.push(index);
        index += 1;
    }
    let mut sorted: usize = 1;
    while sorted < total {
        let mut slot = sorted;
        while slot > 0 {
            let left = pair_key(pairs, order[slot - 1]);
            let right = pair_key(pairs, order[slot]);
            if less_than(right, left) {
                let moved = order[slot];
                order[slot] = order[slot - 1];
                order[slot - 1] = moved;
                slot -= 1;
            } else if equal(left, right) {
                return Err(Error::KeysNotSorted);
            } else {
                break;
            }
        }
        sorted += 1;
    }
    let mut content = Vec::with_capacity(MAX_RECORD_BYTES);
    rlp::encode_u64(&mut content, sequence);
    let mut position: usize = 0;
    while position < total {
        let which = order[position];
        rlp::encode_bytes(&mut content, pair_key(pairs, which));
        if which == pairs.len() {
            content.extend_from_slice(scheme_value.as_slice());
        } else if which == pairs.len() + 1 {
            content.extend_from_slice(key_value.as_slice());
        } else {
            content.extend_from_slice(pairs[which].encoded_value);
        }
        position += 1;
    }
    let hash = content_hash(content.as_slice());
    let (signature, _) = match secp256k1::sign_recoverable(secret, &hash) {
        Some(signed) => signed,
        None => return Err(Error::InvalidSecret),
    };
    let payload_len = rlp::encoded_len_bytes(&signature) + content.len();
    if rlp::encoded_len_list(payload_len) > MAX_RECORD_BYTES {
        return Err(Error::TooLarge);
    }
    rlp::encode_list_header(out, payload_len);
    rlp::encode_bytes(out, &signature);
    out.extend_from_slice(content.as_slice());
    Ok(())
}

fn pair_key<'a, 'b>(pairs: &'b [Pair<'a>], which: usize) -> &'b [u8] {
    if which == pairs.len() {
        KEY_ID
    } else if which == pairs.len() + 1 {
        KEY_SECP256K1
    } else {
        pairs[which].key
    }
}

pub fn to_text(raw: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(TEXT_PREFIX);
    base64url::encode(raw, out);
}

pub fn from_text(text: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if text.len() < TEXT_PREFIX.len() || !equal(&text[0..TEXT_PREFIX.len()], TEXT_PREFIX) {
        return Err(Error::MissingTextPrefix);
    }
    base64url::decode(&text[TEXT_PREFIX.len()..], out)
}
