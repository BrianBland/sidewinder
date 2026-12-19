use crate::base64;
use crate::endpoint::Endpoint;
use crate::keys;
use crate::util::bytes_equal;
use crate::util::bytes_less;
use keccak::Keccak256;

pub const MAX_RECORD_BYTES: usize = 300;
pub const SIGNATURE_BYTES: usize = 64;
const TEXT_PREFIX: &[u8] = b"enr:";
const KEY_ID: &[u8] = b"id";
const KEY_SECP256K1: &[u8] = b"secp256k1";
const SCHEME_V4: &[u8] = b"v4";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnrError {
    TooLarge,
    Rlp,
    Shape,
    KeyOrder,
    Scheme,
    PublicKey,
    Signature,
    Text,
    SecretKey,
}

#[derive(Clone, Copy)]
struct Pair {
    key_start: usize,
    key_end: usize,
    value_start: usize,
    value_end: usize,
}

#[derive(Clone)]
pub struct Enr {
    raw: Vec<u8>,
    seq: u64,
    node_id: [u8; 32],
    public_key: [u8; 64],
    pairs: Vec<Pair>,
}

fn content_digest(content: &[u8]) -> [u8; 32] {
    let mut header: Vec<u8> = Vec::new();
    rlp::encode_list_header(&mut header, content.len());
    let mut hasher = Keccak256::new();
    hasher.update(header.as_slice());
    hasher.update(content);
    hasher.finalize()
}

fn port_of(value: Option<&[u8]>) -> Option<u16> {
    let raw = match value {
        Some(bytes) => bytes,
        None => return None,
    };
    let item = match rlp::decode_exact(raw) {
        Ok(decoded) => decoded,
        Err(_) => return None,
    };
    match item.as_u64() {
        Ok(port) => {
            if port > 0 && port <= 0xffff {
                Some(port as u16)
            } else {
                None
            }
        }
        Err(_) => None,
    }
}

impl Enr {
    pub fn decode(raw: &[u8]) -> Result<Enr, EnrError> {
        if raw.len() > MAX_RECORD_BYTES {
            return Err(EnrError::TooLarge);
        }
        let item = match rlp::decode_exact(raw) {
            Ok(decoded) => decoded,
            Err(_) => return Err(EnrError::Rlp),
        };
        let mut cursor = match item.items() {
            Ok(items) => items,
            Err(_) => return Err(EnrError::Shape),
        };
        let payload = item.payload();
        let payload_offset = raw.len() - payload.len();
        let signature_bytes = match cursor.next() {
            Some(Ok(element)) => match element.as_bytes() {
                Ok(bytes) => bytes,
                Err(_) => return Err(EnrError::Shape),
            },
            Some(Err(_)) => return Err(EnrError::Rlp),
            None => return Err(EnrError::Shape),
        };
        if signature_bytes.len() != SIGNATURE_BYTES {
            return Err(EnrError::Signature);
        }
        let content = &payload[cursor.position()..];
        let seq = match cursor.next() {
            Some(Ok(element)) => match element.as_u64() {
                Ok(value) => value,
                Err(_) => return Err(EnrError::Shape),
            },
            Some(Err(_)) => return Err(EnrError::Rlp),
            None => return Err(EnrError::Shape),
        };
        let mut pairs: Vec<Pair> = Vec::new();
        let mut scheme_is_v4 = false;
        let mut public_key: Option<[u8; 64]> = None;
        loop {
            let key = match cursor.next() {
                None => break,
                Some(Err(_)) => return Err(EnrError::Rlp),
                Some(Ok(element)) => match element.as_bytes() {
                    Ok(bytes) => bytes,
                    Err(_) => return Err(EnrError::Shape),
                },
            };
            let key_end = payload_offset + cursor.position();
            let key_payload_start = key_end - key.len();
            let value = match cursor.next() {
                None => return Err(EnrError::Shape),
                Some(Err(_)) => return Err(EnrError::Rlp),
                Some(Ok(element)) => element,
            };
            let value_end = payload_offset + cursor.position();
            if pairs.len() > 0 {
                let previous = pairs[pairs.len() - 1];
                if !bytes_less(&raw[previous.key_start..previous.key_end], key) {
                    return Err(EnrError::KeyOrder);
                }
            }
            if bytes_equal(key, KEY_ID) {
                match value.as_bytes() {
                    Ok(bytes) => scheme_is_v4 = bytes_equal(bytes, SCHEME_V4),
                    Err(_) => return Err(EnrError::Scheme),
                }
            }
            if bytes_equal(key, KEY_SECP256K1) {
                let bytes = match value.as_bytes() {
                    Ok(bytes) => bytes,
                    Err(_) => return Err(EnrError::PublicKey),
                };
                if bytes.len() != 33 {
                    return Err(EnrError::PublicKey);
                }
                let mut compressed = [0u8; 33];
                let mut index: usize = 0;
                while index < 33 {
                    compressed[index] = bytes[index];
                    index += 1;
                }
                public_key = keys::decompress(&compressed);
            }
            pairs.push(Pair {
                key_start: key_payload_start,
                key_end: key_end,
                value_start: key_end,
                value_end: value_end,
            });
        }
        if !scheme_is_v4 {
            return Err(EnrError::Scheme);
        }
        let public_key = match public_key {
            Some(point) => point,
            None => return Err(EnrError::PublicKey),
        };
        let mut signature = [0u8; 64];
        let mut s_half = [0u8; 32];
        let mut index: usize = 0;
        while index < 64 {
            signature[index] = signature_bytes[index];
            if index >= 32 {
                s_half[index - 32] = signature_bytes[index];
            }
            index += 1;
        }
        if !secp256k1::is_low_s(&s_half) {
            return Err(EnrError::Signature);
        }
        let digest = content_digest(content);
        if !secp256k1::verify(&digest, &signature, &public_key) {
            return Err(EnrError::Signature);
        }
        let mut owned: Vec<u8> = Vec::with_capacity(raw.len());
        owned.extend_from_slice(raw);
        Ok(Enr {
            raw: owned,
            seq: seq,
            node_id: keys::node_id(&public_key),
            public_key: public_key,
            pairs: pairs,
        })
    }

    pub fn sign(secret: &[u8; 32], seq: u64, entries: &[(&[u8], &[u8])]) -> Result<Enr, EnrError> {
        let public = match secp256k1::public_key(secret) {
            Some(point) => point,
            None => return Err(EnrError::SecretKey),
        };
        let compressed = match keys::compress(&public) {
            Some(bytes) => bytes,
            None => return Err(EnrError::SecretKey),
        };
        let mut id_value: Vec<u8> = Vec::new();
        rlp::encode_bytes(&mut id_value, SCHEME_V4);
        let mut key_value: Vec<u8> = Vec::new();
        rlp::encode_bytes(&mut key_value, compressed.as_slice());
        let mut all: Vec<(&[u8], &[u8])> = Vec::with_capacity(entries.len() + 2);
        let mut index: usize = 0;
        while index < entries.len() {
            all.push(entries[index]);
            index += 1;
        }
        all.push((KEY_ID, id_value.as_slice()));
        all.push((KEY_SECP256K1, key_value.as_slice()));
        let mut sorted: usize = 1;
        while sorted < all.len() {
            let mut slot = sorted;
            while slot > 0 && bytes_less(all[slot].0, all[slot - 1].0) {
                let moved = all[slot];
                all[slot] = all[slot - 1];
                all[slot - 1] = moved;
                slot -= 1;
            }
            sorted += 1;
        }
        let mut content: Vec<u8> = Vec::new();
        rlp::encode_u64(&mut content, seq);
        index = 0;
        while index < all.len() {
            rlp::encode_bytes(&mut content, all[index].0);
            content.extend_from_slice(all[index].1);
            index += 1;
        }
        let digest = content_digest(content.as_slice());
        let signature = match secp256k1::sign_recoverable(secret, &digest) {
            Some((bytes, _)) => bytes,
            None => return Err(EnrError::SecretKey),
        };
        let mut body: Vec<u8> = Vec::new();
        rlp::encode_bytes(&mut body, signature.as_slice());
        body.extend_from_slice(content.as_slice());
        let mut raw: Vec<u8> = Vec::new();
        rlp::encode_list_header(&mut raw, body.len());
        raw.extend_from_slice(body.as_slice());
        Enr::decode(raw.as_slice())
    }

    pub fn from_text(text: &[u8]) -> Result<Enr, EnrError> {
        if text.len() < TEXT_PREFIX.len() || !bytes_equal(&text[0..TEXT_PREFIX.len()], TEXT_PREFIX) {
            return Err(EnrError::Text);
        }
        let body = &text[TEXT_PREFIX.len()..];
        if body.len() > (MAX_RECORD_BYTES * 4 + 2) / 3 {
            return Err(EnrError::TooLarge);
        }
        let mut raw: Vec<u8> = Vec::new();
        if !base64::decode_url(body, &mut raw) {
            return Err(EnrError::Text);
        }
        Enr::decode(raw.as_slice())
    }

    pub fn to_text(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(TEXT_PREFIX);
        base64::encode_url(self.raw.as_slice(), out);
    }

    pub fn raw(&self) -> &[u8] {
        self.raw.as_slice()
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn node_id(&self) -> &[u8; 32] {
        &self.node_id
    }

    pub fn public_key(&self) -> &[u8; 64] {
        &self.public_key
    }

    pub fn signature(&self) -> &[u8] {
        match rlp::decode_prefix(self.raw.as_slice(), self.raw.len() - self.payload_len()) {
            Ok((item, _)) => item.payload(),
            Err(_) => &self.raw.as_slice()[0..0],
        }
    }

    fn payload_len(&self) -> usize {
        match rlp::decode_header(self.raw.as_slice(), 0) {
            Ok(header) => header.payload_len,
            Err(_) => 0,
        }
    }

    pub fn entry_count(&self) -> usize {
        self.pairs.len()
    }

    pub fn entry(&self, index: usize) -> Option<(&[u8], &[u8])> {
        if index >= self.pairs.len() {
            return None;
        }
        let pair = self.pairs[index];
        let raw = self.raw.as_slice();
        Some((&raw[pair.key_start..pair.key_end], &raw[pair.value_start..pair.value_end]))
    }

    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        let raw = self.raw.as_slice();
        let mut index: usize = 0;
        while index < self.pairs.len() {
            let pair = self.pairs[index];
            if bytes_equal(&raw[pair.key_start..pair.key_end], key) {
                return Some(&raw[pair.value_start..pair.value_end]);
            }
            index += 1;
        }
        None
    }

    pub fn get_bytes(&self, key: &[u8]) -> Option<&[u8]> {
        let value = match self.get(key) {
            Some(bytes) => bytes,
            None => return None,
        };
        match rlp::decode_exact(value) {
            Ok(item) => match item.as_bytes() {
                Ok(bytes) => Some(bytes),
                Err(_) => None,
            },
            Err(_) => None,
        }
    }

    pub fn ip4(&self) -> Option<[u8; 4]> {
        let bytes = match self.get_bytes(b"ip") {
            Some(value) => value,
            None => return None,
        };
        if bytes.len() != 4 {
            return None;
        }
        Some([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    pub fn ip6(&self) -> Option<[u8; 16]> {
        let bytes = match self.get_bytes(b"ip6") {
            Some(value) => value,
            None => return None,
        };
        if bytes.len() != 16 {
            return None;
        }
        let mut address = [0u8; 16];
        let mut index: usize = 0;
        while index < 16 {
            address[index] = bytes[index];
            index += 1;
        }
        Some(address)
    }

    pub fn udp4(&self) -> Option<u16> {
        port_of(self.get(b"udp"))
    }

    pub fn tcp4(&self) -> Option<u16> {
        port_of(self.get(b"tcp"))
    }

    pub fn udp6(&self) -> Option<u16> {
        match port_of(self.get(b"udp6")) {
            Some(port) => Some(port),
            None => self.udp4(),
        }
    }

    pub fn tcp6(&self) -> Option<u16> {
        match port_of(self.get(b"tcp6")) {
            Some(port) => Some(port),
            None => self.tcp4(),
        }
    }

    pub fn udp_endpoint(&self) -> Option<Endpoint> {
        match (self.ip4(), self.udp4()) {
            (Some(address), Some(port)) => return Some(Endpoint::v4(address, port)),
            _ => {}
        }
        match (self.ip6(), self.udp6()) {
            (Some(address), Some(port)) => Some(Endpoint::v6(address, port)),
            _ => None,
        }
    }
}
