use crate::error::Error;

pub use u256::U256;

pub fn keccak256(bytes: &[u8]) -> [u8; 32] {
    keccak::keccak256(bytes)
}

pub fn keccak256_many(inputs: &[&[u8]], out: &mut [[u8; 32]]) {
    keccak::keccak256_many(inputs, out)
}

pub struct Hasher {
    inner: keccak::Keccak256,
}

impl Hasher {
    pub fn new() -> Hasher {
        Hasher { inner: keccak::Keccak256::new() }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.inner.finalize()
    }
}

#[derive(Clone, Copy)]
pub struct Item {
    pub list: bool,
    pub payload_offset: usize,
    pub payload_len: usize,
}

pub fn item_at(input: &[u8], at: usize) -> Result<Item, Error> {
    match rlp::decode_header(input, at) {
        Ok(header) => Ok(Item {
            list: header.list,
            payload_offset: header.payload_offset,
            payload_len: header.payload_len,
        }),
        Err(_) => Err(Error::MalformedRlp),
    }
}

pub fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    rlp::encode_bytes(out, bytes);
}

pub fn bytes_len(bytes: &[u8]) -> usize {
    rlp::encoded_len_bytes(bytes)
}

pub fn u64_len(value: u64) -> usize {
    rlp::encoded_len_u64(value)
}

pub fn put_u64(out: &mut Vec<u8>, value: u64) {
    rlp::encode_u64(out, value);
}

pub fn put_be_trimmed(out: &mut Vec<u8>, bytes: &[u8]) {
    rlp::encode_be_trimmed(out, bytes);
}

pub fn put_list_header(out: &mut Vec<u8>, payload_len: usize) {
    rlp::encode_list_header(out, payload_len);
}

pub fn put_list(out: &mut Vec<u8>, payload: &[u8]) {
    put_list_header(out, payload.len());
    out.extend_from_slice(payload);
}

pub fn put_word(out: &mut Vec<u8>, word: U256) {
    let bytes = word_to_be(word);
    put_be_trimmed(out, bytes.as_slice());
}

pub fn word_from_be(bytes: &[u8; 32]) -> U256 {
    U256::from_be_bytes(bytes)
}

pub fn word_to_be(word: U256) -> [u8; 32] {
    U256::to_be_bytes(word)
}

pub fn zero_word() -> U256 {
    U256([0u64; 4])
}

pub fn word_less_than(left: U256, right: U256) -> bool {
    U256::lt(left, right)
}

pub fn word_checked_add(left: U256, right: U256) -> Option<U256> {
    let (sum, overflowed) = U256::overflowing_add(left, right);
    if overflowed {
        None
    } else {
        Some(sum)
    }
}
