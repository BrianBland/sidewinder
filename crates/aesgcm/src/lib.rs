mod ghash;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use aes::Aes128;
use ghash::Ghash;
use ghash::GhashKey;

pub const KEY_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const MAX_DATA_BYTES: u64 = (1u64 << 36) - 32;
pub const MAX_AAD_BYTES: u64 = (1u64 << 61) - 1;

pub struct AuthenticationFailed;

pub fn tags_equal(left: &[u8; 16], right: &[u8; 16]) -> bool {
    let mut difference = 0u8;
    let mut index: usize = 0;
    while index < 16 {
        difference |= left[index] ^ right[index];
        index += 1;
    }
    difference == 0
}

fn counter_block(nonce: &[u8; 12], counter: u32) -> [u8; 16] {
    let mut block = [0u8; 16];
    let mut index: usize = 0;
    while index < 12 {
        block[index] = nonce[index];
        index += 1;
    }
    let tail = counter.to_be_bytes();
    index = 0;
    while index < 4 {
        block[12 + index] = tail[index];
        index += 1;
    }
    block
}

fn lengths_in_range(aad: &[u8], data: &[u8]) -> bool {
    (aad.len() as u64) <= MAX_AAD_BYTES && (data.len() as u64) <= MAX_DATA_BYTES
}

pub struct Aes128Gcm {
    cipher: Aes128,
    hash_key: GhashKey,
}

impl Aes128Gcm {
    pub fn new(key: &[u8; 16]) -> Aes128Gcm {
        let cipher = Aes128::new(key);
        let mut hash_subkey = [0u8; 16];
        cipher.encrypt_block(&mut hash_subkey);
        Aes128Gcm { cipher: cipher, hash_key: GhashKey::new(&hash_subkey) }
    }

    fn apply_keystream(&self, nonce: &[u8; 12], data: &mut [u8]) {
        let total = data.len();
        let mut counter: u32 = 2;
        let mut at: usize = 0;
        while at + 64 <= total {
            let mut pads = [0u8; 64];
            let mut lane: usize = 0;
            while lane < 4 {
                let block = counter_block(nonce, counter.wrapping_add(lane as u32));
                let mut index: usize = 0;
                while index < 16 {
                    pads[16 * lane + index] = block[index];
                    index += 1;
                }
                lane += 1;
            }
            self.cipher.encrypt_four_blocks(&mut pads);
            let mut index: usize = 0;
            while index < 64 {
                data[at + index] ^= pads[index];
                index += 1;
            }
            counter = counter.wrapping_add(4);
            at += 64;
        }
        while at < total {
            let mut pad = counter_block(nonce, counter);
            self.cipher.encrypt_block(&mut pad);
            let mut index: usize = 0;
            while index < 16 && at + index < total {
                data[at + index] ^= pad[index];
                index += 1;
            }
            counter = counter.wrapping_add(1);
            at += 16;
        }
    }

    fn authenticate(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut running = Ghash::new();
        running.update_padded(&self.hash_key, aad);
        running.update_padded(&self.hash_key, ciphertext);
        let mut tag = running.finish(&self.hash_key, aad.len() as u64, ciphertext.len() as u64);
        let mut mask = counter_block(nonce, 1);
        self.cipher.encrypt_block(&mut mask);
        let mut index: usize = 0;
        while index < 16 {
            tag[index] ^= mask[index];
            index += 1;
        }
        tag
    }

    pub fn seal_in_place(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        assert!(lengths_in_range(aad, data));
        self.apply_keystream(nonce, data);
        self.authenticate(nonce, aad, data)
    }

    pub fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AuthenticationFailed> {
        if !lengths_in_range(aad, data) {
            return Err(AuthenticationFailed);
        }
        let expected = self.authenticate(nonce, aad, data);
        if !tags_equal(&expected, tag) {
            return Err(AuthenticationFailed);
        }
        self.apply_keystream(nonce, data);
        Ok(())
    }

    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(plaintext);
        let end = out.len();
        let tag = self.seal_in_place(nonce, aad, &mut out.as_mut_slice()[start..end]);
        out.extend_from_slice(tag.as_slice());
    }

    pub fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        sealed: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), AuthenticationFailed> {
        if sealed.len() < TAG_BYTES {
            return Err(AuthenticationFailed);
        }
        let length = sealed.len() - TAG_BYTES;
        let mut tag = [0u8; 16];
        let mut index: usize = 0;
        while index < 16 {
            tag[index] = sealed[length + index];
            index += 1;
        }
        if !lengths_in_range(aad, &sealed[0..length]) {
            return Err(AuthenticationFailed);
        }
        let expected = self.authenticate(nonce, aad, &sealed[0..length]);
        if !tags_equal(&expected, &tag) {
            return Err(AuthenticationFailed);
        }
        let start = out.len();
        out.extend_from_slice(&sealed[0..length]);
        let end = out.len();
        self.apply_keystream(nonce, &mut out.as_mut_slice()[start..end]);
        Ok(())
    }
}

pub fn seal_in_place(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    Aes128Gcm::new(key).seal_in_place(nonce, aad, data)
}

pub fn open_in_place(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AuthenticationFailed> {
    Aes128Gcm::new(key).open_in_place(nonce, aad, data, tag)
}

pub fn seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8], out: &mut Vec<u8>) {
    Aes128Gcm::new(key).seal(nonce, aad, plaintext, out)
}

pub fn open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    sealed: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), AuthenticationFailed> {
    Aes128Gcm::new(key).open(nonce, aad, sealed, out)
}
