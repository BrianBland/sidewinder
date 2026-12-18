#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

use sha256::Sha256;

pub const MAC_BYTES: usize = 32;
pub const HKDF_MAX_OUTPUT_BYTES: usize = 8160;

pub struct HmacSha256Key {
    inner_state: [u32; 8],
    outer_state: [u32; 8],
}

impl HmacSha256Key {
    pub fn new(key: &[u8]) -> HmacSha256Key {
        let mut key_block = [0u8; 64];
        if key.len() > 64 {
            let hashed_key = sha256::sha256(key);
            let mut index: usize = 0;
            while index < 32 {
                key_block[index] = hashed_key[index];
                index += 1;
            }
        } else {
            let mut index: usize = 0;
            while index < key.len() {
                key_block[index] = key[index];
                index += 1;
            }
        }

        let mut inner_block = [0u8; 64];
        let mut outer_block = [0u8; 64];
        let mut index: usize = 0;
        while index < 64 {
            inner_block[index] = key_block[index] ^ 0x36;
            outer_block[index] = key_block[index] ^ 0x5c;
            index += 1;
        }

        let mut inner_state = sha256::INITIAL_STATE;
        let mut outer_state = sha256::INITIAL_STATE;
        sha256::compress(&mut inner_state, &inner_block);
        sha256::compress(&mut outer_state, &outer_block);
        HmacSha256Key {
            inner_state: inner_state,
            outer_state: outer_state,
        }
    }

    pub fn start(&self) -> HmacSha256 {
        HmacSha256 {
            inner: Sha256::from_midstate(self.inner_state, 1),
            outer_state: self.outer_state,
        }
    }

    pub fn mac(&self, message: &[u8]) -> [u8; 32] {
        let mut running = self.start();
        running.update(message);
        running.finalize()
    }
}

pub struct HmacSha256 {
    inner: Sha256,
    outer_state: [u32; 8],
}

impl HmacSha256 {
    pub fn new(key: &[u8]) -> HmacSha256 {
        let prepared = HmacSha256Key::new(key);
        prepared.start()
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        let outer_state = self.outer_state;
        let inner_digest = self.inner.finalize();
        let mut outer = Sha256::from_midstate(outer_state, 1);
        outer.update(inner_digest.as_slice());
        outer.finalize()
    }
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut running = HmacSha256::new(key);
    running.update(message);
    running.finalize()
}

pub fn hkdf_extract(salt: &[u8], input_key_material: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, input_key_material)
}

pub fn hkdf_expand(pseudorandom_key: &[u8], info: &[u8], output: &mut [u8]) -> bool {
    let total = output.len();
    if total > HKDF_MAX_OUTPUT_BYTES {
        return false;
    }
    let prepared = HmacSha256Key::new(pseudorandom_key);
    let mut previous = [0u8; 32];
    let mut block_number: u32 = 1;
    let mut position: usize = 0;
    while position < total {
        let mut running = prepared.start();
        if block_number > 1 {
            running.update(previous.as_slice());
        }
        running.update(info);
        let counter = [block_number as u8];
        running.update(counter.as_slice());
        previous = running.finalize();

        let mut index: usize = 0;
        while index < 32 && position < total {
            output[position] = previous[index];
            position += 1;
            index += 1;
        }
        block_number += 1;
    }
    true
}

pub fn hkdf(salt: &[u8], input_key_material: &[u8], info: &[u8], output: &mut [u8]) -> bool {
    if output.len() > HKDF_MAX_OUTPUT_BYTES {
        return false;
    }
    let pseudorandom_key = hkdf_extract(salt, input_key_material);
    hkdf_expand(pseudorandom_key.as_slice(), info, output)
}
