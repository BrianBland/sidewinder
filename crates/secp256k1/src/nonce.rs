use hmac::hmac_sha256;

pub struct NonceGenerator {
    key: [u8; 32],
    value: [u8; 32],
    started: bool,
}

fn seed_block(value: &[u8; 32], marker: u8, secret: &[u8; 32], msg_hash: &[u8; 32]) -> [u8; 97] {
    let mut block = [0u8; 97];
    let mut i = 0;
    while i < 32 {
        block[i] = value[i];
        block[33 + i] = secret[i];
        block[65 + i] = msg_hash[i];
        i += 1;
    }
    block[32] = marker;
    block
}

impl NonceGenerator {
    pub fn new(secret: &[u8; 32], msg_hash: &[u8; 32]) -> NonceGenerator {
        let mut key = [0u8; 32];
        let mut value = [1u8; 32];
        key = hmac_sha256(&key, &seed_block(&value, 0, secret, msg_hash));
        value = hmac_sha256(&key, &value);
        key = hmac_sha256(&key, &seed_block(&value, 1, secret, msg_hash));
        value = hmac_sha256(&key, &value);
        NonceGenerator { key, value, started: false }
    }

    pub fn next_candidate(&mut self) -> [u8; 32] {
        if self.started {
            let mut block = [0u8; 33];
            let mut i = 0;
            while i < 32 {
                block[i] = self.value[i];
                i += 1;
            }
            self.key = hmac_sha256(&self.key, &block);
            self.value = hmac_sha256(&self.key, &self.value);
        }
        self.started = true;
        self.value = hmac_sha256(&self.key, &self.value);
        self.value
    }
}
