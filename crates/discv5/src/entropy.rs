use hmac::hmac_sha256;

pub struct Entropy {
    key: [u8; 32],
    counter: u64,
}

impl Entropy {
    pub fn new(seed: &[u8; 32]) -> Entropy {
        Entropy { key: *seed, counter: 0 }
    }

    pub fn reseed(&mut self, material: &[u8]) {
        self.key = hmac_sha256(self.key.as_slice(), material);
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        let total = out.len();
        let mut position: usize = 0;
        while position < total {
            let counter_bytes = self.counter.to_be_bytes();
            let block = hmac_sha256(self.key.as_slice(), counter_bytes.as_slice());
            self.counter = self.counter.wrapping_add(1);
            let mut index: usize = 0;
            while index < 32 && position < total {
                out[position] = block[index];
                position += 1;
                index += 1;
            }
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill(bytes.as_mut_slice());
        u64::from_be_bytes(bytes)
    }

    pub fn secret_key(&mut self) -> ([u8; 32], [u8; 64]) {
        loop {
            let mut candidate = [0u8; 32];
            self.fill(candidate.as_mut_slice());
            match secp256k1::public_key(&candidate) {
                Some(public) => return (candidate, public),
                None => continue,
            }
        }
    }
}
