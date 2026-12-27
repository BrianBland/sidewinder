use keccak::keccak_f1600;

const RATE: usize = 136;

#[derive(Clone, Copy)]
pub struct KeccakState {
    lanes: [u64; 25],
    position: usize,
}

impl KeccakState {
    pub fn new() -> KeccakState {
        KeccakState { lanes: [0u64; 25], position: 0 }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut lanes = self.lanes;
        let mut position = self.position % RATE;
        let mut at: usize = 0;
        while at < data.len() {
            if position % 8 == 0 && at + 8 <= data.len() {
                let word = u64::from_le_bytes([
                    data[at],
                    data[at + 1],
                    data[at + 2],
                    data[at + 3],
                    data[at + 4],
                    data[at + 5],
                    data[at + 6],
                    data[at + 7],
                ]);
                lanes[position >> 3] ^= word;
                position += 8;
                at += 8;
            } else {
                lanes[position >> 3] ^= (data[at] as u64) << (8 * (position & 7));
                position += 1;
                at += 1;
            }
            if position == RATE {
                keccak_f1600(&mut lanes);
                position = 0;
            }
        }
        self.lanes = lanes;
        self.position = position;
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut lanes = self.lanes;
        let position = self.position % RATE;
        lanes[position >> 3] ^= 1u64 << (8 * (position & 7));
        lanes[(RATE - 1) >> 3] ^= 0x80u64 << (8 * ((RATE - 1) & 7));
        keccak_f1600(&mut lanes);
        let mut out = [0u8; 32];
        let mut lane: usize = 0;
        while lane < 4 {
            let bytes = lanes[lane].to_le_bytes();
            let mut index: usize = 0;
            while index < 8 {
                out[lane * 8 + index] = bytes[index];
                index += 1;
            }
            lane += 1;
        }
        out
    }
}
