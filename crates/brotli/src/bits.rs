use crate::Error;

pub struct BitReader<'a> {
    pub input: &'a [u8],
    pub position: usize,
    pub buffer: u64,
    pub count: u32,
}

impl<'a> BitReader<'a> {
    pub fn new(input: &'a [u8], position: usize) -> BitReader<'a> {
        BitReader { input: input, position: position, buffer: 0, count: 0 }
    }

    pub fn refill(&mut self) {
        let length = self.input.len();
        let at = self.position;
        if length - at >= 8 {
            let word = u64::from_le_bytes([
                self.input[at],
                self.input[at + 1],
                self.input[at + 2],
                self.input[at + 3],
                self.input[at + 4],
                self.input[at + 5],
                self.input[at + 6],
                self.input[at + 7],
            ]);
            self.buffer |= word << self.count;
            self.position = at + (((63 - self.count) >> 3) as usize);
            self.count |= 56;
            return;
        }
        while self.count <= 56 && self.position < length {
            self.buffer |= (self.input[self.position] as u64) << self.count;
            self.position += 1;
            self.count += 8;
        }
    }

    pub fn consume(&mut self, width: u32) {
        self.buffer >>= width;
        self.count -= width;
    }

    pub fn take(&mut self, width: u32) -> Result<u32, Error> {
        if self.count < width {
            self.refill();
            if self.count < width {
                return Err(Error::Truncated);
            }
        }
        let value = (self.buffer & ((1u64 << width) - 1)) as u32;
        self.consume(width);
        Ok(value)
    }

    pub fn align_to_byte(&mut self) -> usize {
        let whole_bytes = (self.count >> 3) as usize;
        self.position -= whole_bytes;
        self.buffer = 0;
        self.count = 0;
        self.position
    }

    pub fn padding_is_zero(&mut self) -> bool {
        let width = self.count & 7;
        let padding = self.buffer & ((1u64 << width) - 1);
        self.consume(width);
        padding == 0
    }
}
