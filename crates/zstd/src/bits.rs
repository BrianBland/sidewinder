use crate::Error;
use crate::le64;

pub struct ForwardBits<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> ForwardBits<'a> {
    pub fn new(bytes: &'a [u8]) -> ForwardBits<'a> {
        ForwardBits { bytes, position: 0 }
    }

    pub fn read(&mut self, count: usize) -> u32 {
        let mut value: u32 = 0;
        let mut taken = 0;
        while taken < count {
            let at = self.position + taken;
            let index = at >> 3;
            let shift = at & 7;
            let width = if 8 - shift < count - taken { 8 - shift } else { count - taken };
            if index < self.bytes.len() {
                let field = (self.bytes[index] as u32 >> shift) & ((1u32 << width) - 1);
                value |= field << taken;
            }
            taken += width;
        }
        self.position += count;
        value
    }

    pub fn rewind_one(&mut self) {
        self.position -= 1;
    }

    pub fn bytes_consumed(&self) -> Result<usize, Error> {
        let consumed = (self.position + 7) >> 3;
        if consumed > self.bytes.len() {
            return Err(Error::Truncated);
        }
        Ok(consumed)
    }
}

pub struct ReverseBits<'a> {
    bytes: &'a [u8],
    cursor: usize,
    window: u64,
    available: u32,
    padded: u32,
}

impl<'a> ReverseBits<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<ReverseBits<'a>, Error> {
        if bytes.len() == 0 {
            return Err(Error::Corrupt);
        }
        let last = bytes[bytes.len() - 1];
        if last == 0 {
            return Err(Error::Corrupt);
        }
        let mut reader = ReverseBits { bytes, cursor: bytes.len(), window: 0, available: 0, padded: 0 };
        reader.refill();
        reader.available -= last.leading_zeros() + 1;
        Ok(reader)
    }

    fn refill(&mut self) {
        if self.cursor >= 8 {
            let take = ((64 - self.available) >> 3) as usize;
            if take == 0 {
                return;
            }
            let word = le64(self.bytes, self.cursor - 8);
            if take == 8 {
                self.window = word;
            } else {
                let width = 8 * take as u32;
                self.window = (self.window << width) | (word >> (64 - width));
            }
            self.cursor -= take;
            self.available += 8 * take as u32;
            return;
        }
        while self.available <= 56 && self.cursor > 0 {
            self.cursor -= 1;
            self.window = (self.window << 8) | self.bytes[self.cursor] as u64;
            self.available += 8;
        }
    }

    #[inline(never)]
    fn fill(&mut self, count: u32) {
        self.refill();
        if self.available < count {
            let pad = count - self.available;
            self.window <<= pad;
            self.available += pad;
            self.padded += pad;
        }
    }

    #[inline(always)]
    pub fn peek(&mut self, count: u32) -> u64 {
        if count == 0 {
            return 0;
        }
        if self.available < count {
            self.fill(count);
        }
        (self.window >> (self.available - count)) & ((1u64 << count) - 1)
    }

    #[inline(always)]
    pub fn consume(&mut self, count: u32) {
        self.available -= count;
    }

    #[inline(always)]
    pub fn read(&mut self, count: u32) -> u64 {
        let value = self.peek(count);
        self.available -= count;
        value
    }

    pub fn overran(&self) -> bool {
        self.available < self.padded
    }

    pub fn finished(&self) -> bool {
        self.cursor == 0 && self.available == self.padded
    }
}
