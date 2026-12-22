pub struct Shade {
    bits: Vec<u64>,
    any: bool,
    carried: Vec<u64>,
}

fn low_mask(count: usize) -> u64 {
    if count >= 64 {
        u64::MAX
    } else {
        (1u64 << (count as u32)) - 1
    }
}

impl Shade {
    pub fn new() -> Shade {
        Shade { bits: Vec::new(), any: false, carried: Vec::new() }
    }

    pub fn clear(&mut self) {
        self.bits.clear();
        self.any = false;
    }

    fn word(&self, index: usize) -> u64 {
        if index < self.bits.len() {
            self.bits[index]
        } else {
            0
        }
    }

    fn window(&self, start: usize) -> u64 {
        let index = start >> 6;
        let shift = (start & 63) as u32;
        let low = self.word(index) >> shift;
        if shift == 0 {
            low
        } else {
            low | (self.word(index + 1) << (64 - shift))
        }
    }

    fn merge(&mut self, index: usize, mask: u64, value: u64) {
        if index >= self.bits.len() {
            if value == 0 {
                return;
            }
            self.bits.resize(index + 1, 0u64);
        }
        self.bits[index] = (self.bits[index] & !mask) | value;
    }

    fn put(&mut self, start: usize, count: usize, value: u64) {
        let index = start >> 6;
        let shift = (start & 63) as u32;
        let mask = low_mask(count);
        let kept = value & mask;
        self.merge(index, mask << shift, kept << shift);
        if shift != 0 && (shift as usize) + count > 64 {
            self.merge(index + 1, mask >> (64 - shift), kept >> (64 - shift));
        }
    }

    pub fn covers(&self, start: usize, len: usize) -> bool {
        if !self.any {
            return false;
        }
        let mut done: usize = 0;
        while done < len {
            let count = if len - done < 64 { len - done } else { 64 };
            if (self.window(start + done) & low_mask(count)) != 0 {
                return true;
            }
            done += count;
        }
        false
    }

    pub fn set(&mut self, start: usize, len: usize, unknown: bool) {
        if len == 0 || (!unknown && !self.any) {
            return;
        }
        if unknown {
            self.any = true;
        }
        let value = if unknown { u64::MAX } else { 0 };
        let mut done: usize = 0;
        while done < len {
            let count = if len - done < 64 { len - done } else { 64 };
            self.put(start + done, count, value);
            done += count;
        }
    }

    pub fn copy_within(&mut self, from: usize, to: usize, len: usize) {
        if !self.any {
            return;
        }
        let mut carried = std::mem::replace(&mut self.carried, Vec::new());
        carried.clear();
        let mut done: usize = 0;
        while done < len {
            carried.push(self.window(from + done));
            done += 64;
        }
        done = 0;
        while done < len {
            let count = if len - done < 64 { len - done } else { 64 };
            self.put(to + done, count, carried[done >> 6]);
            done += count;
        }
        self.carried = carried;
    }

    pub fn copy_from(&mut self, other: &Shade, from: usize, to: usize, len: usize) {
        if !other.any {
            self.set(to, len, false);
            return;
        }
        self.any = true;
        let mut done: usize = 0;
        while done < len {
            let count = if len - done < 64 { len - done } else { 64 };
            self.put(to + done, count, other.window(from + done));
            done += count;
        }
    }

    pub fn truncate(&mut self, len: usize) {
        if !self.any {
            return;
        }
        let words = (len + 63) / 64;
        if self.bits.len() < words || self.bits.len() == 0 {
            return;
        }
        self.bits.truncate(words);
        if (len & 63) != 0 {
            self.bits[words - 1] &= low_mask(len & 63);
        }
    }
}
