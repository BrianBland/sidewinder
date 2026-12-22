use crate::asm::{
    small, At, ABOVE, ABOVE_EQUAL, ADC, ADD, AND, BELOW, BELOW_EQUAL, CMP, EQUAL, LESS, NOT_EQUAL, OR, R15, RAX, RDX, SAR, SBB, SHL, SHR,
    SUB, XOR,
};
use crate::pool::{width, Kind, Place, Pool, Word, ZERO};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Carry {
    No,
    Flag,
}

pub fn opposite(condition: u8) -> u8 {
    condition ^ 1
}

fn plain_sum(left: [u64; 4], right: [u64; 4]) -> [u64; 4] {
    u256::U256(left).add(u256::U256(right)).0
}

fn plain_difference(left: [u64; 4], right: [u64; 4]) -> [u64; 4] {
    u256::U256(left).sub(u256::U256(right)).0
}

impl Pool {
    pub fn constant_word(&mut self, value: [u64; 4]) -> Word {
        [self.constant(value[0]), self.constant(value[1]), self.constant(value[2]), self.constant(value[3])]
    }

    pub fn limbs_of(&self, word: Word) -> usize {
        let mut count: usize = 4;
        while count > 0 && self.is_zero(word[count - 1]) {
            count -= 1;
        }
        count
    }

    pub fn bits_of(&self, word: Word) -> u32 {
        let count = self.limbs_of(word);
        if count == 0 { 0 } else { (count as u32 - 1) * 64 + self.bits(word[count - 1]) }
    }

    pub fn sum(&mut self, left: Word, right: Word) -> Word {
        if let (Some(a), Some(b)) = (self.word_value(left), self.word_value(right)) {
            return self.constant_word(plain_sum(a, b));
        }
        let mut out = [ZERO; 4];
        let mut carry = Carry::No;
        let mut index: usize = 0;
        while index < 4 {
            let (mut a, mut b) = (left[index], right[index]);
            if self.value(a).is_some() {
                (a, b) = (b, a);
            }
            if carry == Carry::No {
                if self.is_zero(b) {
                    out[index] = self.share(a);
                } else if self.is_zero(a) {
                    out[index] = self.share(b);
                } else {
                    let most = self.bits(a).max(self.bits(b));
                    let reg = self.copy(a, a != b);
                    self.apply(ADD, reg, b);
                    if most < 64 {
                        out[index] = self.bind(reg, most + 1);
                    } else {
                        carry = Carry::Flag;
                        out[index] = self.bind(reg, 64);
                    }
                }
            } else {
                let most = self.bits(a).max(self.bits(b));
                let reg = self.copy(a, a != b);
                self.apply(ADC, reg, b);
                if most == 0 {
                    carry = Carry::No;
                    out[index] = self.bind(reg, 1);
                } else if most < 64 {
                    carry = Carry::No;
                    out[index] = self.bind(reg, most + 1);
                } else {
                    out[index] = self.bind(reg, 64);
                }
            }
            index += 1;
        }
        out
    }

    pub fn difference(&mut self, left: Word, right: Word) -> Word {
        if let (Some(a), Some(b)) = (self.word_value(left), self.word_value(right)) {
            return self.constant_word(plain_difference(a, b));
        }
        if left == right {
            return self.constant_word([0; 4]);
        }
        let mut out = [ZERO; 4];
        let mut borrow = Carry::No;
        let mut index: usize = 0;
        while index < 4 {
            let (a, b) = (left[index], right[index]);
            if borrow == Carry::No {
                if self.is_zero(b) {
                    out[index] = self.share(a);
                } else {
                    let reg = self.copy(a, a != b);
                    self.apply(SUB, reg, b);
                    borrow = Carry::Flag;
                    out[index] = self.bind(reg, 64);
                }
            } else {
                let reg = self.copy(a, a != b);
                self.apply(SBB, reg, b);
                out[index] = self.bind(reg, 64);
            }
            index += 1;
        }
        out
    }

    pub fn less(&mut self, left: Word, right: Word, signed: bool) -> Word {
        if let (Some(a), Some(b)) = (self.word_value(left), self.word_value(right)) {
            let (a, b) = (u256::U256(a), u256::U256(b));
            return self.constant_word([(if signed { a.slt(b) } else { a.lt(b) }) as u64, 0, 0, 0]);
        }
        let mut top = self.limbs_of(left).max(self.limbs_of(right));
        let mut signed = signed;
        if signed && top < 4 {
            signed = false;
        }
        if top == 0 || left == right {
            return self.constant_word([0; 4]);
        }
        let mut index: usize = 0;
        while index + 1 < top && (left[index] == right[index] || (self.is_zero(left[index]) && self.is_zero(right[index]))) {
            index += 1;
        }
        if !signed {
            while top > index + 1 && left[top - 1] == right[top - 1] {
                top -= 1;
            }
        }
        if index + 1 == top {
            self.compare(left[index], right[index]);
        } else {
            self.compare(left[index], right[index]);
            index += 1;
            while index < top {
                self.fetch(R15, left[index]);
                self.apply(SBB, R15, right[index]);
                index += 1;
            }
        }
        self.raise(if signed { LESS } else { BELOW })
    }

    pub fn equal(&mut self, left: Word, right: Word) -> Word {
        let mut differing = [(ZERO, ZERO); 4];
        let mut count: usize = 0;
        let mut index: usize = 0;
        while index < 4 {
            let (a, b) = (left[index], right[index]);
            if a != b {
                match (self.value(a), self.value(b)) {
                    (Some(x), Some(y)) => {
                        if x != y {
                            return self.constant_word([0; 4]);
                        }
                    }
                    (Some(_), None) => {
                        differing[count] = (b, a);
                        count += 1;
                    }
                    _ => {
                        differing[count] = (a, b);
                        count += 1;
                    }
                }
            }
            index += 1;
        }
        if count == 0 {
            return self.constant_word([1, 0, 0, 0]);
        }
        if count == 1 {
            self.compare(differing[0].0, differing[0].1);
            return self.raise(EQUAL);
        }
        index = 0;
        while index < count {
            let (a, b) = differing[index];
            let to = if index == 0 { R15 } else { RDX };
            if self.is_zero(b) && index > 0 {
                self.apply(OR, R15, a);
            } else {
                match self.value(b) {
                    Some(0) => self.fetch(to, a),
                    Some(value) if !small(value) => {
                        self.code.set(to, value);
                        self.apply(XOR, to, a);
                    }
                    _ => {
                        self.fetch(to, a);
                        self.apply(XOR, to, b);
                    }
                }
                if index > 0 {
                    self.code.alu(OR, R15, RDX);
                }
            }
            index += 1;
        }
        self.raise(EQUAL)
    }

    pub fn test_zero(&mut self, word: Word) -> Option<bool> {
        let mut first = true;
        let mut only = ZERO;
        let mut count: usize = 0;
        for id in word {
            match self.value(id) {
                Some(0) => {}
                Some(_) => return Some(false),
                None => {
                    only = id;
                    count += 1;
                }
            }
        }
        if count == 0 {
            return Some(true);
        }
        if count == 1 {
            match self.place(only) {
                Place::Reg(reg) => self.code.test(reg, reg),
                Place::At(at) => self.code.alu_at_set(CMP, at, 0),
                Place::Set(_) => {}
            }
            return None;
        }
        for id in word {
            if self.is_zero(id) {
                continue;
            }
            if first {
                self.fetch(R15, id);
                first = false;
            } else {
                self.apply(OR, R15, id);
            }
        }
        None
    }

    pub fn is_zero_word(&mut self, word: Word) -> Word {
        if let Kind::Flag(condition) = self.limb(word[0]).kind {
            if self.limb(word[0]).refs == 1 {
                self.flag = ZERO;
                return self.raise(opposite(condition));
            }
        }
        self.settle();
        match self.test_zero(word) {
            Some(zero) => self.constant_word([zero as u64, 0, 0, 0]),
            None => self.raise(EQUAL),
        }
    }

    pub fn both(&mut self, left: Word, right: Word) -> Word {
        let mut out = [ZERO; 4];
        let mut index: usize = 0;
        while index < 4 {
            let (mut a, mut b) = (left[index], right[index]);
            if self.value(a).is_some() {
                (a, b) = (b, a);
            }
            out[index] = match (self.value(a), self.value(b)) {
                (Some(x), Some(y)) => self.constant(x & y),
                (_, Some(0)) => self.zero(),
                (_, Some(mask)) if mask & (mask.wrapping_add(1)) == 0 && self.bits(a) <= width(mask) => self.share(a),
                (_, Some(0xffff_ffff)) => {
                    let reg = self.copy(a, true);
                    self.code.mov32(reg, reg);
                    self.bind(reg, 32)
                }
                _ if a == b => self.share(a),
                _ => {
                    let least = self.bits(a).min(self.bits(b));
                    let reg = self.copy(a, true);
                    self.apply(AND, reg, b);
                    self.bind(reg, least)
                }
            };
            index += 1;
        }
        out
    }

    pub fn either(&mut self, left: Word, right: Word, exclusive: bool) -> Word {
        let mut out = [ZERO; 4];
        let mut index: usize = 0;
        while index < 4 {
            let (mut a, mut b) = (left[index], right[index]);
            if self.value(a).is_some() {
                (a, b) = (b, a);
            }
            out[index] = match (self.value(a), self.value(b)) {
                (Some(x), Some(y)) => self.constant(if exclusive { x ^ y } else { x | y }),
                (_, Some(0)) => self.share(a),
                (_, Some(u64::MAX)) if !exclusive => self.constant(u64::MAX),
                _ if a == b => {
                    if exclusive {
                        self.zero()
                    } else {
                        self.share(a)
                    }
                }
                _ => {
                    let most = self.bits(a).max(self.bits(b));
                    let reg = self.copy(a, true);
                    self.apply(if exclusive { XOR } else { OR }, reg, b);
                    self.bind(reg, most)
                }
            };
            index += 1;
        }
        out
    }

    pub fn invert(&mut self, word: Word) -> Word {
        let mut out = [ZERO; 4];
        let mut index: usize = 0;
        while index < 4 {
            out[index] = match self.value(word[index]) {
                Some(value) => self.constant(!value),
                None => {
                    let reg = self.copy(word[index], true);
                    self.code.not(reg);
                    self.bind(reg, 64)
                }
            };
            index += 1;
        }
        out
    }

    fn funnel(&mut self, high: u32, low: u32, up: u32, high_last: bool, low_last: bool) -> u32 {
        let down = 64 - up;
        if let (Some(x), Some(y)) = (self.value(high), self.value(low)) {
            return self.constant((x << up) | (y >> down));
        }
        let low_empty = self.bits(low) <= down;
        if self.is_zero(high) {
            if low_empty {
                return self.zero();
            }
            let bits = self.bits(low) - down;
            let reg = self.copy(low, low_last);
            self.code.shift(SHR, reg, down as u8);
            return self.bind(reg, bits);
        }
        let bits = (self.bits(high) + up).min(64);
        if low_last && !low_empty {
            let reg = self.copy(low, true);
            self.code.shift(SHR, reg, down as u8);
            self.fetch(R15, high);
            self.code.shift(SHL, R15, up as u8);
            self.code.alu(OR, reg, R15);
            return self.bind(reg, bits);
        }
        let reg = self.copy(high, high_last);
        self.code.shift(SHL, reg, up as u8);
        if low_empty {
            return self.bind(reg, bits);
        }
        self.fetch(R15, low);
        self.code.shift(SHR, R15, down as u8);
        self.code.alu(OR, reg, R15);
        self.bind(reg, bits)
    }

    pub fn shift_left(&mut self, word: Word, count: u32) -> Word {
        let skip = (count / 64) as usize;
        let up = count % 64;
        let mut out = [ZERO; 4];
        let mut index: usize = 4;
        while index > 0 {
            index -= 1;
            let high = if index >= skip { word[index - skip] } else { ZERO };
            let low = if index > skip { word[index - skip - 1] } else { ZERO };
            out[index] = if up == 0 { self.share(high) } else { self.funnel(high, low, up, high != low, false) };
        }
        out
    }

    pub fn shift_right(&mut self, word: Word, count: u32, signed: bool) -> Word {
        let skip = (count / 64) as usize;
        let down = count % 64;
        let signed = signed && self.bits(word[3]) == 64;
        let mut out = [ZERO; 4];
        let fill = if !signed || skip == 0 {
            self.zero()
        } else {
            match self.value(word[3]) {
                Some(value) => self.constant(((value as i64) >> 63) as u64),
                None => {
                    let reg = self.copy(word[3], false);
                    self.code.shift(SAR, reg, 63);
                    self.bind(reg, 64)
                }
            }
        };
        let above = match self.value(word[3]) {
            Some(value) if signed => self.constant(((value as i64) >> 63) as u64),
            _ => self.zero(),
        };
        let mut index: usize = 0;
        while index < 4 {
            let low = if index + skip < 4 { word[index + skip] } else { fill };
            let high = if index + skip + 1 < 4 { word[index + skip + 1] } else { above };
            out[index] = if index + skip >= 4 || down == 0 {
                self.share(low)
            } else if signed && index + skip == 3 && self.value(low).is_none() {
                let reg = self.copy(low, true);
                self.code.shift(SAR, reg, down as u8);
                self.bind(reg, 64)
            } else {
                self.funnel(high, low, 64 - down, false, low != high)
            };
            index += 1;
        }
        self.drop_limb(above);
        self.drop_limb(fill);
        out
    }

    pub fn one_byte(&mut self, word: Word, index: u64) -> Word {
        if index >= 32 {
            return self.constant_word([0; 4]);
        }
        let position = 31 - index as u32;
        let id = word[(position / 8) as usize];
        let shift = (position % 8) * 8;
        let low = match self.place(id) {
            Place::Set(value) => self.constant((value >> shift) & 0xff),
            Place::At(At::Base { base, disp }) => {
                let reg = self.grab();
                self.code.load8(reg, At::Base { base, disp: disp + (shift / 8) as i32 });
                self.bind(reg, 8)
            }
            _ => {
                let reg = self.copy(id, true);
                if shift != 0 {
                    self.code.shift(SHR, reg, shift as u8);
                }
                if shift != 56 {
                    self.code.low_byte(reg, reg);
                }
                self.bind(reg, 8)
            }
        };
        [low, self.zero(), self.zero(), self.zero()]
    }

    pub fn extend_sign(&mut self, word: Word, index: u64) -> Word {
        if index >= 31 {
            return self.share_word(word);
        }
        let bit = (index as u32) * 8 + 7;
        let place = (bit / 64) as usize;
        let spare = 63 - bit % 64;
        let mut out = [ZERO; 4];
        let mut at: usize = 0;
        while at < place {
            out[at] = self.share(word[at]);
            at += 1;
        }
        if self.bits(word[place]) <= bit % 64 {
            out[place] = self.share(word[place]);
            return out_with_zeros(self, out, place + 1);
        }
        let top = match self.value(word[place]) {
            Some(value) => self.constant((((value << spare) as i64) >> spare) as u64),
            None if spare == 0 => self.share(word[place]),
            None => {
                let reg = self.copy(word[place], true);
                self.code.shift(SHL, reg, spare as u8);
                self.code.shift(SAR, reg, spare as u8);
                self.bind(reg, 64)
            }
        };
        out[place] = top;
        if place == 3 {
            return out;
        }
        let fill = match self.value(top) {
            Some(value) => self.constant(((value as i64) >> 63) as u64),
            None => {
                let reg = self.copy(top, false);
                self.code.shift(SAR, reg, 63);
                self.bind(reg, 64)
            }
        };
        at = place + 1;
        while at < 4 {
            out[at] = self.share(fill);
            at += 1;
        }
        self.drop_limb(fill);
        out
    }

    fn times(&mut self, high: u8, low: u8, by: u32) {
        match self.place(by) {
            Place::Reg(reg) => self.code.mulx(high, low, reg),
            Place::At(at) => self.code.mulx_at(high, low, at),
            Place::Set(value) => {
                self.code.set(low, value);
                self.code.mulx(high, low, low);
            }
        }
    }

    pub fn product(&mut self, left: Word, right: Word) -> Word {
        if let (Some(a), Some(b)) = (self.word_value(left), self.word_value(right)) {
            return self.constant_word(u256::U256(a).mul(u256::U256(b)).0);
        }
        for (constant, other) in [(left, right), (right, left)] {
            if let Some(value) = self.word_value(constant) {
                let value = u256::U256(value);
                if value.is_zero() {
                    return self.constant_word([0; 4]);
                }
                let top = value.bit_len() - 1;
                if u256::U256::ONE.shl_bits(top) == value {
                    return self.shift_left(other, top);
                }
            }
        }
        let (mut a, mut b) = (left, right);
        if self.limbs_of(a) > self.limbs_of(b) {
            (a, b) = (b, a);
        }
        let rows = self.limbs_of(a);
        let columns = self.limbs_of(b);
        if rows == 0 {
            return self.constant_word([0; 4]);
        }
        let total = self.bits_of(a) + self.bits_of(b);
        if total <= 64 {
            let (mut x, mut y) = (a[0], b[0]);
            if self.value(x).is_some() {
                (x, y) = (y, x);
            }
            let reg = self.copy(x, x != y);
            match self.place(y) {
                Place::Reg(by) => self.code.imul(reg, by),
                Place::At(at) => self.code.imul_at(reg, at),
                Place::Set(value) => {
                    self.code.set(R15, value);
                    self.code.imul(reg, R15);
                }
            }
            let low = self.bind(reg, total);
            return [low, self.zero(), self.zero(), self.zero()];
        }
        let count = (rows + columns).min(4);
        let mut regs = [0u8; 4];
        let mut index: usize = 0;
        while index < count {
            regs[index] = self.grab();
            index += 1;
        }
        let spare = if rows == 1 { RDX } else { self.grab() };
        let mut row: usize = 0;
        while row < rows {
            self.fetch(RDX, a[row]);
            if row == 0 {
                index = 0;
                while index < columns && index < 4 {
                    let last = index + 1 >= count;
                    if index == 0 {
                        self.times(if last { spare } else { regs[1] }, regs[0], b[0]);
                    } else {
                        self.times(if last { spare } else { regs[index + 1] }, R15, b[index]);
                        self.code.alu(if index == 1 { ADD } else { ADC }, regs[index], R15);
                    }
                    index += 1;
                }
                if columns < count && columns > 1 {
                    self.code.alu_set(ADC, regs[columns], 0);
                }
            } else {
                if row + columns < count {
                    self.code.set(regs[row + columns], 0);
                }
                index = 0;
                while index < columns && row + index < count {
                    let at = row + index;
                    self.times(spare, R15, b[index]);
                    self.code.alu(ADD, regs[at], R15);
                    if at + 1 < count {
                        self.code.alu(ADC, regs[at + 1], spare);
                        let mut above = at + 2;
                        while above < count && above <= row + columns {
                            self.code.alu_set(ADC, regs[above], 0);
                            above += 1;
                        }
                    }
                    index += 1;
                }
            }
            row += 1;
        }
        let mut out = [ZERO; 4];
        index = 0;
        while index < count {
            let below = (index as u32) * 64;
            let bits = if total <= below { 0 } else { (total - below).min(64) };
            out[index] = if bits == 0 { self.zero() } else { self.bind(regs[index], bits) };
            index += 1;
        }
        while index < 4 {
            out[index] = self.zero();
            index += 1;
        }
        out
    }

    pub fn quotient(&mut self, left: Word, right: Word, remainder: bool) -> Option<Word> {
        if let (Some(a), Some(b)) = (self.word_value(left), self.word_value(right)) {
            let (q, r) = u256::U256(a).div_rem(u256::U256(b));
            return Some(self.constant_word(if remainder { r.0 } else { q.0 }));
        }
        let divisor = self.word_value(right)?;
        let value = u256::U256(divisor);
        if value.is_zero() {
            return Some(self.constant_word([0; 4]));
        }
        let top = value.bit_len() - 1;
        if u256::U256::ONE.shl_bits(top) == value {
            if remainder {
                let mask = self.constant_word(value.sub(u256::U256::ONE).0);
                let out = self.both(left, mask);
                self.drop_word(mask);
                return Some(out);
            }
            return Some(self.shift_right(left, top, false));
        }
        if self.limbs_of(left) > 1 || self.limbs_of(right) > 1 {
            return None;
        }
        let bits = self.bits(left[0]);
        if self.limb(left[0]).reg != RAX {
            self.claim(RAX);
        }
        self.fetch(RAX, left[0]);
        if self.limb(left[0]).reg == RAX {
            self.evict(RAX);
            self.pin(RAX);
        }
        self.code.set(RDX, 0);
        self.code.set(R15, divisor[0]);
        self.code.div(R15);
        let low = if remainder {
            self.release();
            let reg = self.grab();
            self.code.mov(reg, RDX);
            self.bind(reg, bits.min(width(divisor[0])))
        } else {
            self.bind(RAX, bits)
        };
        Some([low, self.zero(), self.zero(), self.zero()])
    }
}

fn out_with_zeros(pool: &mut Pool, out: Word, from: usize) -> Word {
    let mut out = out;
    let mut at = from;
    while at < 4 {
        out[at] = pool.zero();
        at += 1;
    }
    out
}

