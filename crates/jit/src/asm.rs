pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;
pub const R8: u8 = 8;
pub const R9: u8 = 9;
pub const R10: u8 = 10;
pub const R11: u8 = 11;
pub const R12: u8 = 12;
pub const R13: u8 = 13;
pub const R14: u8 = 14;
pub const R15: u8 = 15;

pub const BELOW: u8 = 0x2;
pub const ABOVE_EQUAL: u8 = 0x3;
pub const EQUAL: u8 = 0x4;
pub const NOT_EQUAL: u8 = 0x5;
pub const BELOW_EQUAL: u8 = 0x6;
pub const ABOVE: u8 = 0x7;
pub const LESS: u8 = 0xc;

pub const ADD: u8 = 0;
pub const OR: u8 = 1;
pub const ADC: u8 = 2;
pub const SBB: u8 = 3;
pub const AND: u8 = 4;
pub const SUB: u8 = 5;
pub const XOR: u8 = 6;
pub const CMP: u8 = 7;

pub const SHL: u8 = 4;
pub const SHR: u8 = 5;
pub const SAR: u8 = 7;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    Base { base: u8, disp: i32 },
    Index { base: u8, index: u8, scale: u8, disp: i32 },
    Fixed(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Goal {
    Hot(usize),
    Cold(usize),
    Fixed(u64),
}

pub struct Fixup {
    pub at: usize,
    pub goal: Goal,
}

pub struct Code {
    buffer: Box<[u8; ROOM + 16]>,
    end: usize,
    pub fixups: Vec<Fixup>,
}

const ROOM: usize = 1 << 18;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spot {
    pub base: u8,
    pub disp: i32,
}

impl At {
    fn extra(self) -> u8 {
        match self {
            At::Base { base, .. } => base >> 3,
            At::Index { base, index, .. } => (base >> 3) | ((index >> 3) << 1),
            At::Fixed(_) => 0,
        }
    }

    pub fn plus(self, bytes: i32) -> At {
        match self {
            At::Base { base, disp } => At::Base { base, disp: disp + bytes },
            At::Index { base, index, scale, disp } => At::Index { base, index, scale, disp: disp + bytes },
            At::Fixed(target) => At::Fixed(target.wrapping_add(bytes as i64 as u64)),
        }
    }
}

pub fn small(value: u64) -> bool {
    (value as i64) >= -0x8000_0000 && (value as i64) <= 0x7fff_ffff
}

impl Code {
    pub fn new() -> Code {
        Code { buffer: crate::pool::boxed(0), end: 0, fixups: Vec::new() }
    }

    pub fn clear(&mut self) {
        self.end = 0;
        self.fixups.clear();
    }

    pub fn burst(&self) -> bool {
        self.end > ROOM
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.end
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buffer[..self.end.min(ROOM)]
    }

    fn byte(&mut self, value: u8) {
        self.put(value as u64, 1);
    }

    fn word(&mut self, value: u32) {
        self.put(value as u64, 4);
    }

    fn goal(&mut self, goal: Goal) {
        self.fixups.push(Fixup { at: self.end, goal });
        self.word(0);
    }

    pub fn patch(&mut self, at: usize, value: u32) {
        self.buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[inline(always)]
    fn put(&mut self, bits: u64, len: usize) {
        if let Some(room) = self.buffer[self.end & (ROOM - 1)..].first_chunk_mut::<8>() {
            *room = bits.to_le_bytes();
        }
        self.end += len;
    }

    #[inline(always)]
    fn with_spot(&mut self, op: u64, reg: u8, spot: Spot) {
        let near = (spot.disp as i8 as i32 == spot.disp) as usize;
        let rex = 0x48 | (reg >> 3) << 2 | spot.base >> 3;
        let field = (0x80 >> near) | (reg & 7) << 3 | (spot.base & 7);
        self.put(rex as u64 | op << 8 | (field as u64) << 16 | (spot.disp as u32 as u64) << 24, 7 - 3 * near);
    }

    #[inline(always)]
    pub fn load_spot(&mut self, to: u8, spot: Spot) {
        self.with_spot(0x8b, to, spot);
    }

    #[inline(always)]
    pub fn store_spot(&mut self, spot: Spot, from: u8) {
        self.with_spot(0x89, from, spot);
    }

    #[inline(always)]
    pub fn alu_spot(&mut self, op: u8, to: u8, spot: Spot) {
        self.with_spot(op as u64 * 8 + 3, to, spot);
    }

    #[inline(always)]
    pub fn set_spot(&mut self, spot: Spot, value: i32) {
        self.with_spot(0xc7, 0, spot);
        self.put(value as u32 as u64, 4);
    }

    #[inline(always)]
    fn with_reg(&mut self, wide: u8, op: u64, size: usize, reg: u8, rm: u8) {
        let rex = 0x40 | wide | ((reg >> 3) << 2) | (rm >> 3);
        let field = 0xc0 | ((reg & 7) << 3) | (rm & 7);
        self.put(rex as u64 | op << 8 | (field as u64) << (8 + 8 * size), size + 2);
    }

    #[inline(always)]
    fn with_at(&mut self, wide: u8, op: u64, size: usize, reg: u8, at: At) {
        let rex = 0x40 | wide | ((reg >> 3) << 2) | at.extra();
        self.at(rex as u64 | op << 8, size + 1, reg, at);
    }

    #[inline(always)]
    fn at(&mut self, front: u64, size: usize, reg: u8, at: At) {
        let field = (reg & 7) << 3;
        let (base, sib, sib_size, disp) = match at {
            At::Base { base, disp } => (base, 0x24, ((base & 7) == RSP) as usize, disp),
            At::Index { base, index, scale, disp } => (base, (scale << 6) | ((index & 7) << 3) | (base & 7), 1, disp),
            At::Fixed(target) => {
                self.put(front | (field as u64 | 5) << (8 * size), size + 1);
                self.goal(Goal::Fixed(target));
                return;
            }
        };
        let (mode, disp_size) = if disp == 0 && (base & 7) != RBP {
            (0u8, 0)
        } else if disp >= -128 && disp <= 127 {
            (1, 1)
        } else {
            (2, 4)
        };
        let low = if sib_size == 0 { base & 7 } else { 4 };
        let head = ((mode << 6) | field | low) as u64 | (sib as u64) << 8;
        let rest = (head & (0xffff >> (8 - 8 * sib_size))) | (disp as u32 as u64) << (8 + 8 * sib_size);
        let rest_size = 1 + sib_size + disp_size;
        if size <= 2 {
            self.put(front | rest << (8 * size), size + rest_size);
        } else {
            self.put(front, size);
            self.put(rest, rest_size);
        }
    }

    #[inline(always)]
    pub fn mov(&mut self, to: u8, from: u8) {
        if to != from {
            self.with_reg(8, 0x8b, 1, to, from);
        }
    }

    pub fn mov32(&mut self, to: u8, from: u8) {
        self.with_reg(0, 0x8b, 1, to, from);
    }

    pub fn set(&mut self, to: u8, value: u64) {
        let low = (to & 7) as u64;
        if value <= 0xffff_ffff {
            if to >= 8 {
                self.put(0x41 | (0xb8 | low) << 8 | value << 16, 6);
            } else {
                self.put(0xb8 | low | value << 8, 5);
            }
        } else if small(value) {
            self.put(0x48 | (to >> 3) as u64 | 0xc7 << 8 | (0xc0 | low) << 16 | (value & 0xffff_ffff) << 24, 7);
        } else {
            self.put(0x48 | (to >> 3) as u64 | (0xb8 | low) << 8, 2);
            self.put(value, 8);
        }
    }

    pub fn load(&mut self, to: u8, at: At) {
        self.with_at(8, 0x8b, 1, to, at);
    }

    pub fn load32(&mut self, to: u8, at: At) {
        self.with_at(0, 0x8b, 1, to, at);
    }

    pub fn load8(&mut self, to: u8, at: At) {
        self.with_at(0, 0xb60f, 2, to, at);
    }

    pub fn store(&mut self, at: At, from: u8) {
        self.with_at(8, 0x89, 1, from, at);
    }

    pub fn store32(&mut self, at: At, from: u8) {
        self.with_at(0, 0x89, 1, from, at);
    }

    pub fn store8(&mut self, at: At, from: u8) {
        self.with_at(0, 0x88, 1, from, at);
    }

    pub fn store_set(&mut self, at: At, value: i32) {
        self.with_at(8, 0xc7, 1, 0, at);
        self.word(value as u32);
    }

    pub fn load_swapped(&mut self, to: u8, at: At) {
        self.with_at(8, 0xf0380f, 3, to, at);
    }

    pub fn load32_swapped(&mut self, to: u8, at: At) {
        self.with_at(0, 0xf0380f, 3, to, at);
    }

    pub fn store_swapped(&mut self, at: At, from: u8) {
        self.with_at(8, 0xf1380f, 3, from, at);
    }

    pub fn lea_to(&mut self, to: u8, goal: Goal) {
        self.put((0x48 | ((to >> 3) << 2)) as u64 | 0x8d << 8 | ((((to & 7) << 3) | 5) as u64) << 16, 3);
        self.goal(goal);
    }

    pub fn call(&mut self, goal: Goal) {
        self.fixups.push(Fixup { at: self.end + 1, goal });
        self.put(0xe8, 5);
    }

    pub fn raw(&mut self, value: u64) {
        self.put(value, 8);
    }

    pub fn lea(&mut self, to: u8, at: At) {
        self.with_at(8, 0x8d, 1, to, at);
    }

    pub fn alu(&mut self, op: u8, to: u8, from: u8) {
        self.with_reg(8, op as u64 * 8 + 3, 1, to, from);
    }

    pub fn alu_at(&mut self, op: u8, to: u8, at: At) {
        self.with_at(8, op as u64 * 8 + 3, 1, to, at);
    }

    pub fn alu_set(&mut self, op: u8, to: u8, value: i32) {
        let front = 0x48 | (to >> 3) as u64 | ((0xc0 | (op << 3) | (to & 7)) as u64) << 16 | (value as u32 as u64) << 24;
        if value >= -128 && value <= 127 {
            self.put(front | 0x83 << 8, 4);
        } else {
            self.put(front | 0x81 << 8, 7);
        }
    }

    pub fn alu_set_wide(&mut self, op: u8, to: u8, value: u32) -> usize {
        self.with_reg(8, 0x81, 1, op, to);
        let at = self.end;
        self.word(value);
        at
    }

    pub fn alu_at_set(&mut self, op: u8, at: At, value: i32) {
        if value >= -128 && value <= 127 {
            self.with_at(8, 0x83, 1, op, at);
            self.byte(value as u8);
        } else {
            self.with_at(8, 0x81, 1, op, at);
            self.word(value as u32);
        }
    }

    pub fn test(&mut self, left: u8, right: u8) {
        self.with_reg(8, 0x85, 1, right, left);
    }

    pub fn not(&mut self, to: u8) {
        self.with_reg(8, 0xf7, 1, 2, to);
    }

    pub fn div(&mut self, by: u8) {
        self.with_reg(8, 0xf7, 1, 6, by);
    }

    pub fn shift(&mut self, op: u8, to: u8, count: u8) {
        self.with_reg(8, 0xc1, 1, op, to);
        self.byte(count);
    }

    pub fn swap(&mut self, to: u8) {
        self.put(0x48 | (to >> 3) as u64 | 0x0f << 8 | ((0xc8 | (to & 7)) as u64) << 16, 3);
    }

    pub fn imul(&mut self, to: u8, from: u8) {
        self.with_reg(8, 0xaf0f, 2, to, from);
    }

    pub fn imul_at(&mut self, to: u8, at: At) {
        self.with_at(8, 0xaf0f, 2, to, at);
    }

    fn vex(&mut self, reg: u8, extra: u8, map: u8, wide: bool, second: u8, prefix: u8) {
        let first = (((reg >> 3) ^ 1) << 7) | ((extra ^ 3) << 5) | map;
        let last = ((wide as u8) << 7) | (((second ^ 15) & 15) << 3) | prefix;
        self.put(0xc4 | (first as u64) << 8 | (last as u64) << 16, 3);
    }

    fn vex_short(&mut self, reg: u8, extra: u8, second: u8, prefix: u8) {
        if extra == 0 {
            let only = (((reg >> 3) ^ 1) << 7) | (((second ^ 15) & 15) << 3) | prefix;
            self.put(0xc5 | (only as u64) << 8, 2);
        } else {
            self.vex(reg, extra, 1, false, second, prefix);
        }
    }

    #[inline(always)]
    fn pair(&mut self, op: u64, reg: u8, rm: u8) {
        self.put(op | ((0xc0 | ((reg & 7) << 3) | (rm & 7)) as u64) << 8, 2);
    }

    pub fn wide_zero(&mut self, to: u8) {
        self.vex_short(to, to >> 3, to, 1);
        self.pair(0xef, to, to);
    }

    pub fn wide_from(&mut self, to: u8, from: u8) {
        self.vex(to, from >> 3, 1, true, 0, 1);
        self.pair(0x6e, to, from);
    }

    pub fn wide_from_at(&mut self, to: u8, at: At) {
        self.vex_short(to, at.extra(), 0, 2);
        self.at(0x7e, 1, to, at);
    }

    pub fn store_half(&mut self, at: At, from: u8) {
        self.vex_short(from, at.extra(), 0, 2);
        self.at(0x7f, 1, from, at);
    }

    pub fn store_wide(&mut self, at: At, from: u8) {
        self.vex_short(from, at.extra(), 0, 6);
        self.at(0x7f, 1, from, at);
    }

    pub fn mulx(&mut self, high: u8, low: u8, by: u8) {
        self.vex(high, by >> 3, 2, true, low, 3);
        self.pair(0xf6, high, by);
    }

    pub fn shift_left_by(&mut self, to: u8, from: u8, count: u8) {
        self.vex(to, from >> 3, 2, true, count, 1);
        self.pair(0xf7, to, from);
    }

    pub fn count_ones(&mut self, to: u8, from: u8) {
        self.byte(0xf3);
        self.with_reg(8, 0xb80f, 2, to, from);
    }

    pub fn test_bit(&mut self, word: u8, index: u8) {
        self.with_reg(8, 0xa30f, 2, index, word);
    }

    pub fn mulx_at(&mut self, high: u8, low: u8, at: At) {
        self.vex(high, at.extra(), 2, true, low, 3);
        self.at(0xf6, 1, high, at);
    }

    pub fn flag(&mut self, condition: u8, to: u8) {
        self.with_reg(0, 0x900f | (condition as u64) << 8, 2, 0, to);
        self.with_reg(0, 0xb60f, 2, to, to);
    }

    pub fn low_byte(&mut self, to: u8, from: u8) {
        self.with_reg(0, 0xb60f, 2, to, from);
    }

    pub fn branch(&mut self, condition: u8, goal: Goal) {
        self.fixups.push(Fixup { at: self.end + 2, goal });
        self.put(0x800f | (condition as u64) << 8, 6);
    }

    pub fn jump(&mut self, goal: Goal) {
        self.fixups.push(Fixup { at: self.end + 1, goal });
        self.put(0xe9, 5);
    }

    pub fn jump_at(&mut self, at: At) {
        self.with_at(0, 0xff, 1, 4, at);
    }

    pub fn call_at(&mut self, at: At) {
        self.with_at(0, 0xff, 1, 2, at);
    }

    pub fn jump_reg(&mut self, to: u8) {
        self.with_reg(0, 0xff, 1, 4, to);
    }

    pub fn push(&mut self, reg: u8) {
        if reg >= 8 {
            self.byte(0x41);
        }
        self.byte(0x50 | (reg & 7));
    }

    pub fn pop(&mut self, reg: u8) {
        if reg >= 8 {
            self.byte(0x41);
        }
        self.byte(0x58 | (reg & 7));
    }

    pub fn back(&mut self) {
        self.byte(0xc3);
    }

    pub fn aim(&mut self, jump: usize, goal: Goal) {
        for fixup in self.fixups.iter_mut() {
            if fixup.at == jump + 1 {
                fixup.goal = goal;
            }
        }
    }

    pub fn align(&mut self, to: usize) {
        while self.end % to != 0 {
            self.byte(0xcc);
        }
    }
}

pub fn link(hot: &Code, cold: &Code, origin: u64, bytes: &mut Vec<u8>) {
    let start = bytes.len();
    let split = hot.end.next_multiple_of(16);
    bytes.reserve(split + cold.end);
    bytes.extend_from_slice(hot.bytes());
    bytes.resize(start + split, 0xcc);
    bytes.extend_from_slice(cold.bytes());
    for (fixups, base) in [(&hot.fixups, 0usize), (&cold.fixups, split)] {
        for fixup in fixups.iter() {
            let at = base + fixup.at;
            let next = origin + at as u64 + 4;
            let target = match fixup.goal {
                Goal::Hot(offset) => origin + offset as u64,
                Goal::Cold(offset) => origin + (split + offset) as u64,
                Goal::Fixed(offset) => offset,
            };
            let distance = (target.wrapping_sub(next) as u32).to_le_bytes();
            bytes[start + at..start + at + 4].copy_from_slice(distance.as_slice());
        }
    }
}
