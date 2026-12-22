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
    pub bytes: Vec<u8>,
    pub fixups: Vec<Fixup>,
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
        Code { bytes: Vec::new(), fixups: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    fn byte(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn word(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn goal(&mut self, goal: Goal) {
        self.fixups.push(Fixup { at: self.bytes.len(), goal });
        self.word(0);
    }

    pub fn patch(&mut self, at: usize, value: u32) {
        let bytes = value.to_le_bytes();
        let mut index: usize = 0;
        while index < 4 {
            self.bytes[at + index] = bytes[index];
            index += 1;
        }
    }

    fn rex_reg(&mut self, base: u8, reg: u8, rm: u8) {
        let rex = 0x40 | base | ((reg >> 3) << 2) | (rm >> 3);
        self.byte(rex);
    }

    fn rex_at(&mut self, base: u8, reg: u8, at: At) {
        self.byte(0x40 | base | ((reg >> 3) << 2) | at.extra());
    }

    fn reg(&mut self, reg: u8, rm: u8) {
        self.byte(0xc0 | ((reg & 7) << 3) | (rm & 7));
    }

    fn disp(&mut self, mode: u8, disp: i32) {
        if mode == 1 {
            self.byte(disp as u8);
        } else if mode == 2 {
            self.word(disp as u32);
        }
    }

    fn mode(base: u8, disp: i32) -> u8 {
        if disp == 0 && (base & 7) != RBP {
            0
        } else if disp >= -128 && disp <= 127 {
            1
        } else {
            2
        }
    }

    fn at(&mut self, reg: u8, at: At) {
        let field = (reg & 7) << 3;
        match at {
            At::Base { base, disp } => {
                let mode = Code::mode(base, disp);
                self.byte((mode << 6) | field | (base & 7));
                if (base & 7) == RSP {
                    self.byte(0x24);
                }
                self.disp(mode, disp);
            }
            At::Index { base, index, scale, disp } => {
                let mode = Code::mode(base, disp);
                self.byte((mode << 6) | field | 4);
                self.byte((scale << 6) | ((index & 7) << 3) | (base & 7));
                self.disp(mode, disp);
            }
            At::Fixed(target) => {
                self.byte(field | 5);
                self.goal(Goal::Fixed(target));
            }
        }
    }

    pub fn mov(&mut self, to: u8, from: u8) {
        if to != from {
            self.rex_reg(8, to, from);
            self.byte(0x8b);
            self.reg(to, from);
        }
    }

    pub fn mov32(&mut self, to: u8, from: u8) {
        self.rex_reg(0, to, from);
        self.byte(0x8b);
        self.reg(to, from);
    }

    pub fn set(&mut self, to: u8, value: u64) {
        if value <= 0xffff_ffff {
            if to >= 8 {
                self.byte(0x41);
            }
            self.byte(0xb8 | (to & 7));
            self.word(value as u32);
        } else if small(value) {
            self.rex_reg(8, 0, to);
            self.byte(0xc7);
            self.reg(0, to);
            self.word(value as u32);
        } else {
            self.rex_reg(8, 0, to);
            self.byte(0xb8 | (to & 7));
            self.bytes.extend_from_slice(&value.to_le_bytes());
        }
    }

    pub fn load(&mut self, to: u8, at: At) {
        self.rex_at(8, to, at);
        self.byte(0x8b);
        self.at(to, at);
    }

    pub fn load32(&mut self, to: u8, at: At) {
        self.rex_at(0, to, at);
        self.byte(0x8b);
        self.at(to, at);
    }

    pub fn load8(&mut self, to: u8, at: At) {
        self.rex_at(0, to, at);
        self.byte(0x0f);
        self.byte(0xb6);
        self.at(to, at);
    }

    pub fn store(&mut self, at: At, from: u8) {
        self.rex_at(8, from, at);
        self.byte(0x89);
        self.at(from, at);
    }

    pub fn store32(&mut self, at: At, from: u8) {
        self.rex_at(0, from, at);
        self.byte(0x89);
        self.at(from, at);
    }

    pub fn store8(&mut self, at: At, from: u8) {
        self.rex_at(0, from, at);
        self.byte(0x88);
        self.at(from, at);
    }

    pub fn store_set(&mut self, at: At, value: i32) {
        self.rex_at(8, 0, at);
        self.byte(0xc7);
        self.at(0, at);
        self.word(value as u32);
    }

    pub fn load_swapped(&mut self, to: u8, at: At) {
        self.rex_at(8, to, at);
        self.byte(0x0f);
        self.byte(0x38);
        self.byte(0xf0);
        self.at(to, at);
    }

    pub fn load32_swapped(&mut self, to: u8, at: At) {
        self.rex_at(0, to, at);
        self.byte(0x0f);
        self.byte(0x38);
        self.byte(0xf0);
        self.at(to, at);
    }

    pub fn store_swapped(&mut self, at: At, from: u8) {
        self.rex_at(8, from, at);
        self.byte(0x0f);
        self.byte(0x38);
        self.byte(0xf1);
        self.at(from, at);
    }

    pub fn lea_to(&mut self, to: u8, goal: Goal) {
        self.rex_reg(8, to, 0);
        self.byte(0x8d);
        self.byte(((to & 7) << 3) | 5);
        self.goal(goal);
    }

    pub fn call(&mut self, goal: Goal) {
        self.byte(0xe8);
        self.goal(goal);
    }

    pub fn raw(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    pub fn lea(&mut self, to: u8, at: At) {
        self.rex_at(8, to, at);
        self.byte(0x8d);
        self.at(to, at);
    }

    pub fn alu(&mut self, op: u8, to: u8, from: u8) {
        self.rex_reg(8, to, from);
        self.byte(op * 8 + 3);
        self.reg(to, from);
    }

    pub fn alu_at(&mut self, op: u8, to: u8, at: At) {
        self.rex_at(8, to, at);
        self.byte(op * 8 + 3);
        self.at(to, at);
    }

    pub fn alu_set(&mut self, op: u8, to: u8, value: i32) {
        self.rex_reg(8, 0, to);
        if value >= -128 && value <= 127 {
            self.byte(0x83);
            self.reg(op, to);
            self.byte(value as u8);
        } else {
            self.byte(0x81);
            self.reg(op, to);
            self.word(value as u32);
        }
    }

    pub fn alu_set_wide(&mut self, op: u8, to: u8, value: u32) -> usize {
        self.rex_reg(8, 0, to);
        self.byte(0x81);
        self.reg(op, to);
        let at = self.bytes.len();
        self.word(value);
        at
    }

    pub fn alu_at_set(&mut self, op: u8, at: At, value: i32) {
        self.rex_at(8, 0, at);
        if value >= -128 && value <= 127 {
            self.byte(0x83);
            self.at(op, at);
            self.byte(value as u8);
        } else {
            self.byte(0x81);
            self.at(op, at);
            self.word(value as u32);
        }
    }

    pub fn test(&mut self, left: u8, right: u8) {
        self.rex_reg(8, right, left);
        self.byte(0x85);
        self.reg(right, left);
    }

    pub fn not(&mut self, to: u8) {
        self.rex_reg(8, 0, to);
        self.byte(0xf7);
        self.reg(2, to);
    }

    pub fn div(&mut self, by: u8) {
        self.rex_reg(8, 0, by);
        self.byte(0xf7);
        self.reg(6, by);
    }

    pub fn shift(&mut self, op: u8, to: u8, count: u8) {
        self.rex_reg(8, 0, to);
        self.byte(0xc1);
        self.reg(op, to);
        self.byte(count);
    }

    pub fn swap(&mut self, to: u8) {
        self.rex_reg(8, 0, to);
        self.byte(0x0f);
        self.byte(0xc8 | (to & 7));
    }

    pub fn imul(&mut self, to: u8, from: u8) {
        self.rex_reg(8, to, from);
        self.byte(0x0f);
        self.byte(0xaf);
        self.reg(to, from);
    }

    pub fn imul_at(&mut self, to: u8, at: At) {
        self.rex_at(8, to, at);
        self.byte(0x0f);
        self.byte(0xaf);
        self.at(to, at);
    }

    fn vex(&mut self, reg: u8, extra: u8, map: u8, wide: bool, second: u8, prefix: u8) {
        self.byte(0xc4);
        self.byte((((reg >> 3) ^ 1) << 7) | ((extra ^ 3) << 5) | map);
        self.byte(((wide as u8) << 7) | (((second ^ 15) & 15) << 3) | prefix);
    }

    fn vex_short(&mut self, reg: u8, extra: u8, second: u8, prefix: u8) {
        if extra == 0 {
            self.byte(0xc5);
            self.byte((((reg >> 3) ^ 1) << 7) | (((second ^ 15) & 15) << 3) | prefix);
        } else {
            self.vex(reg, extra, 1, false, second, prefix);
        }
    }

    pub fn wide_zero(&mut self, to: u8) {
        self.vex_short(to, to >> 3, to, 1);
        self.byte(0xef);
        self.reg(to, to);
    }

    pub fn wide_from(&mut self, to: u8, from: u8) {
        self.vex(to, from >> 3, 1, true, 0, 1);
        self.byte(0x6e);
        self.reg(to, from);
    }

    pub fn wide_from_at(&mut self, to: u8, at: At) {
        self.vex_short(to, at.extra(), 0, 2);
        self.byte(0x7e);
        self.at(to, at);
    }

    pub fn store_half(&mut self, at: At, from: u8) {
        self.vex_short(from, at.extra(), 0, 2);
        self.byte(0x7f);
        self.at(from, at);
    }

    pub fn store_wide(&mut self, at: At, from: u8) {
        self.vex_short(from, at.extra(), 0, 6);
        self.byte(0x7f);
        self.at(from, at);
    }

    pub fn mulx(&mut self, high: u8, low: u8, by: u8) {
        self.vex(high, by >> 3, 2, true, low, 3);
        self.byte(0xf6);
        self.reg(high, by);
    }

    pub fn shift_left_by(&mut self, to: u8, from: u8, count: u8) {
        self.vex(to, from >> 3, 2, true, count, 1);
        self.byte(0xf7);
        self.reg(to, from);
    }

    pub fn count_ones(&mut self, to: u8, from: u8) {
        self.byte(0xf3);
        self.rex_reg(8, to, from);
        self.byte(0x0f);
        self.byte(0xb8);
        self.reg(to, from);
    }

    pub fn test_bit(&mut self, word: u8, index: u8) {
        self.rex_reg(8, index, word);
        self.byte(0x0f);
        self.byte(0xa3);
        self.reg(index, word);
    }

    pub fn mulx_at(&mut self, high: u8, low: u8, at: At) {
        self.vex(high, at.extra(), 2, true, low, 3);
        self.byte(0xf6);
        self.at(high, at);
    }

    pub fn flag(&mut self, condition: u8, to: u8) {
        self.rex_reg(0, 0, to);
        self.byte(0x0f);
        self.byte(0x90 | condition);
        self.reg(0, to);
        self.rex_reg(0, to, to);
        self.byte(0x0f);
        self.byte(0xb6);
        self.reg(to, to);
    }

    pub fn low_byte(&mut self, to: u8, from: u8) {
        self.rex_reg(0, to, from);
        self.byte(0x0f);
        self.byte(0xb6);
        self.reg(to, from);
    }

    pub fn branch(&mut self, condition: u8, goal: Goal) {
        self.byte(0x0f);
        self.byte(0x80 | condition);
        self.goal(goal);
    }

    pub fn jump(&mut self, goal: Goal) {
        self.byte(0xe9);
        self.goal(goal);
    }

    pub fn jump_at(&mut self, at: At) {
        self.rex_at(0, 0, at);
        self.byte(0xff);
        self.at(4, at);
    }

    pub fn call_at(&mut self, at: At) {
        self.rex_at(0, 0, at);
        self.byte(0xff);
        self.at(2, at);
    }

    pub fn jump_reg(&mut self, to: u8) {
        self.rex_reg(0, 0, to);
        self.byte(0xff);
        self.reg(4, to);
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

    pub fn append(&mut self, other: Code) {
        let shift = self.bytes.len();
        self.bytes.extend_from_slice(other.bytes.as_slice());
        for fixup in other.fixups {
            self.fixups.push(Fixup { at: fixup.at + shift, goal: fixup.goal });
        }
    }

    pub fn aim(&mut self, jump: usize, goal: Goal) {
        for fixup in self.fixups.iter_mut() {
            if fixup.at == jump + 1 {
                fixup.goal = goal;
            }
        }
    }

    pub fn align(&mut self, to: usize) {
        while self.bytes.len() % to != 0 {
            self.byte(0xcc);
        }
    }
}

pub fn link(hot: Code, cold: Code, origin: u64) -> Vec<u8> {
    let mut hot = hot;
    hot.align(16);
    let split = hot.bytes.len();
    let mut bytes = hot.bytes;
    bytes.extend_from_slice(cold.bytes.as_slice());
    for (fixups, base) in [(hot.fixups, 0usize), (cold.fixups, split)] {
        for fixup in fixups {
            let at = base + fixup.at;
            let next = origin + at as u64 + 4;
            let target = match fixup.goal {
                Goal::Hot(offset) => origin + offset as u64,
                Goal::Cold(offset) => origin + (split + offset) as u64,
                Goal::Fixed(offset) => offset,
            };
            let distance = (target.wrapping_sub(next) as u32).to_le_bytes();
            bytes[at..at + 4].copy_from_slice(distance.as_slice());
        }
    }
    bytes
}
