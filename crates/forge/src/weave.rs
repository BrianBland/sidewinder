use std::ops::Deref;

use evm::{
    moves_of, Address, BlockEnv, Database, Env, IdentityOnly, InMemoryDb, Journal, Log, Machine, Message, NativeSet, NoNatives, Opening, RecoverAuthority, Spec,
    TxEnv, B256,
};
use u256::U256;

use crate::{Compiled, Engine, Lent};

pub trait Choice {
    fn pick(&mut self, below: u32) -> u32;
}

pub struct Dice(pub u64);

impl Choice for Dice {
    fn pick(&mut self, below: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^= mixed >> 31;
        ((mixed >> 32) * below as u64 >> 32) as u32
    }
}

const PEERS: u32 = 3;
const TALL: usize = 24;

struct Weave<'a, C> {
    source: &'a mut C,
    code: Vec<u8>,
    height: usize,
    depth: usize,
    calls: Vec<(usize, u32)>,
    routines: u32,
    amsterdam: bool,
}

impl<'a, C: Choice> Weave<'a, C> {
    fn op(&mut self, op: u8, takes: usize, gives: usize) {
        self.need(takes);
        self.code.push(op);
        self.height = self.height - takes + gives;
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
        self.height += 1;
    }

    fn small(&mut self, value: u32) {
        match value {
            0 => self.bytes(&[]),
            1..=255 => self.bytes(&[value as u8]),
            _ => self.bytes(&(value as u16).to_be_bytes()),
        }
    }

    fn limb(&mut self) -> u64 {
        match self.source.pick(7) {
            0 | 1 => 0,
            2 => u64::MAX,
            3 => 1,
            4 => 1 << 63,
            5 => self.source.pick(u32::MAX) as u64,
            _ => (self.source.pick(u32::MAX) as u64) << 32 | self.source.pick(u32::MAX) as u64,
        }
    }

    fn word(&mut self) -> U256 {
        let one = U256::from_u64(1);
        match self.source.pick(12) {
            0 | 1 => U256::from_u64(self.source.pick(5) as u64),
            2 => U256::from_u64(self.source.pick(256) as u64),
            3 => one.shl_bits(self.source.pick(256)),
            4 => one.shl_bits(self.source.pick(256)).sub(one),
            5 => U256::MAX.sub(U256::from_u64(self.source.pick(4) as u64)),
            6 => one.shl_bits(255).add(U256::from_u64(self.source.pick(3) as u64)),
            7 => U256::from_u64(10).exp(U256::from_u64(self.source.pick(78) as u64)),
            8 => U256::from_u64(self.source.pick(700) as u64),
            9 => U256::from_u64(self.limb()),
            _ => U256([self.limb(), self.limb(), self.limb(), self.limb()]),
        }
    }

    fn push(&mut self) {
        let word = self.word().to_be_bytes();
        let lead = word.iter().take_while(|byte| **byte == 0).count();
        let from = if self.source.pick(8) == 0 { self.source.pick(lead as u32 + 1) as usize } else { lead };
        self.bytes(&word[from..]);
    }

    fn need(&mut self, count: usize) {
        while self.height < count {
            if self.source.pick(400) == 0 {
                self.height += 1;
            } else {
                self.push();
            }
        }
    }

    fn settle(&mut self, height: usize) {
        while self.height > height {
            self.op(0x50, 1, 0);
        }
        self.need(height);
    }

    fn offset(&mut self) {
        match self.source.pick(12) {
            0..=4 => {
                let at = self.source.pick(20) * 32;
                self.small(at);
            }
            5 | 6 => {
                let at = self.source.pick(700);
                self.small(at);
            }
            7 | 8 => {
                self.need(1);
                self.small(0x1ff);
                self.op(0x16, 2, 1);
            }
            9 => {
                let back = self.source.pick(64);
                self.small(back);
                self.op(0x59, 0, 1);
                self.op(0x03, 2, 1);
            }
            10 => self.op(0x59, 0, 1),
            _ => {
                if self.source.pick(8) == 0 {
                    self.push();
                } else {
                    let at = self.source.pick(1 << 12);
                    self.small(at);
                }
            }
        }
    }

    fn length(&mut self) {
        match self.source.pick(8) {
            0 => self.small(0),
            1..=3 => self.small(32),
            4 => self.small(64),
            5 | 6 => {
                let len = self.source.pick(300);
                self.small(len);
            }
            _ => {
                self.need(1);
                self.small(0x7f);
                self.op(0x16, 2, 1);
            }
        }
    }

    fn aim(&mut self) -> usize {
        self.code.extend_from_slice(&[0x61, 0, 0]);
        self.height += 1;
        self.code.len() - 2
    }

    fn land(&mut self, at: usize) {
        let here = (self.code.len() as u16).to_be_bytes();
        self.code[at..at + 2].copy_from_slice(&here);
        self.code.push(0x5b);
    }

    fn compute(&mut self) {
        const TWO: [u8; 24] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d, 0x01, 0x03, 0x02,
        ];
        match self.source.pick(24) {
            0 | 1 => self.op(0x15, 1, 1),
            2 => self.op(0x19, 1, 1),
            3 => self.op(0x1e, 1, 1),
            4 => self.op(0x08, 3, 1),
            5 => self.op(0x09, 3, 1),
            6 => {
                self.push();
                self.op(0x02, 2, 1);
                self.op(0x80, 1, 2);
                self.push();
                self.op(0x04, 2, 1);
            }
            20 => self.edges(),
            21 => self.checked_product(),
            22 | 23 => self.related(),
            pick => {
                if pick < 13 {
                    self.push();
                }
                let op = TWO[self.source.pick(24) as usize];
                self.op(op, 2, 1);
            }
        }
    }

    fn mask(&mut self) {
        let bits = 64 * (1 + self.source.pick(3)) + self.source.pick(5) - 2;
        let one = U256::from_u64(1);
        let word = one.shl_bits(bits).sub(one).to_be_bytes();
        let lead = word.iter().take_while(|byte| **byte == 0).count();
        self.bytes(&word[lead..]);
        self.op(0x16, 2, 1);
    }

    fn edges(&mut self) {
        if self.source.pick(2) == 0 {
            self.op(0x19, 1, 1);
        }
        self.mask();
        let turns = 1 + self.source.pick(5);
        for _ in 0..turns {
            match self.source.pick(6) {
                0..=2 => {
                    self.op(0x80, 1, 2);
                    self.op(0x01, 2, 1);
                }
                3 => {
                    self.op(0x80, 1, 2);
                    self.op(0x02, 2, 1);
                }
                4 => {
                    self.op(0x81, 2, 3);
                    self.mask();
                    self.op(0x01, 2, 1);
                }
                _ => {
                    let bits = self.source.pick(130);
                    self.small(bits);
                    let op = 0x1b + self.source.pick(3) as u8;
                    self.op(op, 2, 1);
                }
            }
        }
    }

    fn checked_product(&mut self) {
        self.op(0x81, 2, 3);
        self.op(0x81, 3, 4);
        self.op(0x02, 2, 1);
        if self.source.pick(4) == 0 {
            self.op(0x80, 1, 2);
            self.op(0x91, 3, 3);
            self.op(0x90, 2, 2);
        }
        self.op(0x04, 2, 1);
        if self.source.pick(2) == 0 {
            self.op(0x14, 2, 1);
        }
    }

    fn related(&mut self) {
        const TESTS: [u8; 7] = [0x10, 0x11, 0x12, 0x13, 0x14, 0x03, 0x18];
        const TURNS: [u8; 5] = [0x16, 0x17, 0x18, 0x01, 0x1a];
        self.op(0x80, 1, 2);
        self.push();
        let turn = TURNS[self.source.pick(5) as usize];
        self.op(turn, 2, 1);
        if self.source.pick(3) == 0 {
            self.op(0x81, 2, 3);
        }
        let test = TESTS[self.source.pick(7) as usize];
        self.op(test, 2, 1);
    }

    fn shuffle_deep(&mut self) {
        let op = 0xe6 + self.source.pick(3) as u8;
        let operand = match self.source.pick(40) {
            0 => self.source.pick(256) as u8,
            1 => [90, 91, 127, 128, 81, 82, 255, 0][self.source.pick(8) as usize],
            _ if op == 0xe8 => ((self.source.pick(6) << 4 | self.source.pick(16)) as u8) ^ 143,
            _ => 128 + self.source.pick(5) as u8,
        };
        let short = self.source.pick(150) == 0;
        if let Ok((_, lower)) = moves_of(op, operand, 512) {
            while !short && self.height < lower + (op != 0xe6) as usize {
                if self.source.pick(4) == 0 {
                    self.push();
                } else {
                    let small = self.source.pick(256) as u8;
                    self.bytes(&[small]);
                }
            }
        }
        self.code.extend_from_slice(&[op, operand]);
        self.height += (op == 0xe6) as usize;
    }

    fn shuffle(&mut self) {
        if self.amsterdam && self.source.pick(3) == 0 {
            return self.shuffle_deep();
        }
        let span = if self.source.pick(6) == 0 { 16 } else { 5 };
        let reach = 1 + self.source.pick(span) as usize;
        match self.source.pick(5) {
            0 | 1 => self.op(0x7f + reach as u8, reach, reach + 1),
            2 | 3 => self.op(0x8f + reach as u8, reach + 1, reach + 1),
            _ => self.op(0x50, 1, 0),
        }
    }

    fn touch_memory(&mut self) {
        match self.source.pick(12) {
            0..=2 => {
                self.offset();
                self.op(0x51, 1, 1);
            }
            3..=5 => {
                self.need(1);
                self.offset();
                self.op(0x52, 2, 0);
            }
            6 => {
                self.need(1);
                self.offset();
                self.op(0x53, 2, 0);
            }
            7 => {
                self.length();
                self.offset();
                self.op(0x20, 2, 1);
            }
            8 => {
                self.offset();
                self.op(0x35, 1, 1);
            }
            pick => {
                self.length();
                if self.source.pick(4) == 0 {
                    self.push();
                } else {
                    self.offset();
                }
                self.offset();
                let op = [0x37, 0x39, 0x5e, 0x3e][(pick - 9) as usize + (self.source.pick(30) == 0) as usize];
                self.op(op, 3, 0);
            }
        }
    }

    fn look_around(&mut self) {
        const NONE: [u8; 19] = [0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3a, 0x3d, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x4a, 0x58, 0x5a];
        const ONE: [u8; 5] = [0x31, 0x3b, 0x3f, 0x40, 0x49];
        match self.source.pick(6) {
            0 => {
                self.whom();
                let op = ONE[self.source.pick(5) as usize];
                self.op(op, 1, 1);
            }
            1 => self.op(0x59, 0, 1),
            2 if self.amsterdam => self.op(0x4b, 0, 1),
            _ => {
                let op = NONE[self.source.pick(19) as usize];
                self.op(op, 0, 1);
            }
        }
    }

    fn whom(&mut self) {
        match self.source.pick(8) {
            0 => {
                let low = self.source.pick(6);
                self.small(low);
            }
            1 => self.push(),
            2 => self.op(0x33, 0, 1),
            _ => {
                let peer = 0xc0 + self.source.pick(PEERS) as u8;
                self.bytes(&[peer; 20]);
            }
        }
    }

    fn keep(&mut self) {
        let transient = self.source.pick(3) == 0;
        let write = self.source.pick(2) == 0;
        if write {
            self.need(1);
        }
        if self.source.pick(6) == 0 {
            self.push();
        } else {
            let key = self.source.pick(4);
            self.small(key);
        }
        match (transient, write) {
            (true, true) => self.op(0x5d, 2, 0),
            (true, false) => self.op(0x5c, 1, 1),
            (false, true) => self.op(0x55, 2, 0),
            (false, false) => self.op(0x54, 1, 1),
        }
    }

    fn reach_out(&mut self) {
        let kind = self.source.pick(8);
        if kind == 7 {
            let init: [&[u8]; 4] = [&[0x5f, 0x5f, 0xf3], &[0x60, 0x20, 0x5f, 0xf3], &[0x33, 0x5f, 0x55, 0x60, 1, 0x5f, 0xf3], &[0x5f, 0x5f, 0xfd]];
            let init = init[self.source.pick(4) as usize];
            self.bytes(init);
            self.small(0);
            self.op(0x52, 2, 0);
            let salted = self.source.pick(2) == 0;
            if salted {
                let salt = self.source.pick(3);
                self.small(salt);
            }
            self.small(init.len() as u32);
            self.small(32 - init.len() as u32);
            let value = self.source.pick(2);
            self.small(value);
            if salted { self.op(0xf5, 4, 1) } else { self.op(0xf0, 3, 1) }
            return;
        }
        self.length();
        self.offset();
        self.length();
        self.offset();
        let op = [0xf1, 0xf1, 0xf1, 0xfa, 0xfa, 0xf4, 0xf2][kind as usize];
        if op == 0xf1 || op == 0xf2 {
            let value = self.source.pick(3) / 2;
            self.small(value);
        }
        self.whom();
        if self.source.pick(3) == 0 {
            let gas = self.source.pick(30_000);
            self.small(gas);
        } else {
            self.op(0x5a, 0, 1);
        }
        if op == 0xf1 || op == 0xf2 { self.op(op, 7, 1) } else { self.op(op, 6, 1) }
    }

    fn note(&mut self) {
        let topics = self.source.pick(5) as usize;
        self.need(topics);
        self.length();
        self.offset();
        self.op(0xa0 + topics as u8, 2 + topics, 0);
    }

    fn carried(&mut self) {
        let lanes = 2 + self.source.pick(10) as usize;
        let nested = self.source.pick(4) == 0;
        let turns = 12 + self.source.pick(20);
        if nested {
            self.small(3);
        }
        let outer = self.code.len() as u32;
        self.code.push(0x5b);
        self.small(turns);
        let start = match self.source.pick(5) {
            0 => 7,
            1 => 0x7fff_fff8,
            2 => u64::MAX - 8,
            3 => 1 << 63,
            _ => self.limb(),
        };
        self.bytes(&start.to_be_bytes());
        for index in 1..lanes {
            if index == 1 {
                self.small(0);
                self.op(0x35, 1, 1);
            } else {
                self.push();
            }
        }
        let top = self.code.len() as u32;
        self.code.push(0x5b);
        self.op(0x80 + lanes as u8, lanes + 1, lanes + 2);
        self.op(0x15, 1, 1);
        let done = self.aim();
        self.op(0x57, 2, 0);
        let swap = 0x8e + lanes as u8;
        self.op(swap, lanes, lanes);
        self.small(1);
        if self.source.pick(4) == 0 {
            self.op(0x90, 2, 2);
            self.op(0x03, 2, 1);
        } else {
            self.op(0x01, 2, 1);
        }
        self.op(swap, lanes, lanes);
        if self.source.pick(2) == 0 {
            self.op(0x5a, 0, 1);
            self.op(0x18, 2, 1);
        }
        let mut exit = None;
        if self.source.pick(3) == 0 {
            self.op(0x80 + lanes as u8, lanes + 1, lanes + 2);
            let early = 1 + self.source.pick(4);
            self.small(early);
            self.op(0x14, 2, 1);
            exit = Some(self.aim());
            self.op(0x57, 2, 0);
        }
        for depth in 1..lanes - 1 {
            self.op(0x8f + depth as u8, depth + 1, depth + 1);
        }
        match self.source.pick(5) {
            0 => {}
            1 if lanes > 2 => {
                self.op(0x81, 2, 3);
                self.op(0x81, 2, 3);
                self.op(0x01, 2, 1);
                self.op(0x91, 3, 3);
                self.op(0x50, 1, 0);
            }
            pick => {
                self.op(0x81, 2, 3);
                self.op(if pick == 2 { 0x02 } else { 0x01 }, 2, 1);
            }
        }
        self.op(swap + 1, lanes + 1, lanes + 1);
        self.small(1);
        self.op(0x90, 2, 2);
        self.op(0x03, 2, 1);
        self.op(swap + 1, lanes + 1, lanes + 1);
        self.small(top);
        self.op(0x56, 1, 0);
        self.land(done);
        if let Some(exit) = exit {
            self.land(exit);
        }
        for index in 0..=lanes {
            self.small(index as u32 * 32);
            self.op(0x52, 2, 0);
        }
        if nested {
            self.small(1);
            self.op(0x90, 2, 2);
            self.op(0x03, 2, 1);
            self.op(0x80, 1, 2);
            self.small(outer);
            self.op(0x57, 2, 0);
        }
        self.small((lanes as u32 + 1) * 32);
        self.small(0);
        self.op(0xf3, 2, 0);
    }

    fn repeat(&mut self) {
        let times = if self.source.pick(6) == 0 { 40 + self.source.pick(200) } else { 1 + self.source.pick(9) };
        self.small(times);
        let top = (self.code.len() as u16).to_be_bytes();
        self.code.push(0x5b);
        let height = self.height;
        self.block();
        if self.source.pick(8) != 0 {
            self.settle(height);
        }
        self.small(1);
        self.op(0x90, 2, 2);
        self.op(0x03, 2, 1);
        self.op(0x80, 1, 2);
        self.bytes(&top);
        self.op(0x57, 2, 0);
        self.op(0x50, 1, 0);
    }

    fn ask(&mut self) {
        const TESTS: [u8; 6] = [0x10, 0x11, 0x12, 0x13, 0x14, 0x16];
        match self.source.pick(4) {
            0 => {
                let test = TESTS[self.source.pick(6) as usize];
                self.op(test, 2, 1);
            }
            1 => {
                self.op(0x80, 1, 2);
                self.push();
                let test = TESTS[self.source.pick(6) as usize];
                self.op(test, 2, 1);
            }
            2 => self.need(1),
            _ => self.op(0x15, 1, 1),
        }
        if self.source.pick(3) == 0 {
            self.op(0x15, 1, 1);
        }
    }

    fn fork(&mut self) {
        self.ask();
        let first = self.aim();
        self.op(0x57, 2, 0);
        let height = self.height;
        self.block();
        self.settle(height);
        if self.source.pick(2) == 0 {
            let last = self.aim();
            self.op(0x56, 1, 0);
            self.land(first);
            self.block();
            self.settle(height);
            self.land(last);
        } else {
            self.land(first);
        }
    }

    fn table(&mut self) {
        self.need(1);
        self.small(3);
        self.op(0x16, 2, 1);
        self.small(8);
        self.op(0x02, 2, 1);
        let base = self.aim();
        self.op(0x01, 2, 1);
        self.op(0x56, 1, 0);
        let mut ends = [0usize; 4];
        for (arm, end) in ends.iter_mut().enumerate() {
            if arm == 0 {
                self.land(base);
            } else {
                self.code.push(0x5b);
            }
            self.bytes(&[arm as u8 + 7]);
            *end = self.aim();
            self.op(0x56, 1, 0);
            self.code.push(0x00);
            self.height -= 1;
        }
        let last = self.code.len();
        self.code.push(0x5b);
        for end in ends {
            self.code[end..end + 2].copy_from_slice(&(last as u16).to_be_bytes());
        }
        self.height += 1;
    }

    fn visit(&mut self) {
        let back = self.aim();
        let routine = self.source.pick(3);
        self.routines |= 1 << routine;
        let there = self.aim();
        self.calls.push((there, routine));
        self.op(0x56, 1, 0);
        self.land(back);
        self.height -= 1;
    }

    fn step(&mut self) {
        if self.height > TALL {
            self.settle(6);
        }
        let deep = self.depth >= 3;
        match self.source.pick(100) {
            0..=9 => self.push(),
            10..=44 => self.compute(),
            45..=59 => self.shuffle(),
            60..=74 => self.touch_memory(),
            75..=79 => self.look_around(),
            80..=84 => self.keep(),
            85 => self.note(),
            86 | 87 if !deep => self.reach_out(),
            88..=90 if !deep => self.repeat(),
            91..=95 if !deep => self.fork(),
            96 => self.table(),
            97 | 98 if !deep => self.visit(),
            99 => {
                let raw = self.source.pick(256) as u8;
                if self.source.pick(12) == 0 {
                    self.code.push(raw);
                }
            }
            _ => self.compute(),
        }
    }

    fn block(&mut self) {
        self.depth += 1;
        let steps = 1 + self.source.pick(9);
        for _ in 0..steps {
            self.step();
        }
        self.depth -= 1;
    }

    fn whole(&mut self) {
        let blocks = 1 + self.source.pick(5);
        for _ in 0..blocks {
            self.block();
        }
        let mut at = 0u32;
        while self.height > 0 && at < 12 {
            self.small(at * 32);
            self.op(0x52, 2, 0);
            at += 1;
        }
        match self.source.pick(16) {
            0 => self.code.push(0x00),
            1 => self.code.push(0xfe),
            2 => {
                self.whom();
                self.op(0xff, 1, 0);
            }
            pick => {
                self.small(0x200);
                self.small(0);
                self.op(if pick == 3 { 0xfd } else { 0xf3 }, 2, 0);
            }
        }
        let wanted = self.routines;
        let mut starts = [0u16; 3];
        for routine in 0..3 {
            if wanted >> routine & 1 == 0 {
                continue;
            }
            starts[routine as usize] = self.code.len() as u16;
            self.code.push(0x5b);
            self.height = 1;
            self.depth = 3;
            let steps = 1 + self.source.pick(6);
            for _ in 0..steps {
                self.need(2);
                match self.source.pick(4) {
                    0 => self.op(0x90, 2, 2),
                    1 => self.touch_memory(),
                    _ => self.compute(),
                }
            }
            self.settle(1);
            self.code.push(0x56);
        }
        let calls = std::mem::take(&mut self.calls);
        for (at, routine) in calls {
            self.code[at..at + 2].copy_from_slice(&starts[routine as usize].to_be_bytes());
        }
    }
}

fn program<C: Choice>(source: &mut C, amsterdam: bool) -> Vec<u8> {
    let carried = source.pick(5) == 0;
    build(source, carried, amsterdam)
}

fn build<C: Choice>(source: &mut C, carried: bool, amsterdam: bool) -> Vec<u8> {
    let mut weave = Weave { source, code: Vec::new(), height: 0, depth: 0, calls: Vec::new(), routines: 0, amsterdam };
    if carried {
        weave.carried();
    } else {
        weave.whole();
    }
    weave.code
}

const CALLER: Address = [0x11; 20];

pub fn world(programs: &[Vec<u8>]) -> InMemoryDb {
    let mut db = InMemoryDb::new();
    db.set_account(&CALLER, U256::from_u64(1 << 40), 1);
    for (index, code) in programs.iter().enumerate() {
        let address = [0xc0 + index as u8; 20];
        db.set_account(&address, U256::from_u64(1000), 1);
        db.set_code(&address, code.as_slice());
        db.set_storage(&address, U256::from_u64(1), U256::from_u64(7));
        db.set_storage(&address, U256::from_u64(2), U256::MAX);
    }
    db
}

fn surroundings() -> Env {
    Env {
        chain_id: 8453,
        block: BlockEnv {
            number: 1000,
            coinbase: [0xcb; 20],
            timestamp: 1_800_000_000,
            gas_limit: 400_000_000,
            basefee: U256::from_u64(7),
            prevrandao: [0x5a; 32],
            blob_basefee: U256::from_u64(1),
            slot_number: 11_111,
        },
        tx: TxEnv { origin: CALLER, gas_price: U256::from_u64(9), blob_hashes: vec![[3; 32]] },
    }
}

fn same_logs(left: &[Log], right: &[Log]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(a, b)| a.address == b.address && a.topics() == b.topics() && a.data == b.data)
}

pub struct Seen {
    pub text: String,
    pub logs: Vec<Log>,
    pub left: u64,
    pub state_used: u64,
}

struct Nobody;

impl RecoverAuthority for Nobody {
    fn recover(&self, _digest: &B256, _y_parity: u8, _r: &U256, _s: &U256) -> Option<Address> {
        None
    }
}

pub fn perform<D: Database, N: NativeSet>(db: D, natives: &N, spec: Spec, input: &[u8], (gas_limit, state_gas): (u64, u64)) -> (Seen, D) {
    let mut machine = Machine::new(spec);
    let mut journal = Journal::new(db);
    let message = Message { caller: CALLER, to: Some([0xc0; 20]), value: U256::from_u64(5), input, gas_limit };
    let precompiles = IdentityOnly { warm_low_addresses: 17, warm_p256: true };
    let result = if spec.amsterdam {
        journal.record_touches(true);
        let opening = Opening { state_gas, authorizations: &[] };
        let result = machine.open(&mut journal, &surroundings(), &precompiles, natives, &message, &opening, &Nobody);
        journal.bury();
        result
    } else {
        machine.transact(&mut journal, &surroundings(), &precompiles, natives, &message)
    };
    let touches = journal.take_touches();
    let logs = journal.take_logs();
    let env_reads = journal.env_reads();
    let reads = journal.take_read_set();
    let diff = journal.finalize();
    let mut accounts: Vec<String> = diff.accounts.iter().map(|account| {
        let mut storage = account.storage.clone();
        storage.sort_by_key(|(slot, _)| slot.to_be_bytes());
        format!("{:?} {:?} {:?} {}", account.address, account.info, storage, account.storage_wiped)
    }).collect();
    accounts.sort();
    let text = format!(
        "{:?} left={} refund={} output={:?} env={} reads={:?} {:?} diff={:?} gone={:?} codes={} state={} {} touches={:?}",
        result.status, result.gas_left, result.gas_refund, result.output, env_reads, reads.accounts, reads.storage, accounts, diff.destroyed, diff.code.len(),
        result.state_gas_left, result.state_gas_used, touches
    );
    let state_used = result.state_gas_used.max(0) as u64;
    (Seen { text, logs, left: result.gas_left, state_used }, journal.into_db())
}

pub struct Scene {
    pub programs: Vec<Vec<u8>>,
    pub spec: Spec,
    pub input: Vec<u8>,
    pub limits: Vec<(u64, u64)>,
}

pub fn scene<C: Choice>(source: &mut C) -> Scene {
    let count = 1 + source.pick(PEERS) as usize;
    let spec = match source.pick(12) {
        0 | 1 => Spec::prague(),
        2 => Spec::shanghai(),
        3 => Spec::merge(),
        4..=7 => Spec::amsterdam(),
        _ => Spec::osaka(),
    };
    let programs: Vec<Vec<u8>> = (0..count).map(|_| program(source, spec.amsterdam)).collect();
    let input: Vec<u8> = (0..source.pick(100)).map(|_| source.pick(256) as u8).collect();
    let most = 60_000 + source.pick(200_000) as u64;
    let shares = [1 << 16, source.pick(1 << 16), source.pick(1 << 16), source.pick(1 << 16)];
    let reserve = match source.pick(6) {
        _ if !spec.amsterdam => 0,
        0 => 0,
        1 | 2 => source.pick(1_000_000) as u64,
        _ => 20_000_000,
    };
    let mut limits = vec![(most, reserve)];
    let seen = perform(world(programs.as_slice()), &NoNatives, spec, input.as_slice(), (most, reserve)).0;
    let used = most - seen.left;
    let part = |whole: u64, share: u32| (whole * share as u64 >> 16).saturating_sub(1);
    let first = if seen.state_used != 0 { source.pick(3) as usize } else { 0 };
    for (index, share) in shares.into_iter().enumerate() {
        limits.push(match (first + index) % 3 {
            1 if seen.state_used != 0 => (most, part(seen.state_used, share)),
            2 if seen.state_used != 0 => (used, part(seen.state_used, share)),
            _ => (part(used, share).max(1), reserve),
        });
    }
    Scene { programs, spec, input, limits }
}

#[cfg(test)]
pub fn loop_limits<C: Choice>(source: &mut C) -> Scene {
    let programs = vec![build(source, true, false)];
    let spec = Spec::osaka();
    let input = vec![0xff; 32];
    let most = 100_000;
    let used = most - perform(world(programs.as_slice()), &NoNatives, spec, input.as_slice(), (most, 0)).0.left;
    let mut limits = vec![(most, 0)];
    limits.extend((0..=used + 1).map(|gas| (gas, 0)));
    Scene { programs, spec, input, limits }
}

pub fn contest(scene: &Scene, engine: &Engine) -> Result<u64, String> {
    contest_by(scene, || Lent(engine))
}

pub fn contest_by<E: Deref<Target = Engine>>(scene: &Scene, engine: impl Fn() -> E) -> Result<u64, String> {
    let mut plain = world(scene.programs.as_slice());
    let mut fast = world(scene.programs.as_slice());
    let mut digest: u64 = 0;
    for limit in scene.limits.iter() {
        let (expected, back) = perform(plain, &NoNatives, scene.spec, scene.input.as_slice(), *limit);
        plain = back;
        let natives = Compiled { inner: NoNatives, engine: Some(engine()) };
        let (found, back) = perform(fast, &natives, scene.spec, scene.input.as_slice(), *limit);
        fast = back;
        if expected.text != found.text || !same_logs(&expected.logs, &found.logs) {
            let codes: Vec<String> = scene.programs.iter().map(|code| code.iter().map(|byte| format!("{byte:02x}")).collect()).collect();
            return Err(format!("gas {:?} input {:?}\ncodes {:?}\ninterpreted {}\ncompiled    {}", limit, scene.input, codes, expected.text, found.text));
        }
        digest = digest.rotate_left(7) ^ expected.left ^ expected.text.len() as u64;
    }
    Ok(digest)
}

pub fn agree<C: Choice>(source: &mut C, engine: &'static Engine) -> u64 {
    match contest(&scene(source), engine) {
        Ok(digest) => digest,
        Err(difference) => panic!("{difference}"),
    }
}
