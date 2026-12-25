use core::sync::atomic::{AtomicU16, AtomicU8, Ordering};

use evm::Analysis;

use crate::arith::opposite;
use crate::asm::{
    link, At, Code, Goal, ABOVE, ABOVE_EQUAL, ADD, BELOW, BELOW_EQUAL, CMP, EQUAL, NOT_EQUAL, OR, R12, R13, R14, R15, RAX, RBP, RBX, RCX,
    RDI, RDX, RSI, SAR, SBB, SHR, SUB, XOR,
};
use crate::frame::*;
use crate::loops::Header;
use crate::pool::{Id, Place, Pool, Word, POOL, ZERO};

const MOST_OPS: usize = 600;
const LEAST_OPS: usize = 1;
const MOST_CODE: usize = 24 << 10;
const MOST_LIMBS: usize = 6000;
const REPEATS: usize = 12;
const MOST_DEPTH: usize = 512;

#[derive(Clone, Copy)]
pub struct Stubs {
    pub enter: u64,
    pub op: u64,
    pub block: u64,
    pub miss: u64,
    pub bad_jump: u64,
    pub broke: u64,
    pub grow_word: u64,
    pub grow_byte: u64,
    pub input_word: u64,
    pub fits: u64,
}

pub struct Joints {
    pub first: u32,
    pub room: u32,
    pub made: Vec<u32>,
}

impl Joints {
    pub fn cell(&mut self, pc: usize) -> u32 {
        for (at, some) in self.made.chunks(16).enumerate() {
            if some.iter().fold(false, |hit, known| hit | (*known == pc as u32)) {
                let place = some.iter().position(|known| *known == pc as u32).unwrap_or(0);
                return self.first + (at * 16 + place) as u32;
            }
        }
        if self.made.len() as u32 >= self.room {
            return 0;
        }
        self.made.push(pc as u32);
        self.first + self.made.len() as u32 - 1
    }
}

pub struct Plan<'a> {
    pub code: &'a [u8],
    pub source: &'a [u8],
    pub len: usize,
    pub blocks: &'a Analysis,
    pub clz: bool,
    pub amsterdam: bool,
    pub heat: &'a [AtomicU16],
    pub counted: u16,
    pub fates: &'a [AtomicU8],
    pub stubs: Stubs,
    pub cells: u64,
    pub doors: u64,
    pub origin: u64,
    pub facts: Facts,
    pub made: &'a dyn Fn(u32) -> bool,
}

struct Opened {
    pc: usize,
    height: i32,
    shape: u64,
}

struct Draft {
    cold: Code,
    opened: Vec<Opened>,
    follow: Vec<u32>,
    passed: Vec<u32>,
}

pub struct Scratch {
    pool: Pool,
    hot: Code,
    drafts: [Draft; 2],
    counters: Vec<(i32, Word)>,
    pub bytes: Vec<u8>,
    pub follow: Vec<u32>,
    pub passed: Vec<u32>,
}

impl Default for Draft {
    fn default() -> Draft {
        Draft { cold: Code::new(), opened: Vec::new(), follow: Vec::new(), passed: Vec::new() }
    }
}

impl Default for Scratch {
    fn default() -> Scratch {
        Scratch {
            pool: Pool::new(),
            hot: Code::new(),
            drafts: [Draft::default(), Draft::default()],
            counters: Vec::new(),
            bytes: Vec::new(),
            follow: Vec::new(),
            passed: Vec::new(),
        }
    }
}

struct Builder<'a> {
    plan: &'a Plan<'a>,
    joints: &'a mut Joints,
    pool: &'a mut Pool,
    cold: &'a mut Code,
    start: usize,
    starts_block: bool,
    loop_top: usize,
    until: usize,
    header: Option<Header>,
    counters: &'a mut Vec<(i32, Word)>,
    closed: bool,
    zero_test: Option<(Word, Word)>,
    nonzero: Option<Word>,
    lowest: i32,
    highest: i32,
    opened: &'a mut Vec<Opened>,
    seen: u64,
    memory_known: u64,
    follow: &'a mut Vec<u32>,
    passed: &'a mut Vec<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Never,
    Halts,
    Resumes,
}

fn refusal(helper: usize) -> Refusal {
    match helper {
        HELP_POWER | HELP_KECCAK | HELP_COPY_INPUT | HELP_COPY_CODE | HELP_COPY_MEMORY | HELP_LOAD_TRANSIENT | HELP_OWN_BALANCE => Refusal::Never,
        HELP_COPY_OUTPUT | HELP_STORE_TRANSIENT | HELP_LOG..=HELP_LOG_LAST => Refusal::Halts,
        _ => Refusal::Resumes,
    }
}

enum Next {
    Go(usize),
    Done,
}

pub fn stubs(origin: u64) -> (Vec<u8>, Stubs) {
    let mut code = Code::new();
    let enter = origin;
    for reg in [RBX, RBP, R12, R13, R14, R15] {
        code.push(reg);
    }
    code.alu_set(SUB, 4, 8);
    code.mov(RBX, RDI);
    code.load(RBP, At::Base { base: RBX, disp: STACK_TOP });
    code.load(R12, At::Base { base: RBX, disp: GAS });
    code.load(R13, At::Base { base: RBX, disp: MEMORY });
    code.load(R14, At::Base { base: RBX, disp: MEMORY_LIMIT });
    code.jump_reg(6);
    code.align(16);
    let mut entries = [0u64; 5];
    let mut index: usize = 0;
    for kind in [KIND_OP, KIND_BLOCK, KIND_MISS, KIND_BAD_JUMP, KIND_BROKE] {
        entries[index] = origin + code.len() as u64;
        if kind == KIND_OP {
            code.store(At::Base { base: RBX, disp: EXIT_NEXT }, RCX);
        }
        code.store_set(At::Base { base: RBX, disp: EXIT_KIND }, kind as i32);
        code.jump(Goal::Hot(0));
        index += 1;
    }
    let common = code.len();
    for fixup in code.fixups.iter_mut() {
        fixup.goal = Goal::Hot(common);
    }
    code.store(At::Base { base: RBX, disp: EXIT_PC }, RAX);
    code.store(At::Base { base: RBX, disp: GAS }, R12);
    code.store(At::Base { base: RBX, disp: STACK_TOP }, RBP);
    code.alu_set(ADD, 4, 8);
    for reg in [R15, R14, R13, R12, RBP, RBX] {
        code.pop(reg);
    }
    code.back();
    let grow_word = origin + aside(&mut code, HELP_GROW, 32, Some(entries[4])) as u64;
    let grow_byte = origin + aside(&mut code, HELP_GROW, 1, Some(entries[4])) as u64;
    let input_word = origin + aside(&mut code, HELP_INPUT_WORD, 0, None) as u64;
    let fits = origin + aside(&mut code, HELP_FITS, 0, None) as u64;
    let mut bytes = Vec::new();
    link(&code, &Code::new(), origin, &mut bytes);
    (
        bytes,
        Stubs {
            enter,
            op: entries[0],
            block: entries[1],
            miss: entries[2],
            bad_jump: entries[3],
            broke: entries[4],
            grow_word,
            grow_byte,
            input_word,
            fits,
        },
    )
}

fn aside(code: &mut Code, helper: usize, size: u64, broke: Option<u64>) -> usize {
    code.align(16);
    let entry = code.len();
    for reg in POOL {
        code.push(reg);
    }
    code.alu_set(SUB, 4, 8);
    code.store(base(GAS), R12);
    code.mov(RDI, RBX);
    code.mov(RSI, R15);
    code.set(RDX, size);
    code.load(RAX, base(HELPERS));
    code.call_at(At::Base { base: RAX, disp: (helper as i32) * 8 });
    code.mov(RDX, RAX);
    code.load(R12, base(GAS));
    code.load(R13, base(MEMORY));
    code.load(R14, base(MEMORY_LIMIT));
    code.alu_set(ADD, 4, 8);
    let mut index = POOL.len();
    while index > 0 {
        index -= 1;
        code.pop(POOL[index]);
    }
    code.test(RDX, RDX);
    if let Some(broke) = broke {
        let out = code.len();
        code.branch(EQUAL, Goal::Hot(0));
        code.alu_set(ADD, 4, 8);
        code.jump(Goal::Fixed(broke));
        let fine = Goal::Hot(code.len());
        code.aim(out + 1, fine);
    }
    code.back();
    entry
}

pub fn compile(plan: &Plan, joints: &mut Joints, start: usize, scratch: &mut Scratch) -> Option<usize> {
    scratch.bytes.clear();
    let mut first = Builder::new(plan, joints, start, None, scratch, 0);
    let ops = first.build()?;
    if let Some(top) = first.loop_header() {
        let mut lead = Builder::new(plan, joints, start, None, scratch, 0);
        lead.until = top;
        if let Some(ops) = lead.build() {
            lead.follow.extend(plan.block_cell(top));
            scratch.link(plan.origin, 0);
            return Some(ops);
        }
        first = Builder::new(plan, joints, start, None, scratch, 0);
        first.build()?;
    }
    let header = if first.closed { Header::layout(first.pool, first.counters.as_slice()) } else { None };
    if let Some(header) = header {
        let guarded = !header.narrow.is_empty();
        core::mem::swap(&mut scratch.pool.code, &mut scratch.hot);
        let mut second = Builder::new(plan, joints, start, Some(header), scratch, 1);
        if let Some(ops) = second.build() {
            if second.closed {
                scratch.link(plan.origin, 1);
                if guarded {
                    let origin = plan.origin + scratch.bytes.len() as u64;
                    link(&scratch.hot, &scratch.drafts[0].cold, origin, &mut scratch.bytes);
                }
                return Some(ops);
            }
        }
        core::mem::swap(&mut scratch.pool.code, &mut scratch.hot);
    }
    scratch.link(plan.origin, 0);
    Some(ops)
}

impl Scratch {
    fn link(&mut self, origin: u64, draft: usize) {
        let draft = &mut self.drafts[draft];
        link(&self.pool.code, &draft.cold, origin, &mut self.bytes);
        core::mem::swap(&mut self.follow, &mut draft.follow);
        core::mem::swap(&mut self.passed, &mut draft.passed);
    }
}

const ALIVE: u8 = 1;
const DEAD: u8 = 2;

impl Plan<'_> {
    #[inline(always)]
    fn lands(&self, value: u64) -> bool {
        value < self.len as u64 && self.code[value as usize] == 0x5b && self.blocks.starts(value as usize)
    }

    fn fate(&self, pc: usize) -> u8 {
        let judge = || evm::dead_end_reach(self.code, self.len, pc).map_or(ALIVE, |reach| DEAD + reach.min((u8::MAX - DEAD) as u32) as u8);
        match self.block_cell(pc).and_then(|cell| self.fates.get(cell as usize)) {
            Some(known) => match known.load(Ordering::Relaxed) {
                0 => {
                    let fate = judge();
                    known.store(fate, Ordering::Relaxed);
                    fate
                }
                fate => fate,
            },
            None => judge(),
        }
    }

    #[inline(always)]
    fn loops(&self, op: u8) -> bool {
        matches!(op, 0x01..=0x03 | 0x10..=0x19 | 0x50 | 0x56..=0x58 | 0x5a | 0x5f..=0x9f) || (self.amsterdam && matches!(op, evm::OPERAND | 0xe6..=0xe8))
    }

    fn block_cell(&self, pc: usize) -> Option<u32> {
        self.blocks.rank(pc).map(|rank| rank + 1)
    }
}

fn base(disp: i32) -> At {
    At::Base { base: RBX, disp }
}

impl<'a> Builder<'a> {
    fn new(plan: &'a Plan<'a>, joints: &'a mut Joints, start: usize, header: Option<Header>, scratch: &'a mut Scratch, draft: usize) -> Builder<'a> {
        let Draft { cold, opened, follow, passed } = &mut scratch.drafts[draft];
        scratch.pool.clear();
        cold.clear();
        opened.clear();
        follow.clear();
        passed.clear();
        scratch.counters.clear();
        Builder {
            plan,
            joints,
            pool: &mut scratch.pool,
            cold,
            start,
            starts_block: plan.blocks.starts(start),
            loop_top: 0,
            until: usize::MAX,
            header,
            counters: &mut scratch.counters,
            closed: false,
            zero_test: None,
            nonzero: None,
            lowest: 0,
            highest: 0,
            opened,
            seen: 0,
            memory_known: 0,
            follow,
            passed,
        }
    }

    fn loop_header(&self) -> Option<usize> {
        let top = self.opened.iter().min_by_key(|opened| (opened.height, opened.pc))?;
        if self.closed && top.pc != self.start { Some(top.pc) } else { None }
    }

    fn close_loop(&mut self) {
        self.pool.settle();
        let fallback = self.cold.len();
        if let Some(header) = &self.header {
            header.guard(self.pool, Goal::Cold(fallback));
            self.pool.arrange(header.floor, header.targets.as_slice());
            self.pool.code.jump(Goal::Hot(self.loop_top));
            if !header.narrow.is_empty() {
                self.flush_cold();
                self.cold.load(R13, base(MEMORY));
                self.cold.load(R14, base(MEMORY_LIMIT));
            }
        }
    }

    fn cell_at(&self, cell: u32) -> u64 {
        self.plan.cells + (cell as u64) * 8
    }

    fn block_cell(&self, pc: usize) -> Option<u32> {
        self.plan.block_cell(pc)
    }

    fn resume_cell(&mut self, pc: usize) -> u32 {
        if pc >= self.plan.len {
            return 0;
        }
        match self.block_cell(pc) {
            Some(cell) => cell,
            None => self.joints.cell(pc),
        }
    }

    fn valid_target(&mut self, word: Word) -> Option<usize> {
        let plan = self.plan;
        self.pool.label(word, |value| plan.lands(value))
    }

    fn build(&mut self) -> Option<usize> {
        self.pool.code.mov(R15, RBP);
        self.pool.code.alu_at(SUB, R15, base(STACK_START));
        let need_at = self.pool.code.alu_set_wide(SUB, R15, 0);
        let limit_at = self.pool.code.alu_set_wide(CMP, R15, 0);
        let stub = self.cold.len();
        self.pool.code.branch(ABOVE, Goal::Cold(stub));
        self.cold.set(RAX, self.start as u64);
        if self.starts_block {
            self.cold.jump(Goal::Fixed(self.plan.stubs.block));
        } else {
            self.cold.set(RCX, 0);
            self.cold.jump(Goal::Fixed(self.plan.stubs.op));
        }
        let guards = self.pool.code.fixups.len();
        if let Some(header) = &self.header {
            header.guard(self.pool, Goal::Cold(0));
            header.enter(self.pool);
        }
        let guarded = self.pool.code.fixups.len();
        self.loop_top = self.pool.code.len();
        let mut pc = self.start;
        let mut ops: usize = 0;
        let mut inside = !self.starts_block;
        let mut unrolled = false;
        loop {
            if !inside && self.plan.blocks.starts(pc) {
                if pc == self.until || self.enough(pc, ops) {
                    self.leave_to(pc);
                    break;
                }
                let plan = self.plan;
                let shape = self.pool.shape(|value| plan.lands(value));
                if self.revisits(pc, shape) {
                    self.closed = pc == self.start && self.starts_block && self.pool.height == 0;
                    if let Some(header) = &self.header {
                        if !self.closed || header.floor != self.pool.floor || header.floor < self.lowest {
                            return None;
                        }
                        if !unrolled && ops <= 32 && self.pool.spilled == 0 && header.rotated(self.pool) {
                            self.opened.clear();
                            self.closed = false;
                            unrolled = true;
                            continue;
                        }
                        self.close_loop();
                    } else {
                        self.leave_to(pc);
                    }
                    break;
                }
                pc = self.open(pc, shape);
            }
            inside = false;
            ops += 1;
            if self.header.is_some() && !self.plan.loops(self.plan.code[pc]) {
                return None;
            }
            let next = self.step(pc);
            self.pool.release();
            if self.pool.overflow || self.pool.code.burst() || self.cold.burst() {
                return None;
            }
            match next {
                Next::Go(to) => pc = to,
                Next::Done => break,
            }
        }
        if self.pool.overflow || self.pool.code.burst() || self.cold.burst() {
            return None;
        }
        let need = -self.lowest;
        let span = 1024 - self.highest - need;
        if span < 0 {
            return None;
        }
        self.pool.code.patch(need_at, (need * 32) as u32);
        self.pool.code.patch(limit_at, (span * 32) as u32);
        if ops < 2 && self.follow.is_empty() && self.pool.code.len() < 8 {
            return None;
        }
        for index in guards..guarded {
            self.pool.code.fixups[index].goal = Goal::Cold(self.cold.len());
        }
        for opened in self.opened.iter().filter(|opened| opened.pc != self.start) {
            self.passed.extend(self.plan.block_cell(opened.pc));
        }
        Some(ops)
    }

    fn enough(&self, pc: usize, ops: usize) -> bool {
        ops >= MOST_OPS
            || self.pool.code.len().max(self.cold.len()) > MOST_CODE
            || self.pool.made > MOST_LIMBS
            || (ops >= LEAST_OPS && self.block_cell(pc).is_some_and(self.plan.made))
    }

    fn open(&mut self, pc: usize, shape: u64) -> usize {
        let info = self.plan.blocks.lookup(pc);
        let gas = info & evm::BLOCK_GAS_MASK;
        let required = ((info >> evm::BLOCK_REQUIRED_SHIFT) & evm::BLOCK_HEIGHT_MASK) as i32;
        let growth = ((info >> evm::BLOCK_GROWTH_SHIFT) & evm::BLOCK_HEIGHT_MASK) as i32;
        let height = self.pool.height;
        self.lowest = self.lowest.min(height - required);
        self.highest = self.highest.max(height + growth);
        self.opened.push(Opened { pc, height, shape });
        self.seen |= 1 << (pc & 63);
        if gas > 0x7fff_ffff {
            self.pool.overflow = true;
        }
        if gas != 0 {
            self.pool.settle();
            self.pool.code.alu_set(SUB, R12, gas as i32);
            self.pool.code.branch(BELOW, Goal::Fixed(self.plan.stubs.broke));
        }
        pc + (info >> 63) as usize
    }

    fn lift(code: &mut Code, height: i32) {
        if height != 0 {
            code.alu_set(ADD, RBP, height * 32);
        }
    }

    fn flush_cold(&mut self) {
        self.flush_cold_top(i32::MAX / 2);
    }

    fn flush_cold_top(&mut self, keep: i32) {
        let height = self.pool.height;
        self.pool.write_back(Some(self.cold), keep);
        Builder::lift(self.cold, height);
    }

    fn flush(&mut self) {
        self.flush_top(i32::MAX / 2);
    }

    fn flush_top(&mut self, keep: i32) {
        self.pool.settle();
        self.pool.write_back(None, keep);
        Builder::lift(&mut self.pool.code, self.pool.height);
    }

    fn go(&mut self, cold: bool, pc: usize) {
        let target = match self.block_cell(pc) {
            Some(cell) => self.cell_at(cell),
            None => {
                let code = if cold { &mut *self.cold } else { &mut self.pool.code };
                code.set(RAX, pc as u64);
                code.set(RCX, 0);
                code.jump(Goal::Fixed(self.plan.stubs.op));
                return;
            }
        };
        if cold && self.header.is_some() {
            self.cold.load(R13, base(MEMORY));
            self.cold.load(R14, base(MEMORY_LIMIT));
        }
        let again = self.header.is_none() && pc == self.start && self.starts_block && self.pool.height == 0;
        let top = self.loop_top;
        let code = if cold { &mut *self.cold } else { &mut self.pool.code };
        if again {
            code.jump(Goal::Hot(top));
        } else {
            code.set(RAX, pc as u64);
            code.jump_at(At::Fixed(target));
        }
    }

    fn leave_to(&mut self, pc: usize) {
        self.flush();
        self.go(false, pc);
    }

    fn revisits(&self, pc: usize, shape: u64) -> bool {
        if self.opened.is_empty() {
            return false;
        }
        if pc == self.start && self.starts_block {
            return true;
        }
        if self.seen >> (pc & 63) & 1 == 0 {
            return false;
        }
        let height = self.pool.height;
        let mut seen: usize = 0;
        for opened in self.opened.iter() {
            if opened.pc == pc {
                if opened.height == height && opened.shape == shape {
                    return true;
                }
                seen += 1;
            }
        }
        seen >= REPEATS
    }

    fn heat(&self, pc: usize) -> u16 {
        match self.block_cell(pc) {
            Some(cell) => self.plan.heat.get(cell as usize).map_or(0, |heat| heat.load(Ordering::Relaxed) & self.plan.counted),
            None => 0,
        }
    }

    fn follows_target(&self, to: usize, after: usize) -> bool {
        if to == self.start && self.pool.height == 0 {
            return true;
        }
        match (self.plan.fate(to) >= DEAD, self.plan.fate(after) >= DEAD) {
            (true, false) => false,
            (false, true) => true,
            _ => to > after && self.heat(to) > self.heat(after),
        }
    }

    fn host(&mut self, pc: usize, falls: bool) -> Next {
        let next = if falls { self.resume_cell(pc + 1) } else { 0 };
        if next != 0 {
            self.follow.push(next);
        }
        self.flush();
        self.pool.code.set(RAX, pc as u64);
        self.pool.code.set(RCX, next as u64);
        self.pool.code.jump(Goal::Fixed(self.plan.stubs.op));
        Next::Done
    }

    fn end(&mut self, pc: usize, keep: i32) -> Next {
        let _ = self.pool.peek(keep);
        self.flush_top(keep);
        self.pool.code.set(RAX, pc as u64);
        self.pool.code.set(RCX, 0);
        self.pool.code.jump(Goal::Fixed(self.plan.stubs.op));
        Next::Done
    }

    fn quit(&mut self, to: u64) -> Next {
        self.pool.code.jump(Goal::Fixed(to));
        Next::Done
    }

    fn step(&mut self, pc: usize) -> Next {
        let op = self.plan.code[pc];
        let plan = self.plan;
        let facts = &plan.facts;
        match op {
            0x01 => {
                if self.header.is_some() && matches!(self.plan.code[pc + 1], 0x90..=0x9f) && self.plan.code[pc + 2] == 0x50 {
                    let depth = (self.plan.code[pc + 1] - 0x8f) as i32;
                    let old = self.pool.peek(depth + 2);
                    self.pool.drop_word(old);
                    self.adjust(false);
                    let sum = self.pool.pop();
                    self.pool.set_word(self.pool.height - depth, sum);
                    return Next::Go(pc + 3);
                }
                self.adjust(false);
            }
            0x02 => {
                self.pool.settle();
                let (a, b) = (self.pool.peek(1), self.pool.peek(2));
                let out = self.pool.product(a, b);
                if self.pool.word_value(out).is_none() && self.pool.products.len() < 64 {
                    self.pool.products.push((out, a, b));
                }
                self.replace(2, out);
            }
            0x03 => self.adjust(true),
            0x04 | 0x06 => self.divide(pc, op == 0x06),
            0x05 => self.divide_signed(pc),
            0x07 => self.remain_signed(),
            0x08 => self.help(HELP_ADDMOD, 3),
            0x09 => {
                let modulus = self.pool.peek(3);
                match self.pool.word_value(modulus) {
                    Some(value) => {
                        let word = self.pool.exchange_out(2);
                        self.pool.drop_word(word);
                        self.help_by(HELP_MULMOD_BY, 2, &u256::Modulus::new(u256::U256(value)).words());
                    }
                    None => self.help(HELP_MULMOD, 3),
                }
            }
            0x0b => self.indexed(HELP_SIGNEXTEND, |pool, word, index| pool.extend_sign(word, index)),
            0x10 => self.binary(|pool, a, b| pool.less(a, b, false)),
            0x11 => self.binary(|pool, a, b| pool.less(b, a, false)),
            0x12 => self.binary(|pool, a, b| pool.less(a, b, true)),
            0x13 => self.binary(|pool, a, b| pool.less(b, a, true)),
            0x14 => self.binary(|pool, a, b| pool.equal(a, b)),
            0x15 => {
                let a = self.pool.peek(1);
                let out = self.pool.is_zero_word(a);
                if self.header.is_some() {
                    self.zero_test = Some((out, a));
                }
                self.replace(1, out);
            }
            0x16 => self.binary(|pool, a, b| pool.both(a, b)),
            0x17 => self.binary(|pool, a, b| pool.either(a, b, false)),
            0x18 => self.binary(|pool, a, b| pool.either(a, b, true)),
            0x19 => {
                self.pool.settle();
                let a = self.pool.peek(1);
                let out = self.pool.invert(a);
                self.replace(1, out);
            }
            0x1a => self.indexed(HELP_BYTE, |pool, word, index| pool.one_byte(word, index)),
            0x1b => self.indexed(HELP_SHL, |pool, word, index| {
                if index >= 256 { pool.constant_word([0; 4]) } else { pool.shift_left(word, index as u32) }
            }),
            0x1c => self.indexed(HELP_SHR, |pool, word, index| {
                if index >= 256 { pool.constant_word([0; 4]) } else { pool.shift_right(word, index as u32, false) }
            }),
            0x1d => self.indexed(HELP_SAR, |pool, word, index| {
                let count = if index >= 255 { 255 } else { index as u32 };
                pool.shift_right(word, count, true)
            }),
            0x1e if self.plan.clz => self.help(HELP_CLZ, 1),
            0x0a => return self.serve(pc, HELP_POWER, 2, true, false),
            0x20 => return self.serve(pc, HELP_KECCAK, 2, true, true),
            0x30 => self.address(FRAME, facts.address),
            0x31 => return self.serve(pc, HELP_BALANCE, 1, true, false),
            0x32 => self.address(ENV, facts.origin),
            0x33 => self.address(FRAME, facts.caller),
            0x34 => self.wide(FRAME, facts.value),
            0x35 => self.input_word(),
            0x36 => self.narrow(INPUT_LEN, 48),
            0x37 => return self.serve(pc, HELP_COPY_INPUT, 3, false, true),
            0x38 => self.number(self.plan.len as u64),
            0x39 => return self.serve(pc, HELP_COPY_CODE, 3, false, true),
            0x3a => self.wide(ENV, facts.gas_price),
            0x3b => return self.serve(pc, HELP_CODE_SIZE, 1, true, false),
            0x3d => self.narrow(RETURN_LEN, 48),
            0x3e => return self.serve(pc, HELP_COPY_OUTPUT, 3, false, true),
            0x3f => return self.serve(pc, HELP_CODE_HASH, 1, true, false),
            0x41 => {
                self.note(evm::ENV_COINBASE);
                self.address(ENV, facts.coinbase);
            }
            0x42 => {
                self.note(evm::ENV_TIMESTAMP);
                self.fact(facts.timestamp);
            }
            0x43 => {
                self.note(evm::ENV_NUMBER);
                self.fact(facts.number);
            }
            0x44 => {
                self.note(evm::ENV_PREVRANDAO);
                self.pool.code.load(R15, base(ENV));
                let word = self.swapped_word(At::Base { base: R15, disp: facts.randomness });
                self.pool.push(word);
            }
            0x45 => {
                self.note(evm::ENV_GAS_LIMIT);
                self.fact(facts.gas_limit);
            }
            0x46 => self.fact(facts.chain),
            0x47 => return self.serve(pc, HELP_OWN_BALANCE, 0, true, false),
            0x48 => self.wide(ENV, facts.base_fee),
            0x4a => {
                self.note(evm::ENV_BLOB_BASEFEE);
                self.wide(ENV, facts.blob_base_fee);
            }
            0x50 => {
                let word = self.pool.pop();
                self.pool.drop_word(word);
            }
            0x51 => return self.memory_load(pc),
            0x52 => return self.memory_store(pc),
            0x53 => return self.memory_store_byte(pc),
            0x54 => return self.serve(pc, HELP_LOAD, 1, true, false),
            0x55 => return self.serve(pc, HELP_STORE, 2, false, false),
            0x5c => return self.serve(pc, HELP_LOAD_TRANSIENT, 1, true, false),
            0x5d => return self.serve(pc, HELP_STORE_TRANSIENT, 2, false, false),
            0x5e => return self.serve(pc, HELP_COPY_MEMORY, 3, false, true),
            0xa0..=0xa4 => return self.serve(pc, HELP_LOG + (op - 0xa0) as usize, (op - 0x9e) as usize, false, true),
            0x56 => return self.jump(pc),
            0x57 => return self.jump_if(pc),
            0x58 => self.number(pc as u64),
            0x59 => self.narrow(MEMORY_LEN, 48),
            0x5a => {
                self.pool.settle();
                let reg = self.pool.grab();
                self.pool.code.mov(reg, R12);
                let low = self.pool.bind(reg, 64);
                self.push_low(low);
            }
            0x5b => return self.host(pc, false),
            0x5f => self.number(0),
            0x60..=0x7f => {
                let count = (op - 0x5f) as usize;
                let mut limbs = [0u64; 4];
                let mut index: usize = 0;
                while index < count {
                    let place = count - 1 - index;
                    limbs[place / 8] |= (self.plan.code[pc + 1 + index] as u64) << ((place % 8) * 8);
                    index += 1;
                }
                let word = self.pool.constant_word(limbs);
                self.pool.push(word);
                return Next::Go(pc + 1 + count);
            }
            0x80..=0x8f => {
                let word = self.pool.peek((op - 0x7f) as i32);
                let word = self.pool.share_word(word);
                self.pool.push(word);
            }
            0x90..=0x9f => self.pool.exchange((op - 0x8f) as i32),
            evm::OPERAND if plan.amsterdam => {}
            0x4b if plan.amsterdam => {
                self.note(evm::ENV_TIMESTAMP);
                self.fact(facts.slot_number);
            }
            0xe6..=0xe8 if plan.amsterdam => return self.shuffle(pc),
            0xc0..=0xcc if plan.amsterdam => return self.outer(pc),
            0x00 | 0xfe => return self.end(pc, 0),
            0xf3 | 0xfd => return self.end(pc, 2),
            0xff => return self.end(pc, 1),
            0xf0..=0xfc => return self.host(pc, false),
            _ => return self.host(pc, true),
        }
        Next::Go(pc + 1)
    }

    fn ask(&mut self, needs: usize, grows: usize) {
        let height = self.pool.height;
        self.lowest = self.lowest.min(height - needs as i32);
        self.highest = self.highest.max(height + grows as i32);
    }

    fn shuffle(&mut self, pc: usize) -> Next {
        let op = self.plan.code[pc];
        let Ok((upper, lower)) = evm::moves_of(op, self.plan.source[pc + 1], MOST_DEPTH) else {
            return self.host(pc, false);
        };
        if op == 0xe6 {
            self.ask(lower, 1);
            let word = self.pool.peek(lower as i32);
            let word = self.pool.share_word(word);
            self.pool.push(word);
        } else {
            self.ask(lower + 1, 0);
            self.pool.exchange_deep(upper as i32, lower as i32);
        }
        Next::Go(pc + 1)
    }

    fn outer(&mut self, pc: usize) -> Next {
        let (helper, inputs, output) = match self.plan.code[pc] {
            0xc0 => (HELP_LOOK_BALANCE, 1, true),
            0xc1 => (HELP_LOOK_CODE_SIZE, 1, true),
            0xc3 => (HELP_LOOK_CODE_HASH, 1, true),
            0xc4 => (HELP_READ_SLOT, 1, true),
            0xc5 => (HELP_WRITE_SLOT, 2, false),
            _ => return self.host(pc, false),
        };
        self.ask(inputs, 0);
        self.serve(pc, helper, inputs, output, false)
    }

    fn replace(&mut self, count: usize, out: Word) {
        let mut index: usize = 0;
        while index < count {
            let word = self.pool.pop();
            self.pool.drop_word(word);
            index += 1;
        }
        self.pool.push(out);
    }

    fn adjust(&mut self, subtract: bool) {
        self.pool.settle();
        let (a, b) = (self.pool.peek(1), self.pool.peek(2));
        let out = if subtract {
            if self.nonzero == Some(a) && self.pool.bits_of(a) <= 31 && self.pool.word_value(b) == Some([1, 0, 0, 0]) {
                let reg = self.pool.copy(a[0], true);
                self.pool.code.alu_set(SUB, reg, 1);
                [self.pool.bind(reg, 31), self.pool.zero(), self.pool.zero(), self.pool.zero()]
            } else {
                self.pool.difference(a, b)
            }
        } else if self.header.is_some() && self.pool.limb(b[0]).refs == 1 && self.pool.limb(a[0]).refs > 1 {
            self.pool.sum(b, a)
        } else {
            self.pool.sum(a, b)
        };
        if self.header.is_none() && self.counters.len() < 16 {
            let input = if !subtract && self.pool.bits_of(a) <= 31 { b } else { a };
            let step = if input == a { b } else { a };
            if let Some((position, 0)) = self.pool.limb(input[0]).home.place() {
                if self.pool.bits_of(step) <= 31 {
                    self.counters.push((position, out));
                }
            }
        }
        self.replace(2, out);
    }

    fn binary(&mut self, action: impl Fn(&mut Pool, Word, Word) -> Word) {
        self.pool.settle();
        let (a, b) = (self.pool.peek(1), self.pool.peek(2));
        let out = action(self.pool, a, b);
        self.replace(2, out);
    }

    fn indexed(&mut self, helper: usize, action: impl Fn(&mut Pool, Word, u64) -> Word) {
        self.pool.settle();
        let (index, word) = (self.pool.peek(1), self.pool.peek(2));
        match self.pool.word_value(index) {
            Some(value) => {
                let index = if value[1] | value[2] | value[3] != 0 { u64::MAX } else { value[0] };
                let out = action(self.pool, word, index);
                self.replace(2, out);
            }
            None => self.help(helper, 2),
        }
    }

    fn push_low(&mut self, low: Id) {
        let word = [low, self.pool.zero(), self.pool.zero(), self.pool.zero()];
        self.pool.push(word);
    }

    fn number(&mut self, value: u64) {
        let low = self.pool.constant(value);
        self.push_low(low);
    }

    fn narrow(&mut self, disp: i32, bits: u32) {
        let reg = self.pool.grab();
        self.pool.code.load(reg, base(disp));
        let low = self.pool.bind(reg, bits);
        self.push_low(low);
    }

    fn note(&mut self, field: u8) {
        self.pool.settle();
        self.pool.code.alu_at_set(OR, base(ENV_READS), field as i32);
    }

    fn fact(&mut self, disp: i32) {
        self.pool.code.load(R15, base(ENV));
        let reg = self.pool.grab();
        self.pool.code.load(reg, At::Base { base: R15, disp });
        let low = self.pool.bind(reg, 64);
        self.push_low(low);
    }

    fn wide(&mut self, from: i32, disp: i32) {
        self.pool.code.load(R15, base(from));
        let word = self.plain_word(At::Base { base: R15, disp });
        self.pool.push(word);
    }

    fn plain_word(&mut self, at: At) -> Word {
        let mut word = [ZERO; 4];
        let mut index: usize = 0;
        while index < 4 {
            let reg = self.pool.grab();
            self.pool.code.load(reg, at.plus((index as i32) * 8));
            word[index] = self.pool.bind(reg, 64);
            index += 1;
        }
        word
    }

    fn address(&mut self, from: i32, disp: i32) {
        self.pool.code.load(R15, base(from));
        let low = self.pool.grab();
        self.pool.code.load_swapped(low, At::Base { base: R15, disp: disp + 12 });
        let middle = self.pool.grab();
        self.pool.code.load_swapped(middle, At::Base { base: R15, disp: disp + 4 });
        let high = self.pool.grab();
        self.pool.code.load32_swapped(high, At::Base { base: R15, disp });
        let word = [self.pool.bind(low, 64), self.pool.bind(middle, 64), self.pool.bind(high, 32), self.pool.zero()];
        self.pool.push(word);
    }

    fn invoke(&mut self, helper: usize) {
        self.pool.code.mov(RDI, RBX);
        self.pool.code.load(R15, base(HELPERS));
        self.pool.code.call_at(At::Base { base: R15, disp: (helper as i32) * 8 });
    }

    fn help(&mut self, helper: usize, count: usize) {
        self.pool.settle();
        self.pool.release();
        self.pool.hand_over(count);
        self.discard(count);
        self.invoke(helper);
        let out = self.plain_word(base(RESULT));
        self.pool.push(out);
    }

    fn record(&mut self, words: &[u64]) -> usize {
        self.cold.align(16);
        let at = self.cold.len();
        for word in words {
            self.cold.raw(*word);
        }
        at
    }

    fn help_by(&mut self, helper: usize, count: usize, words: &[u64]) {
        self.pool.settle();
        self.pool.release();
        self.pool.hand_over(count);
        self.discard(count);
        let at = self.record(words);
        self.pool.code.lea_to(RSI, Goal::Cold(at));
        self.invoke(helper);
        let out = self.plain_word(base(RESULT));
        self.pool.push(out);
    }

    fn give_up(&mut self, pc: usize) {
        let next = self.resume_cell(pc + 1);
        self.flush_cold();
        self.cold.set(RAX, pc as u64);
        self.cold.set(RCX, next as u64);
        self.cold.jump(Goal::Fixed(self.plan.stubs.op));
    }

    fn cold_arguments(&mut self, words: &[Word]) {
        core::mem::swap(self.cold, &mut self.pool.code);
        let mut cell: i32 = 0;
        for word in words {
            for id in *word {
                let at = base(ARGUMENTS + cell * 8);
                match self.pool.place(id) {
                    Place::Reg(reg) => self.pool.code.store(at, reg),
                    _ => {
                        self.pool.fetch(R15, id);
                        self.pool.code.store(at, R15);
                    }
                }
                cell += 1;
            }
        }
        core::mem::swap(self.cold, &mut self.pool.code);
    }

    fn undo_product(&mut self, pc: usize, x: Word, y: Word) {
        let spare = self.pool.bits_of(x) + self.pool.bits_of(y) <= 256;
        let entry = self.cold.len();
        let wide = !spare && self.pool.any_set(&[x[2], x[3], y[2], y[3]]);
        if wide {
            self.pool.code.branch(NOT_EQUAL, Goal::Cold(entry));
        }
        let known = self.pool.word_value(x).is_some();
        let mut skip = usize::MAX;
        if !known {
            let limbs = if wide { [x[0], x[1], ZERO, ZERO] } else { x };
            if self.pool.any_set(&limbs) {
                skip = self.pool.code.len();
                self.pool.code.branch(EQUAL, Goal::Cold(0));
            }
        }
        let back = Goal::Hot(self.pool.code.len());
        if wide {
            self.cold_arguments(&[x, y]);
            self.cold.call(Goal::Fixed(self.plan.stubs.fits));
            self.cold.branch(EQUAL, back);
        }
        let refuse = Goal::Cold(self.cold.len());
        if skip != usize::MAX {
            self.pool.code.aim(skip + 1, refuse);
        }
        if wide || skip != usize::MAX {
            self.give_up(pc);
        }
        let out = self.pool.revive(y);
        self.replace(2, out);
    }

    fn divide(&mut self, pc: usize, remainder: bool) {
        self.pool.settle();
        let (a, b) = (self.pool.peek(1), self.pool.peek(2));
        if !remainder && self.pool.word_value(b) != Some([0; 4]) {
            if let Some((x, y)) = self.pool.factors(a, b) {
                if self.pool.word_value(x).is_some() || !self.pool.is_zero(x[0]) || !self.pool.is_zero(x[1]) {
                    return self.undo_product(pc, x, y);
                }
            }
        }
        if let Some(out) = self.pool.quotient(a, b, remainder) {
            return self.replace(2, out);
        }
        match self.pool.word_value(b) {
            Some(value) => {
                let word = self.pool.exchange_out(1);
                self.pool.drop_word(word);
                self.help_by(if remainder { HELP_MOD_BY } else { HELP_DIV_BY }, 1, &u256::Divisor::new(u256::U256(value)).words());
            }
            None => self.help(if remainder { HELP_MOD } else { HELP_DIV }, 2),
        }
    }

    fn remain_signed(&mut self) {
        let b = self.pool.peek(2);
        match self.pool.word_value(b) {
            Some(value) if value != [0; 4] => {
                let word = self.pool.exchange_out(1);
                self.pool.drop_word(word);
                self.help_by(HELP_SMOD_BY, 1, &u256::Divisor::new(u256::U256(value).abs()).words());
            }
            _ => self.help(HELP_SMOD, 2),
        }
    }

    fn divide_signed(&mut self, pc: usize) {
        self.pool.settle();
        let b = self.pool.peek(2);
        let value = match self.pool.word_value(b) {
            Some(value) => u256::U256(value),
            None => return self.help(HELP_SDIV, 2),
        };
        if !value.fits_u64() || value.0[0] < 2 || value.0[0] >> 63 != 0 {
            return self.help(HELP_SDIV, 2);
        }
        let a = self.pool.peek(1);
        self.pool.claim(RAX);
        self.pool.claim(RCX);
        let sign = self.pool.grab();
        self.pool.fetch(sign, a[3]);
        self.pool.code.shift(SAR, sign, 63);
        let parts = [RAX, RCX, RDX, R15];
        for (part, id) in parts.iter().zip(a) {
            self.pool.fetch(*part, id);
            self.pool.code.alu(XOR, *part, sign);
        }
        self.pool.code.alu(SUB, RAX, sign);
        for part in [RCX, RDX, R15] {
            self.pool.code.alu(SBB, part, sign);
        }
        self.pool.code.alu(OR, RDX, R15);
        self.pool.code.mov(R15, RDX);
        self.pool.code.alu(OR, R15, RCX);
        let entry = self.cold.len();
        self.pool.code.branch(NOT_EQUAL, Goal::Cold(entry));
        self.pool.code.set(R15, value.0[0]);
        self.pool.code.div(R15);
        self.pool.code.alu(XOR, RAX, sign);
        self.pool.code.alu(SUB, RAX, sign);
        self.pool.code.alu(SBB, sign, sign);
        self.pool.code.mov(RCX, sign);
        let back = Goal::Hot(self.pool.code.len());
        self.cold.test(RDX, RDX);
        let far = self.cold.len();
        self.cold.branch(NOT_EQUAL, Goal::Cold(0));
        self.cold.set(R15, value.0[0]);
        self.cold.store(base(RESULT), RAX);
        self.cold.mov(RAX, RCX);
        self.cold.div(R15);
        self.cold.mov(RCX, RAX);
        self.cold.load(RAX, base(RESULT));
        self.cold.div(R15);
        self.cold.alu(XOR, RAX, sign);
        self.cold.alu(XOR, RCX, sign);
        self.cold.alu(SUB, RAX, sign);
        self.cold.alu(SBB, RCX, sign);
        self.cold.alu(SBB, sign, sign);
        self.cold.jump(back);
        let refuse = Goal::Cold(self.cold.len());
        self.cold.aim(far + 1, refuse);
        self.give_up(pc);
        let (low, middle, upper) = (self.pool.bind(RAX, 64), self.pool.bind(RCX, 64), self.pool.bind(sign, 64));
        let again = self.pool.share(upper);
        self.replace(2, [low, middle, upper, again]);
    }

    fn serve(&mut self, pc: usize, helper: usize, inputs: usize, output: bool, memory: bool) -> Next {
        self.pool.settle();
        self.pool.release();
        self.pool.hand_over(inputs);
        self.pool.code.store(base(GAS), R12);
        self.invoke(helper);
        self.pool.code.test(RAX, RAX);
        let refusal = refusal(helper);
        if refusal == Refusal::Never {
            self.pool.code.branch(NOT_EQUAL, Goal::Fixed(self.plan.stubs.broke));
        } else {
            let resumes = refusal == Refusal::Resumes;
            let next = if resumes && helper != HELP_STORE && helper < HELP_READ_SLOT { self.resume_cell(pc + 1) } else { 0 };
            let stub = self.cold.len();
            self.pool.code.branch(NOT_EQUAL, Goal::Cold(stub));
            self.cold.alu_set(CMP, RAX, BROKE as i32);
            self.cold.branch(EQUAL, Goal::Fixed(self.plan.stubs.broke));
            self.flush_cold_top(if resumes { i32::MAX / 2 } else { inputs as i32 });
            self.cold.set(RAX, pc as u64);
            self.cold.set(RCX, next as u64);
            self.cold.jump(Goal::Fixed(self.plan.stubs.op));
        }
        self.pool.code.load(R12, base(GAS));
        if memory {
            self.pool.code.load(R13, base(MEMORY));
            self.pool.code.load(R14, base(MEMORY_LIMIT));
        }
        self.discard(inputs);
        if output {
            let out = self.plain_word(base(RESULT));
            self.pool.push(out);
        }
        Next::Go(pc + 1)
    }

    fn narrowed(&mut self, word: Word, goal: Goal) -> bool {
        let mut first = true;
        let mut index: usize = 1;
        while index < 4 {
            match self.pool.value(word[index]) {
                Some(0) => {}
                Some(_) => return false,
                None => {
                    if first {
                        self.pool.fetch(R15, word[index]);
                        first = false;
                    } else {
                        self.pool.apply(OR, R15, word[index]);
                    }
                }
            }
            index += 1;
        }
        if !first {
            self.pool.code.test(R15, R15);
            self.pool.code.branch(NOT_EQUAL, goal);
            index = 1;
            while index < 4 {
                if self.pool.value(word[index]).is_none() {
                    self.pool.known_zero(word[index]);
                }
                index += 1;
            }
        }
        true
    }

    fn detour(&mut self, condition: u8, stub: u64, prepare: impl Fn(&mut Code)) {
        let entry = self.cold.len();
        self.pool.code.branch(condition, Goal::Cold(entry));
        prepare(self.cold);
        self.cold.call(Goal::Fixed(stub));
        self.cold.jump(Goal::Hot(self.pool.code.len()));
    }

    fn window(&mut self, low: Id) -> Option<At> {
        let grow = self.plan.stubs.grow_word;
        match self.pool.value(low) {
            Some(offset) => {
                if offset > 0x3fff_ffff {
                    return None;
                }
                if offset + 32 > self.memory_known {
                    self.pool.code.alu_set(CMP, R14, offset as i32);
                    self.detour(BELOW_EQUAL, grow, |cold| cold.set(R15, offset));
                    self.memory_known = offset + 32;
                }
                Some(At::Base { base: R13, disp: offset as i32 })
            }
            None => {
                let reg = self.pool.need(low);
                self.pool.code.alu(CMP, reg, R14);
                self.detour(ABOVE_EQUAL, grow, |cold| cold.mov(R15, reg));
                Some(At::Index { base: R13, index: reg, scale: 0, disp: 0 })
            }
        }
    }

    fn swapped_word(&mut self, at: At) -> Word {
        let mut word = [ZERO; 4];
        let mut index: usize = 0;
        while index < 4 {
            let reg = self.pool.grab();
            self.pool.code.load_swapped(reg, at.plus(24 - (index as i32) * 8));
            word[index] = self.pool.bind(reg, 64);
            index += 1;
        }
        word
    }

    fn input_word(&mut self) {
        self.pool.settle();
        let offset = self.pool.peek(1);
        let constant = match self.pool.word_value(offset) {
            Some([low, 0, 0, 0]) if low <= 0x3fff_ffff => Some(low as i32),
            Some(_) => {
                self.discard(1);
                self.number(0);
                return;
            }
            None => None,
        };
        let index = if constant.is_none() { self.pool.need(offset[0]) } else { R15 };
        let mut regs = [0u8; 4];
        for reg in regs.iter_mut() {
            *reg = self.pool.grab();
        }
        let entry = self.cold.len();
        self.cold_arguments(&[offset]);
        self.cold.call(Goal::Fixed(self.plan.stubs.input_word));
        let mut limb: usize = 0;
        while limb < 4 {
            self.cold.load(regs[limb], base(RESULT + (limb as i32) * 8));
            limb += 1;
        }
        let back = self.cold.len();
        self.cold.jump(Goal::Hot(0));
        let mut first = true;
        limb = 1;
        while limb < 4 {
            if !self.pool.is_zero(offset[limb]) {
                if first {
                    self.pool.fetch(R15, offset[limb]);
                    first = false;
                } else {
                    self.pool.apply(OR, R15, offset[limb]);
                }
            }
            limb += 1;
        }
        if !first {
            self.pool.code.test(R15, R15);
            self.pool.code.branch(NOT_EQUAL, Goal::Cold(entry));
        }
        let at = match constant {
            Some(offset) => {
                self.pool.code.alu_at_set(CMP, base(INPUT_LIMIT), offset);
                self.pool.code.branch(BELOW_EQUAL, Goal::Cold(entry));
                At::Base { base: R15, disp: offset }
            }
            None => {
                self.pool.code.alu_at(CMP, index, base(INPUT_LIMIT));
                self.pool.code.branch(ABOVE_EQUAL, Goal::Cold(entry));
                At::Index { base: R15, index, scale: 0, disp: 0 }
            }
        };
        self.pool.code.load(R15, base(INPUT));
        limb = 0;
        while limb < 4 {
            self.pool.code.load_swapped(regs[limb], at.plus(24 - (limb as i32) * 8));
            limb += 1;
        }
        self.cold.aim(back, Goal::Hot(self.pool.code.len()));
        let word = [self.pool.bind(regs[0], 64), self.pool.bind(regs[1], 64), self.pool.bind(regs[2], 64), self.pool.bind(regs[3], 64)];
        self.replace(1, word);
    }

    fn memory_load(&mut self, pc: usize) -> Next {
        self.pool.settle();
        let broke = self.plan.stubs.broke;
        let offset = self.pool.peek(1);
        if !self.narrowed(offset, Goal::Fixed(broke)) {
            return self.quit(broke);
        }
        let at = match self.window(offset[0]) {
            Some(at) => at,
            None => return self.host(pc, true),
        };
        let word = self.swapped_word(at);
        self.replace(1, word);
        Next::Go(pc + 1)
    }

    fn memory_store(&mut self, pc: usize) -> Next {
        self.pool.settle();
        let broke = self.plan.stubs.broke;
        let (offset, value) = (self.pool.peek(1), self.pool.peek(2));
        if !self.narrowed(offset, Goal::Fixed(broke)) {
            return self.quit(broke);
        }
        let at = match self.window(offset[0]) {
            Some(at) => at,
            None => return self.host(pc, true),
        };
        let places = value.map(|id| self.pool.place(id));
        let blank = places.iter().filter(|place| **place == Place::Set(0)).count() >= 2;
        if blank {
            self.pool.code.wide_zero(0);
            self.pool.code.store_wide(at, 0);
        }
        let mut index: usize = 0;
        while index < 4 {
            let to = at.plus(24 - (index as i32) * 8);
            match places[index] {
                Place::Set(0) if blank => {}
                Place::Reg(reg) => self.pool.code.store_swapped(to, reg),
                Place::At(from) => {
                    self.pool.code.load_swapped(R15, from);
                    self.pool.code.store(to, R15);
                }
                Place::Set(value) => {
                    let turned = value.swap_bytes();
                    if crate::asm::small(turned) {
                        self.pool.code.store_set(to, turned as i32);
                    } else {
                        self.pool.code.set(R15, turned);
                        self.pool.code.store(to, R15);
                    }
                }
            }
            index += 1;
        }
        self.discard(2);
        Next::Go(pc + 1)
    }

    fn discard(&mut self, count: usize) {
        let mut index: usize = 0;
        while index < count {
            let word = self.pool.pop();
            self.pool.drop_word(word);
            index += 1;
        }
    }

    fn memory_store_byte(&mut self, pc: usize) -> Next {
        self.pool.settle();
        let (offset, value) = (self.pool.peek(1), self.pool.peek(2));
        let broke = self.plan.stubs.broke;
        if !self.narrowed(offset, Goal::Fixed(broke)) {
            return self.quit(broke);
        }
        let reg = self.pool.need(offset[0]);
        self.pool.code.alu_at(CMP, reg, base(MEMORY_LEN));
        self.detour(ABOVE_EQUAL, self.plan.stubs.grow_byte, |cold| cold.mov(R15, reg));
        self.pool.fetch(R15, value[0]);
        self.pool.code.store8(At::Index { base: R13, index: reg, scale: 0, disp: 0 }, R15);
        self.discard(2);
        Next::Go(pc + 1)
    }

    fn jump(&mut self, pc: usize) -> Next {
        let target = self.pool.peek(1);
        if self.pool.word_value(target).is_some() {
            return match self.valid_target(target) {
                Some(to) => {
                    self.discard(1);
                    Next::Go(to)
                }
                None => self.quit(self.plan.stubs.bad_jump),
            };
        }
        self.pool.settle();
        let bad_jump = self.plan.stubs.bad_jump;
        if !self.narrowed(target, Goal::Fixed(bad_jump)) {
            return self.quit(bad_jump);
        }
        let reg = self.pool.need(target[0]);
        self.pool.code.alu_set(CMP, reg, self.plan.len as i32);
        self.pool.code.branch(ABOVE_EQUAL, Goal::Fixed(bad_jump));
        let word = self.pool.pop();
        self.flush();
        self.pool.code.mov(RAX, reg);
        self.dispatch();
        self.pool.drop_word(word);
        Next::Done
    }

    fn dispatch(&mut self) {
        let code = &mut self.pool.code;
        code.mov32(RCX, RAX);
        code.shift(SHR, RCX, 6);
        code.lea(RCX, At::Index { base: RCX, index: RCX, scale: 1, disp: 0 });
        code.lea(R15, At::Fixed(self.plan.doors));
        code.lea(R15, At::Index { base: R15, index: RCX, scale: 3, disp: 0 });
        code.load(RCX, At::Base { base: R15, disp: DOOR_TARGETS });
        code.test_bit(RCX, RAX);
        code.branch(ABOVE_EQUAL, Goal::Fixed(self.plan.stubs.bad_jump));
        code.load(RDX, At::Base { base: R15, disp: DOOR_STARTS });
        code.mov(RCX, RAX);
        code.not(RCX);
        code.shift_left_by(RCX, RDX, RCX);
        code.count_ones(RCX, RCX);
        code.load(R15, At::Base { base: R15, disp: DOOR_CELLS });
        code.jump_at(At::Index { base: R15, index: RCX, scale: 3, disp: 0 });
    }

    fn jump_if(&mut self, pc: usize) -> Next {
        let (target, condition) = (self.pool.peek(1), self.pool.peek(2));
        let to = match self.valid_target(target) {
            Some(to) => to,
            None => return self.host(pc, false),
        };
        if let Some(value) = self.pool.word_value(condition) {
            self.discard(2);
            if value[0] | value[1] | value[2] | value[3] != 0 {
                return Next::Go(to);
            }
            return Next::Go(pc + 1);
        }
        let mut taken = NOT_EQUAL;
        let limb = *self.pool.limb(condition[0]);
        match limb.condition() {
            Some(flag) if limb.refs == 1 => {
                taken = flag;
                self.pool.flag = ZERO;
            }
            _ => {
                self.pool.settle();
                match self.pool.test_zero(condition) {
                    Some(true) => {
                        self.discard(2);
                        return Next::Go(pc + 1);
                    }
                    Some(false) => {
                        self.discard(2);
                        return Next::Go(to);
                    }
                    None => {}
                }
            }
        }
        self.discard(2);
        let (likely, unlikely) = if self.follows_target(to, pc + 1) {
            taken = opposite(taken);
            (to, pc + 1)
        } else {
            (pc + 1, to)
        };
        if likely != to {
            if let Some((test, word)) = self.zero_test {
                if test == condition {
                    self.nonzero = Some(word);
                }
            }
        }
        let stub = self.cold.len();
        self.pool.code.branch(taken, Goal::Cold(stub));
        let fate = self.plan.fate(unlikely);
        self.flush_cold_top(if fate >= DEAD && fate != u8::MAX { (fate - DEAD) as i32 } else { i32::MAX / 2 });
        self.go(true, unlikely);
        Next::Go(likely)
    }
}
