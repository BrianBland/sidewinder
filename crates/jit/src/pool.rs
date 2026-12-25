use crate::asm::{small, At, Code, Spot, CMP, OR, R10, R11, R15, R8, R9, RAX, RBP, RBX, RCX, RDI, RDX, RSI};
use crate::frame::{ARGUMENTS, SPILLS, SPILL_COUNT};

pub type Id = u16;
pub type Word = [Id; 4];

pub const NONE: u8 = 255;
const SET: u8 = 254;
const FLAG: u8 = 0x40;
pub const ZERO: Id = 0;
pub const POOL: [u8; 8] = [RAX, RCX, RSI, RDI, R8, R9, R10, R11];
const POOL_MASK: u32 = 0xfc3;
pub const BIAS: i32 = 1100;
pub const REACH: i32 = 1000;
const POSITIONS: usize = 2 * BIAS as usize;
const STRIPES: usize = POSITIONS / 64 + 1;
const MOST_IDS: usize = 60_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Home(u16);

const SPILL: u16 = 0x4000;
const ARGUMENT: u16 = 0x8000;

impl Home {
    pub const NONE: Home = Home(0xffff);
    pub const LABEL: Home = Home(0xfffe);
    pub const PLAIN: Home = Home(0xfffd);

    pub fn slot(position: i32, limb: usize) -> Home {
        Home(((position + BIAS) * 4) as u16 + limb as u16)
    }

    fn spill(cell: u16) -> Home {
        Home(SPILL | cell)
    }

    fn argument(cell: usize) -> Home {
        Home(ARGUMENT | cell as u16)
    }

    fn spilled(self) -> Option<u16> {
        if self.0 & 0xc000 == SPILL { Some(self.0 & 0x3fff) } else { None }
    }

    pub fn place(self) -> Option<(i32, usize)> {
        if self.0 < SPILL { Some(((self.0 >> 2) as i32 - BIAS, (self.0 & 3) as usize)) } else { None }
    }

    #[inline(always)]
    fn spot(self) -> Spot {
        let kind = (self.0 >> 14) as usize;
        let cell = (self.0 & 0x3fff) as i32 * 8;
        Spot { base: [RBP, RBX, RBX, RBX][kind], disp: cell + [-BIAS * 32, SPILLS, ARGUMENTS, 0][kind] }
    }

    pub fn at(self) -> At {
        let Spot { base, disp } = self.spot();
        At::Base { base, disp }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limb {
    pub value: u64,
    pub refs: u32,
    pub home: Home,
    pub reg: u8,
    pub bits: u8,
}

impl Limb {
    const BLANK: Limb = Limb { value: 0, refs: 0, home: Home::NONE, reg: NONE, bits: 0 };

    fn seated(&self) -> bool {
        self.reg < 16
    }

    fn known(&self) -> bool {
        self.reg == SET
    }

    pub fn condition(&self) -> Option<u8> {
        if self.reg & 0xf0 == FLAG { Some(self.reg & 15) } else { None }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Set(u64),
    Reg(u8),
    At(At),
}

const PENDING: u16 = 0x8000;
const PLACES: usize = 1 << 14;

struct Desk {
    limbs: Box<[Limb; 1 << 16]>,
    words: Box<[Word; 1 << 12]>,
    marks: Box<[u16; PLACES]>,
    stale: Vec<(u16, u8)>,
    dirty: Vec<u16>,
    ready: Vec<u16>,
}

#[derive(Default)]
struct Moves {
    readers: Vec<u16>,
    places: Vec<Option<Place>>,
    dirty: Vec<usize>,
    ready: Vec<usize>,
}

pub struct Pool {
    desk: Desk,
    pub made: usize,
    owner: [Id; 16],
    used: [u32; 16],
    free: u32,
    pins: u32,
    changed: [u64; STRIPES],
    pub floor: i32,
    pub height: i32,
    pub flag: Id,
    spare: Vec<u16>,
    pub spilled: u16,
    clock: u32,
    pub overflow: bool,
    pub products: Vec<(Word, Word, Word)>,
    pub code: Code,
    moves: Moves,
}

pub fn width(value: u64) -> u32 {
    64 - value.leading_zeros()
}

#[cfg(feature = "rattle")]
pub fn boxed<T: Copy, const N: usize>(blank: T) -> Box<[T; N]> {
    Box::new([blank; N])
}

#[cfg(not(feature = "rattle"))]
pub fn boxed<T: Copy, const N: usize>(blank: T) -> Box<[T; N]> {
    match vec![blank; N].into_boxed_slice().try_into() {
        Ok(made) => made,
        Err(_) => unreachable!(),
    }
}

impl Desk {
    fn new() -> Desk {
        Desk {
            limbs: boxed(Limb::BLANK),
            words: boxed([ZERO; 4]),
            marks: boxed(0),
            stale: Vec::new(),
            dirty: Vec::new(),
            ready: Vec::new(),
        }
    }
}

struct Bits(u64);

impl Iterator for Bits {
    type Item = usize;

    #[inline(always)]
    fn next(&mut self) -> Option<usize> {
        if self.0 == 0 {
            return None;
        }
        let bit = self.0.trailing_zeros() as usize;
        self.0 &= self.0 - 1;
        Some(bit)
    }
}

impl Pool {
    pub fn new() -> Pool {
        Pool {
            desk: Desk::new(),
            made: 1,
            owner: [ZERO; 16],
            used: [0; 16],
            free: POOL_MASK,
            pins: 0,
            changed: [0; STRIPES],
            floor: 0,
            height: 0,
            flag: ZERO,
            spare: Vec::new(),
            spilled: 0,
            clock: 0,
            overflow: false,
            products: Vec::new(),
            code: Code::new(),
            moves: Moves::default(),
        }
    }

    pub fn clear(&mut self) {
        self.desk.limbs[0] = Limb { value: 0, refs: 1 << 30, home: Home::NONE, reg: SET, bits: 0 };
        self.made = 1;
        self.owner = [ZERO; 16];
        self.free = POOL_MASK;
        self.pins = 0;
        self.changed = [0; STRIPES];
        self.floor = 0;
        self.height = 0;
        self.flag = ZERO;
        self.spare.clear();
        self.spilled = 0;
        self.clock = 0;
        self.overflow = false;
        self.products.clear();
        self.code.clear();
    }

    #[inline(always)]
    pub fn limb(&self, id: Id) -> &Limb {
        &self.desk.limbs[id as usize]
    }

    #[inline(always)]
    fn limb_mut(&mut self, id: Id) -> &mut Limb {
        &mut self.desk.limbs[id as usize]
    }

    #[inline(always)]
    fn add(&mut self, limb: Limb) -> Id {
        let id = self.made as Id;
        self.made += 1;
        if self.made > MOST_IDS {
            self.overflow = true;
        }
        *self.limb_mut(id) = limb;
        id
    }

    pub fn constant(&mut self, value: u64) -> Id {
        if value == 0 {
            return self.zero();
        }
        self.add(Limb { value, refs: 1, home: Home::NONE, reg: SET, bits: width(value) as u8 })
    }

    #[inline(always)]
    pub fn zero(&mut self) -> Id {
        ZERO
    }

    #[inline(always)]
    pub fn share(&mut self, id: Id) -> Id {
        self.limb_mut(id).refs += 1;
        id
    }

    pub fn share_word(&mut self, word: Word) -> Word {
        for id in word {
            let _ = self.share(id);
        }
        word
    }

    #[inline(always)]
    pub fn value(&self, id: Id) -> Option<u64> {
        let limb = self.limb(id);
        if limb.known() { Some(limb.value) } else { None }
    }

    #[inline(always)]
    pub fn is_zero(&self, id: Id) -> bool {
        let limb = self.limb(id);
        limb.known() && limb.value == 0
    }

    pub fn bits(&self, id: Id) -> u32 {
        self.limb(id).bits as u32
    }

    pub fn narrow_to(&mut self, id: Id, bits: u8) {
        self.limb_mut(id).bits = bits;
    }

    #[inline]
    pub fn word_value(&self, word: Word) -> Option<[u64; 4]> {
        let limbs = word.map(|id| self.limb(id));
        if limbs.iter().all(|limb| limb.known()) { Some(limbs.map(|limb| limb.value)) } else { None }
    }

    pub fn same(&self, left: Word, right: Word) -> bool {
        left.iter().zip(right).all(|(a, b)| *a == b || (self.value(*a).is_some() && self.value(*a) == self.value(b)))
    }

    fn alive(&self, word: Word) -> bool {
        word.iter().all(|id| self.limb(*id).refs != 0 || self.limb(*id).known())
    }

    pub fn factors(&self, product: Word, factor: Word) -> Option<(Word, Word)> {
        for (out, x, y) in self.products.iter().rev() {
            if *out == product {
                for (one, other) in [(*x, *y), (*y, *x)] {
                    if self.same(one, factor) && self.alive(other) {
                        return Some((factor, other));
                    }
                }
            }
        }
        None
    }

    pub fn revive(&mut self, word: Word) -> Word {
        word.map(|id| match self.value(id) {
            Some(value) => self.constant(value),
            None => self.share(id),
        })
    }

    #[inline(always)]
    fn seat(&mut self, id: Id, reg: u8, used: u32) {
        self.limb_mut(id).reg = reg;
        let reg = reg as usize & 15;
        self.owner[reg] = id;
        self.used[reg] = used;
        self.free &= !(1 << reg);
    }

    #[inline(always)]
    fn unseat(&mut self, reg: u8) {
        self.owner[reg as usize & 15] = ZERO;
        self.free |= (1 << (reg as u32 & 15)) & POOL_MASK;
    }

    #[inline(always)]
    pub fn drop_limb(&mut self, id: Id) {
        let limb = self.limb_mut(id);
        limb.refs -= 1;
        if limb.refs == 0 {
            self.lose(id);
        }
    }

    fn lose(&mut self, id: Id) {
        let limb = self.limb_mut(id);
        let (reg, home) = (limb.reg, limb.home);
        limb.home = Home::NONE;
        if reg < 16 {
            limb.reg = NONE;
            self.unseat(reg);
        }
        if let Some(cell) = home.spilled() {
            self.spare.push(cell);
        }
        if self.flag == id {
            self.flag = ZERO;
        }
    }

    pub fn drop_word(&mut self, word: Word) {
        for id in word {
            self.drop_limb(id);
        }
    }

    fn cell(&mut self) -> u16 {
        match self.spare.pop() {
            Some(cell) => cell,
            None => {
                if (self.spilled as usize) + 1 >= SPILL_COUNT {
                    self.overflow = true;
                    return (SPILL_COUNT - 1) as u16;
                }
                self.spilled += 1;
                self.spilled - 1
            }
        }
    }

    pub fn hand_over(&mut self, count: usize) {
        self.reach(count as i32);
        if self.overflow {
            return;
        }
        let top = Pool::at(self.height) - 1;
        let mut zeroed = false;
        for index in 0..count {
            let word = self.desk.words[(top - index) & 0xfff];
            let limbs = word.map(|id| *self.limb(id));
            let at = Home::argument(index * 4);
            let blank = |limb: usize| limbs[limb].known() && limbs[limb].value == 0;
            let mut left: usize = 4;
            if blank(2) && blank(3) {
                left = if blank(1) { 0 } else { 2 };
                store_top(&mut self.code, at.at(), if left == 0 { Some(&limbs[0]) } else { None }, &mut zeroed);
            }
            for limb in 0..left {
                store_limb(&mut self.code, Home(at.0 + limb as u16).spot(), &limbs[limb]);
            }
        }
        for index in 0..count * 4 {
            let id = self.desk.words[(top - index / 4) & 0xfff][index & 3];
            let limb = *self.limb(id);
            if limb.seated() && limb.home == Home::NONE {
                let readers = |pool: &Pool| (0..count * 4).filter(|other| pool.desk.words[(top - other / 4) & 0xfff][other & 3] == id).count();
                if limb.refs == 1 || readers(self) == limb.refs as usize {
                    self.limb_mut(id).home = Home::argument(index);
                }
            }
        }
        for reg in Bits((!self.free & POOL_MASK) as u64) {
            self.evict(reg as u8);
        }
    }

    pub fn evict(&mut self, reg: u8) {
        let id = self.owner[reg as usize & 15];
        if id == ZERO {
            return;
        }
        if self.limb(id).home == Home::NONE {
            let home = Home::spill(self.cell());
            self.code.store_spot(home.spot(), reg);
            self.limb_mut(id).home = home;
        }
        self.limb_mut(id).reg = NONE;
        self.unseat(reg);
    }

    #[inline(always)]
    pub fn pin(&mut self, reg: u8) {
        self.pins |= 1 << (reg as u32 & 15);
    }

    pub fn release(&mut self) {
        self.pins = 0;
    }

    #[inline(always)]
    pub fn grab(&mut self) -> u8 {
        let open = self.free & !self.pins;
        if open == 0 {
            return self.take();
        }
        self.pins |= open & open.wrapping_neg();
        open.trailing_zeros() as u8
    }

    fn take(&mut self) -> u8 {
        let mut best = NONE;
        let mut oldest = u32::MAX;
        for reg in Bits((POOL_MASK & !self.pins) as u64) {
            let used = self.used[reg & 15];
            let age = if self.limb(self.owner[reg & 15]).home != Home::NONE { used / 2 } else { used };
            if best == NONE || age < oldest {
                best = reg as u8;
                oldest = age;
            }
        }
        if best == NONE {
            self.overflow = true;
            best = RAX;
        }
        self.evict(best);
        self.pin(best);
        best
    }

    pub fn claim(&mut self, reg: u8) {
        self.evict(reg);
        self.pin(reg);
    }

    #[inline(always)]
    pub fn bind(&mut self, reg: u8, bits: u32) -> Id {
        self.clock += 1;
        let id = self.add(Limb { value: 0, refs: 1, home: Home::NONE, reg, bits: bits as u8 });
        self.seat(id, reg, self.clock);
        id
    }

    pub fn place(&self, id: Id) -> Place {
        self.limb(id).place()
    }

    #[inline(always)]
    pub fn fetch(&mut self, to: u8, id: Id) {
        let limb = &self.desk.limbs[id as usize];
        load_limb(&mut self.code, to, limb);
    }

    pub fn need(&mut self, id: Id) -> u8 {
        self.clock += 1;
        let limb = *self.limb(id);
        if limb.seated() {
            self.used[limb.reg as usize & 15] = self.clock;
            self.pin(limb.reg);
            return limb.reg;
        }
        let reg = self.grab();
        self.fetch(reg, id);
        if limb.reg == NONE {
            self.seat(id, reg, self.clock);
        }
        reg
    }

    pub fn copy(&mut self, id: Id, last: bool) -> u8 {
        let limb = *self.limb(id);
        let pins = self.pins;
        if limb.seated() {
            self.pin(limb.reg);
            if last && limb.refs == 1 {
                self.limb_mut(id).reg = NONE;
                self.unseat(limb.reg);
                return limb.reg;
            }
        }
        let reg = self.grab();
        self.fetch(reg, id);
        self.pins = pins;
        self.pin(reg);
        reg
    }

    #[inline]
    pub fn apply(&mut self, op: u8, to: u8, id: Id) {
        let limb = &self.desk.limbs[id as usize];
        if limb.seated() {
            self.code.alu(op, to, limb.reg);
        } else if !limb.known() {
            self.code.alu_spot(op, to, limb.home.spot());
        } else if small(limb.value) {
            self.code.alu_set(op, to, limb.value as i32);
        } else {
            self.code.set(RDX, limb.value);
            self.code.alu(op, to, RDX);
        }
    }

    pub fn any_set(&mut self, limbs: &[Id]) -> bool {
        let mut first = true;
        for id in limbs {
            if self.is_zero(*id) {
                continue;
            }
            if first {
                self.fetch(R15, *id);
                first = false;
            } else {
                self.apply(OR, R15, *id);
            }
        }
        if !first {
            self.code.test(R15, R15);
        }
        !first
    }

    pub fn compare(&mut self, left: Id, right: Id) {
        match (self.place(left), self.place(right)) {
            (Place::Reg(reg), _) => self.apply(CMP, reg, right),
            (Place::At(at), Place::Reg(reg)) => {
                self.code.load(R15, at);
                self.code.alu(CMP, R15, reg);
            }
            (Place::At(at), Place::Set(value)) if small(value) => self.code.alu_at_set(CMP, at, value as i32),
            _ => {
                self.fetch(R15, left);
                self.apply(CMP, R15, right);
            }
        }
    }

    #[inline(always)]
    pub fn settle(&mut self) {
        if self.flag != ZERO {
            self.settle_flag();
        }
    }

    fn settle_flag(&mut self) {
        let id = self.flag;
        if let Some(condition) = self.limb(id).condition() {
            let pins = self.pins;
            let reg = self.grab();
            self.code.flag(condition, reg);
            self.pins = pins;
            self.seat(id, reg, 0);
        }
        self.flag = ZERO;
    }

    pub fn raise(&mut self, condition: u8) -> Word {
        let id = self.add(Limb { value: 0, refs: 1, home: Home::NONE, reg: FLAG | condition, bits: 1 });
        self.flag = id;
        [id, ZERO, ZERO, ZERO]
    }

    pub fn known_zero(&mut self, id: Id) {
        let limb = self.limb_mut(id);
        let (reg, home) = (limb.reg, limb.home);
        limb.value = 0;
        limb.bits = 0;
        limb.reg = SET;
        if home.place().is_none() {
            limb.home = Home::NONE;
        }
        if reg < 16 {
            self.unseat(reg);
        }
        if let Some(cell) = home.spilled() {
            self.spare.push(cell);
        }
    }

    pub fn hold(&mut self, id: Id, reg: u8) {
        self.fetch(reg, id);
        if let Some((position, _)) = self.limb(id).home.place() {
            self.mark(Pool::at(position));
        }
        self.limb_mut(id).home = Home::NONE;
        self.seat(id, reg, 0);
    }

    #[inline(always)]
    fn at(position: i32) -> usize {
        (position + BIAS) as usize
    }

    #[inline(always)]
    fn mark(&mut self, at: usize) {
        self.changed[(at >> 6) % STRIPES] |= 1 << (at & 63);
    }

    #[inline(always)]
    pub fn word_at(&self, position: i32) -> Word {
        self.desk.words[Pool::at(position) & 0xfff]
    }

    #[inline(always)]
    pub fn set_word(&mut self, position: i32, word: Word) {
        let at = Pool::at(position);
        self.desk.words[at & 0xfff] = word;
        self.mark(at);
    }

    pub fn label(&mut self, word: Word, judge: impl Fn(u64) -> bool) -> Option<usize> {
        let limb = self.limb(word[0]);
        let (value, home) = (limb.value, limb.home);
        if !limb.known() || home == Home::PLAIN {
            return None;
        }
        if home != Home::LABEL {
            let found = judge(value);
            if home == Home::NONE {
                self.limb_mut(word[0]).home = if found { Home::LABEL } else { Home::PLAIN };
            }
            if !found {
                return None;
            }
        }
        if word[1..].iter().all(|id| self.is_zero(*id)) { Some(value as usize) } else { None }
    }

    pub fn shape(&mut self, judge: impl Fn(u64) -> bool) -> u64 {
        let (from, to) = (Pool::at(self.floor), Pool::at(self.height));
        let mut mixed: u64 = 0;
        for stripe in from >> 6..=to >> 6 {
            let mut bits = self.changed[stripe % STRIPES];
            if stripe == from >> 6 {
                bits &= u64::MAX << (from & 63);
            }
            if stripe == to >> 6 {
                bits &= !(u64::MAX << (to & 63));
            }
            for bit in Bits(bits) {
                let at = stripe * 64 + bit;
                let word = self.desk.words[at & 0xfff];
                if let Some(pc) = self.label(word, &judge) {
                    mixed = (mixed ^ ((at as i64 - BIAS as i64) as u64) << 32 ^ pc as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    mixed ^= mixed >> 29;
                }
            }
        }
        mixed
    }

    #[inline(always)]
    fn stripes(&self, from: usize, to: usize, mut action: impl FnMut(usize)) {
        if from >= to {
            return;
        }
        let mut stripe = from >> 6;
        let mut bits = self.changed[stripe % STRIPES] & (u64::MAX << (from & 63));
        let last = (to - 1) >> 6;
        loop {
            if stripe == last {
                bits &= u64::MAX >> (63 - ((to - 1) & 63));
            }
            for bit in Bits(bits) {
                action(stripe * 64 + bit);
            }
            if stripe == last {
                break;
            }
            stripe += 1;
            bits = self.changed[stripe % STRIPES];
        }
    }

    #[inline(always)]
    pub fn reach(&mut self, depth: i32) {
        if self.height - depth < self.floor {
            self.dig(depth);
        }
    }

    fn dig(&mut self, depth: i32) {
        let bottom = self.height - depth;
        if bottom < -REACH {
            self.overflow = true;
            return;
        }
        while self.floor > bottom {
            self.floor -= 1;
            let position = self.floor;
            let word = [0, 1, 2, 3].map(|limb| self.add(Limb { value: 0, refs: 1, home: Home::slot(position, limb), reg: NONE, bits: 64 }));
            self.desk.words[Pool::at(position) & 0xfff] = word;
        }
    }

    #[inline(always)]
    pub fn peek(&mut self, depth: i32) -> Word {
        self.reach(depth);
        if self.overflow {
            return [ZERO; 4];
        }
        self.word_at(self.height - depth)
    }

    #[inline(always)]
    pub fn pop(&mut self) -> Word {
        let word = self.peek(1);
        self.height -= 1;
        word
    }

    #[inline(always)]
    pub fn push(&mut self, word: Word) {
        if self.height >= REACH {
            self.overflow = true;
            return;
        }
        self.set_word(self.height, word);
        self.height += 1;
    }

    pub fn exchange_out(&mut self, above: i32) -> Word {
        let word = self.peek(above + 1);
        let mut depth = above;
        while depth > 0 {
            let held = self.peek(depth);
            self.set_word(self.height - depth - 1, held);
            depth -= 1;
        }
        self.height -= 1;
        word
    }

    pub fn exchange(&mut self, depth: i32) {
        self.exchange_deep(0, depth);
    }

    pub fn exchange_deep(&mut self, upper: i32, lower: i32) {
        self.reach(lower + 1);
        if self.overflow {
            return;
        }
        let (upper, lower) = (self.height - 1 - upper, self.height - 1 - lower);
        let (above, below) = (self.word_at(upper), self.word_at(lower));
        self.set_word(upper, below);
        self.set_word(lower, above);
    }

    pub fn write_back(&mut self, cold: Option<&mut Code>, keep: i32) {
        let from = Pool::at(self.floor.max(self.height.saturating_sub(keep)));
        let to = Pool::at(self.height);
        let mut stale = core::mem::take(&mut self.desk.stale);
        stale.clear();
        let mut tangled = false;
        self.stripes(from, to, |at| {
            let word = self.desk.words[at & 0xfff];
            let mut mask = 0u8;
            for (index, id) in word.iter().enumerate() {
                let limb = self.limb(*id);
                if limb.home.0 != (at * 4 + index) as u16 {
                    mask |= 1 << index;
                    tangled |= limb.source(from, to).is_some();
                }
            }
            if mask & 12 == 12 && self.is_zero(word[2]) && self.is_zero(word[3]) {
                mask |= SHORT;
            }
            if mask != 0 {
                stale.push((at as u16, mask));
            }
        });
        let code = match cold {
            Some(cold) => cold,
            None => &mut self.code,
        };
        if tangled {
            untangle(&mut self.desk, code, &stale, from, to);
        } else {
            store_all(&self.desk, code, &mut stale);
        }
        self.desk.stale = stale;
    }

    pub fn arrange(&mut self, floor: i32, targets: &[Place]) {
        let count = ((self.height - floor).max(0) as usize) * 4;
        let base = floor * 32;
        let mut destinations = [usize::MAX; 16];
        for (index, target) in targets.iter().enumerate() {
            if let Place::Reg(reg) = target {
                destinations[*reg as usize] = index;
            }
        }
        let destination = |index: usize| targets[index];
        let source_of = |place: Place| -> Option<usize> {
            match place {
                Place::At(At::Base { base: RBP, disp }) => {
                    let index = (disp - base) / 8;
                    if index >= 0 && (index as usize) < count && destination(index as usize) == place {
                        Some(index as usize)
                    } else {
                        None
                    }
                }
                Place::Reg(reg) if destinations[reg as usize] != usize::MAX => Some(destinations[reg as usize]),
                _ => None,
            }
        };
        let Moves { mut readers, mut places, mut dirty, mut ready } = core::mem::take(&mut self.moves);
        readers.clear();
        readers.resize(count, 0);
        places.clear();
        places.resize(count, None);
        dirty.clear();
        ready.clear();
        let mut index: usize = 0;
        while index < count {
            let position = floor + (index / 4) as i32;
            for (limb, id) in self.word_at(position).iter().enumerate() {
                let place = self.place(*id);
                let target = targets[index + limb];
                let home = Home::slot(position, limb);
                let settled = matches!(target, Place::Set(_)) || place == target || (self.limb(*id).home == home && target == Place::At(home.at()));
                if !settled {
                    if let Some(source) = source_of(place) {
                        readers[source] += 1;
                    }
                    places[index + limb] = Some(place);
                    dirty.push(index + limb);
                }
            }
            index += 4;
        }
        let code = &mut self.code;
        let mut left: usize = 0;
        for index in dirty.iter().rev() {
            if places[*index].is_some() {
                left += 1;
                if readers[*index] == 0 {
                    ready.push(*index);
                }
            }
        }
        let mut hint: usize = 0;
        while left > 0 {
            let to = match ready.pop() {
                Some(to) => to,
                None => {
                    while places[dirty[hint]].is_none() || readers[dirty[hint]] == 0 {
                        hint += 1;
                    }
                    let held = destination(dirty[hint]);
                    load_into(code, RDX, held);
                    for other in dirty.iter() {
                        if places[*other] == Some(held) {
                            places[*other] = Some(Place::Reg(RDX));
                        }
                    }
                    readers[dirty[hint]] = 0;
                    dirty[hint]
                }
            };
            let place = match places[to] {
                Some(place) => place,
                None => continue,
            };
            move_to(code, destination(to), place);
            places[to] = None;
            left -= 1;
            if let Some(source) = source_of(place) {
                readers[source] -= 1;
                if readers[source] == 0 && places[source].is_some() {
                    ready.push(source);
                }
            }
        }
        self.moves = Moves { readers, places, dirty, ready };
    }
}

const SHORT: u8 = 16;

impl Limb {
    pub fn place(&self) -> Place {
        if self.seated() {
            Place::Reg(self.reg)
        } else if self.known() {
            Place::Set(self.value)
        } else {
            Place::At(self.home.at())
        }
    }

    #[inline(always)]
    fn source(&self, from: usize, to: usize) -> Option<usize> {
        let at = (self.home.0 >> 2) as usize;
        if self.reg == NONE && self.home.0 < SPILL && at >= from && at < to { Some(self.home.0 as usize) } else { None }
    }
}

fn store_all(desk: &Desk, code: &mut Code, stale: &mut [(u16, u8)]) {
    let limb = |at: u16, index: usize| &desk.limbs[desk.words[at as usize & 0xfff][index & 3] as usize];
    let mut zeroed = false;
    for (at, mask) in stale.iter_mut() {
        if *mask & SHORT != 0 {
            let (low, next) = (limb(*at, 0), limb(*at, 1));
            let whole = *mask & 3 == 3 && next.known() && next.value == 0;
            store_top(code, Home(*at * 4).at(), if whole { Some(low) } else { None }, &mut zeroed);
            *mask &= if whole { 0 } else { 3 };
        }
    }
    for (at, mask) in stale.iter() {
        for index in Bits((*mask & 15) as u64) {
            store_limb(code, Home(*at * 4 + index as u16).spot(), limb(*at, index));
        }
    }
}

fn untangle(desk: &mut Desk, code: &mut Code, stale: &[(u16, u8)], from: usize, to: usize) {
    let Desk { limbs, words, marks, dirty, ready, .. } = desk;
    let limb = |index: usize| &limbs[words[(index >> 2) & 0xfff][index & 3] as usize];
    dirty.clear();
    ready.clear();
    for (at, mask) in stale.iter() {
        for index in Bits((*mask & 15) as u64) {
            let place = *at as usize * 4 + index;
            dirty.push(place as u16);
            marks[place % PLACES] |= PENDING;
            if let Some(source) = limb(place).source(from, to) {
                marks[source % PLACES] += 1;
            }
        }
    }
    let mut zeroed = false;
    for (at, mask) in stale.iter() {
        let first = *at as usize * 4;
        if *mask & SHORT == 0 || (0..4).any(|index| marks[(first + index) % PLACES] & !PENDING != 0) {
            continue;
        }
        let (low, next) = (limb(first), limb(first + 1));
        let whole = *mask & 3 == 3 && next.known() && next.value == 0;
        store_top(code, Home(first as u16).at(), if whole { Some(low) } else { None }, &mut zeroed);
        marks[(first + 2) % PLACES] = 0;
        marks[(first + 3) % PLACES] = 0;
        if whole {
            marks[first % PLACES] = 0;
            marks[(first + 1) % PLACES] = 0;
            if let Some(source) = low.source(from, to) {
                marks[source % PLACES] -= 1;
            }
        }
    }
    let mut left: usize = 0;
    for index in dirty.iter().rev() {
        let mark = marks[*index as usize % PLACES];
        left += (mark >> 15) as usize;
        if mark == PENDING {
            ready.push(*index);
        }
    }
    let mut hint: usize = 0;
    let mut parked = usize::MAX;
    while left > 0 {
        let place = match ready.pop() {
            Some(place) => place as usize,
            None => {
                while marks[dirty[hint] as usize % PLACES] <= PENDING {
                    hint += 1;
                }
                parked = dirty[hint] as usize;
                code.load_spot(RDX, Home(parked as u16).spot());
                marks[parked % PLACES] = PENDING;
                parked
            }
        };
        let at = Home(place as u16).spot();
        left -= 1;
        marks[place % PLACES] &= !PENDING;
        let held = limb(place);
        match held.source(from, to) {
            Some(source) if source == parked => code.store_spot(at, RDX),
            Some(source) => {
                store_limb(code, at, held);
                marks[source % PLACES] -= 1;
                if marks[source % PLACES] == PENDING {
                    ready.push(source as u16);
                }
            }
            None => store_limb(code, at, held),
        }
    }
}

fn store_top(code: &mut Code, at: At, low: Option<&Limb>, zeroed: &mut bool) {
    let from = match low {
        Some(limb) if limb.seated() => {
            code.wide_from(0, limb.reg);
            0
        }
        Some(limb) if !limb.known() => {
            code.wide_from_at(0, limb.home.at());
            0
        }
        Some(limb) if limb.value != 0 => {
            code.set(R15, limb.value);
            code.wide_from(0, R15);
            0
        }
        _ => 1,
    };
    if from == 1 && !*zeroed {
        code.wide_zero(1);
        *zeroed = true;
    }
    match low {
        Some(_) => code.store_wide(at, from),
        None => code.store_half(at.plus(16), 1),
    }
}

#[inline(always)]
fn load_limb(code: &mut Code, to: u8, limb: &Limb) {
    if limb.seated() {
        code.mov(to, limb.reg);
    } else if limb.known() {
        code.set(to, limb.value);
    } else {
        code.load_spot(to, limb.home.spot());
    }
}

#[inline(always)]
fn store_limb(code: &mut Code, at: Spot, limb: &Limb) {
    if limb.seated() {
        code.store_spot(at, limb.reg);
    } else if limb.known() && small(limb.value) {
        code.set_spot(at, limb.value as i32);
    } else {
        load_limb(code, R15, limb);
        code.store_spot(at, R15);
    }
}

fn load_into(code: &mut Code, to: u8, source: Place) {
    match source {
        Place::Reg(reg) => code.mov(to, reg),
        Place::Set(value) => code.set(to, value),
        Place::At(at) => code.load(to, at),
    }
}

fn move_to(code: &mut Code, target: Place, source: Place) {
    match target {
        Place::Reg(to) => load_into(code, to, source),
        Place::At(at) => match source {
            Place::Reg(reg) => code.store(at, reg),
            Place::Set(value) if small(value) => code.store_set(at, value as i32),
            _ => {
                load_into(code, R15, source);
                code.store(at, R15);
            }
        },
        Place::Set(_) => {}
    }
}
