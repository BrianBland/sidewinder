use crate::asm::{small, At, Code, CMP, OR, R10, R11, R15, R8, R9, RAX, RBP, RBX, RCX, RDI, RDX, RSI};
use crate::frame::{ARGUMENTS, SPILLS, SPILL_COUNT};

pub const NONE: u8 = 255;
pub const ZERO: u32 = 0;
pub const POOL: [u8; 8] = [RAX, RCX, RSI, RDI, R8, R9, R10, R11];
pub const BIAS: i32 = 1100;
pub const REACH: i32 = 1000;

pub type Word = [u32; 4];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Home {
    None,
    Slot(i32, u8),
    Spill(u16),
    Argument(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Set(u64),
    Held,
    Flag(u8),
}

#[derive(Clone, Copy, Debug)]
pub struct Limb {
    pub kind: Kind,
    pub reg: u8,
    pub home: Home,
    pub bits: u32,
    pub refs: u32,
    pub used: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Set(u64),
    Reg(u8),
    At(At),
}

#[derive(Default)]
struct Moves {
    readers: Vec<u16>,
    places: Vec<Option<Place>>,
    dirty: Vec<usize>,
    ready: Vec<usize>,
}

#[derive(Default)]
pub struct Scratch {
    limbs: Vec<Limb>,
    words: Vec<Word>,
    moves: Moves,
    pub hot: Code,
    pub cold: Code,
}

pub struct Pool {
    pub limbs: Vec<Limb>,
    pub owner: [u32; 16],
    pub pins: u16,
    pub words: Vec<Word>,
    pub floor: i32,
    pub height: i32,
    pub flag: u32,
    pub spare: Vec<u16>,
    pub spilled: u16,
    pub clock: u32,
    pub overflow: bool,
    pub products: Vec<(Word, Word, Word)>,
    pub code: Code,
    moves: Moves,
}

pub fn home_at(home: Home) -> At {
    match home {
        Home::Slot(position, limb) => At::Base { base: RBP, disp: position * 32 + (limb as i32) * 8 },
        Home::Spill(cell) => At::Base { base: RBX, disp: SPILLS + (cell as i32) * 8 },
        Home::Argument(cell) => At::Base { base: RBX, disp: ARGUMENTS + (cell as i32) * 8 },
        Home::None => At::Base { base: RBX, disp: 0 },
    }
}

fn store_short(code: &mut Code, at: At, word: [Option<Place>; 4], zeroed: &mut bool) -> [bool; 4] {
    let zero = |limb: usize| word[limb] == Some(Place::Set(0));
    if !zero(2) || !zero(3) {
        return [false; 4];
    }
    let mut from = 0;
    if zero(1) && word[0].is_some() {
        match word[0] {
            Some(Place::Reg(reg)) => code.wide_from(0, reg),
            Some(Place::At(held)) => code.wide_from_at(0, held),
            Some(Place::Set(value)) if value != 0 => {
                code.set(R15, value);
                code.wide_from(0, R15);
            }
            _ => from = 1,
        }
    } else {
        from = 1;
    }
    if from == 1 && !*zeroed {
        code.wide_zero(1);
        *zeroed = true;
    }
    if zero(1) && word[0].is_some() {
        code.store_wide(at, from);
        return [true; 4];
    }
    code.store_half(at.plus(16), 1);
    [false, false, true, true]
}

pub fn width(value: u64) -> u32 {
    64 - value.leading_zeros()
}

impl Pool {
    pub fn new(scratch: &mut Scratch) -> Pool {
        let mut limbs = core::mem::take(&mut scratch.limbs);
        limbs.clear();
        limbs.push(Limb { kind: Kind::Set(0), reg: NONE, home: Home::None, bits: 0, refs: 1 << 30, used: 0 });
        let mut words = core::mem::take(&mut scratch.words);
        words.resize((2 * BIAS) as usize, [ZERO; 4]);
        Pool {
            limbs,
            owner: [ZERO; 16],
            pins: 0,
            words,
            floor: 0,
            height: 0,
            flag: ZERO,
            spare: Vec::new(),
            spilled: 0,
            clock: 0,
            overflow: false,
            products: Vec::new(),
            code: scratch.hot.reuse(),
            moves: core::mem::take(&mut scratch.moves),
        }
    }

    pub fn retire(self, scratch: &mut Scratch) {
        scratch.limbs = self.limbs;
        scratch.words = self.words;
        scratch.moves = self.moves;
        scratch.hot = self.code;
    }

    pub fn limb(&self, id: u32) -> Limb {
        self.limbs[id as usize]
    }

    fn add(&mut self, limb: Limb) -> u32 {
        let id = self.limbs.len() as u32;
        self.limbs.push(limb);
        id
    }

    pub fn constant(&mut self, value: u64) -> u32 {
        if value == 0 {
            return self.share(ZERO);
        }
        self.add(Limb { kind: Kind::Set(value), reg: NONE, home: Home::None, bits: width(value), refs: 1, used: 0 })
    }

    pub fn share(&mut self, id: u32) -> u32 {
        self.limbs[id as usize].refs += 1;
        id
    }

    pub fn share_word(&mut self, word: Word) -> Word {
        for id in word {
            let _ = self.share(id);
        }
        word
    }

    pub fn value(&self, id: u32) -> Option<u64> {
        match self.limbs[id as usize].kind {
            Kind::Set(value) => Some(value),
            _ => None,
        }
    }

    pub fn is_zero(&self, id: u32) -> bool {
        self.value(id) == Some(0)
    }

    pub fn bits(&self, id: u32) -> u32 {
        self.limbs[id as usize].bits
    }

    pub fn word_value(&self, word: Word) -> Option<[u64; 4]> {
        let mut out = [0u64; 4];
        let mut index: usize = 0;
        while index < 4 {
            match self.value(word[index]) {
                Some(value) => out[index] = value,
                None => return None,
            }
            index += 1;
        }
        Some(out)
    }

    pub fn same(&self, left: Word, right: Word) -> bool {
        let mut index: usize = 0;
        while index < 4 {
            let known = self.value(left[index]).is_some() && self.value(left[index]) == self.value(right[index]);
            if left[index] != right[index] && !known {
                return false;
            }
            index += 1;
        }
        true
    }

    fn alive(&self, word: Word) -> bool {
        word.iter().all(|id| self.limb(*id).refs != 0 || self.value(*id).is_some())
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

    pub fn drop_limb(&mut self, id: u32) {
        let limb = &mut self.limbs[id as usize];
        limb.refs -= 1;
        if limb.refs != 0 {
            return;
        }
        let reg = limb.reg;
        let home = limb.home;
        limb.reg = NONE;
        limb.home = Home::None;
        if reg != NONE {
            self.owner[reg as usize] = ZERO;
        }
        if let Home::Spill(cell) = home {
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

    pub fn save(&mut self, id: u32) {
        let limb = self.limb(id);
        if limb.home == Home::None && limb.reg != NONE {
            let home = Home::Spill(self.cell());
            self.code.store(home_at(home), limb.reg);
            self.limbs[id as usize].home = home;
        }
    }

    pub fn hand_over(&mut self, count: usize) {
        let mut position: usize = 0;
        let mut zeroed = false;
        let mut done = [false; 4];
        while position < count * 4 {
            let word = self.peek((position / 4) as i32 + 1);
            let id = word[position % 4];
            let at = home_at(Home::Argument(position as u8));
            if position % 4 == 0 {
                let places = word.map(|id| Some(self.place(id)));
                done = store_short(&mut self.code, at, places, &mut zeroed);
            }
            if done[position % 4] {
                position += 1;
                continue;
            }
            match self.place(id) {
                Place::Reg(reg) => self.code.store(at, reg),
                Place::Set(value) if small(value) => self.code.store_set(at, value as i32),
                _ => {
                    self.fetch(R15, id);
                    self.code.store(at, R15);
                }
            }
            position += 1;
        }
        position = 0;
        while position < count * 4 {
            let word = self.peek((position / 4) as i32 + 1);
            let id = word[position % 4];
            let limb = self.limb(id);
            if limb.kind == Kind::Held && limb.home == Home::None && limb.reg != NONE {
                let mut readers: u32 = 0;
                let mut other: usize = 0;
                while other < count * 4 {
                    let word = self.peek((other / 4) as i32 + 1);
                    readers += (word[other % 4] == id) as u32;
                    other += 1;
                }
                if readers == limb.refs {
                    self.limbs[id as usize].home = Home::Argument(position as u8);
                }
            }
            position += 1;
        }
        for reg in POOL {
            self.evict(reg);
        }
    }

    pub fn evict(&mut self, reg: u8) {
        let id = self.owner[reg as usize];
        if id != ZERO {
            self.save(id);
            self.limbs[id as usize].reg = NONE;
            self.owner[reg as usize] = ZERO;
        }
    }

    pub fn pin(&mut self, reg: u8) {
        self.pins |= 1 << (reg as u32);
    }

    pub fn release(&mut self) {
        self.pins = 0;
    }

    pub fn grab(&mut self) -> u8 {
        let mut best = NONE;
        let mut oldest = u32::MAX;
        for reg in POOL {
            if (self.pins >> (reg as u32)) & 1 != 0 {
                continue;
            }
            let id = self.owner[reg as usize];
            if id == ZERO {
                best = reg;
                break;
            }
            let limb = self.limb(id);
            let age = if limb.home != Home::None { limb.used / 2 } else { limb.used };
            if best == NONE || age < oldest {
                best = reg;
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

    pub fn touch(&mut self, id: u32) {
        self.clock += 1;
        self.limbs[id as usize].used = self.clock;
    }

    pub fn bind(&mut self, reg: u8, bits: u32) -> u32 {
        self.clock += 1;
        let id = self.add(Limb { kind: Kind::Held, reg, home: Home::None, bits, refs: 1, used: self.clock });
        self.owner[reg as usize] = id;
        id
    }

    pub fn place(&self, id: u32) -> Place {
        let limb = &self.limbs[id as usize];
        match limb.kind {
            Kind::Set(value) => Place::Set(value),
            _ => {
                if limb.reg != NONE {
                    Place::Reg(limb.reg)
                } else {
                    Place::At(home_at(limb.home))
                }
            }
        }
    }

    pub fn fetch(&mut self, to: u8, id: u32) {
        let place = self.place(id);
        load_into(&mut self.code, to, place);
    }

    pub fn need(&mut self, id: u32) -> u8 {
        self.touch(id);
        let limb = self.limb(id);
        if limb.reg != NONE {
            self.pin(limb.reg);
            return limb.reg;
        }
        let reg = self.grab();
        self.fetch(reg, id);
        if let Kind::Held = limb.kind {
            self.limbs[id as usize].reg = reg;
            self.owner[reg as usize] = id;
        }
        reg
    }

    pub fn copy(&mut self, id: u32, last: bool) -> u8 {
        let limb = self.limb(id);
        if last && limb.refs == 1 && limb.reg != NONE {
            self.limbs[id as usize].reg = NONE;
            self.owner[limb.reg as usize] = ZERO;
            self.pin(limb.reg);
            return limb.reg;
        }
        let pins = self.pins;
        if limb.reg != NONE {
            self.pin(limb.reg);
        }
        let reg = self.grab();
        self.fetch(reg, id);
        self.pins = pins;
        self.pin(reg);
        reg
    }

    pub fn apply(&mut self, op: u8, to: u8, id: u32) {
        match self.place(id) {
            Place::Set(value) => {
                if small(value) {
                    self.code.alu_set(op, to, value as i32);
                } else {
                    self.code.set(RDX, value);
                    self.code.alu(op, to, RDX);
                }
            }
            Place::Reg(reg) => self.code.alu(op, to, reg),
            Place::At(at) => self.code.alu_at(op, to, at),
        }
    }

    pub fn any_set(&mut self, limbs: &[u32]) -> bool {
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

    pub fn compare(&mut self, left: u32, right: u32) {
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

    pub fn settle(&mut self) {
        let id = self.flag;
        if id == ZERO {
            return;
        }
        if let Kind::Flag(condition) = self.limb(id).kind {
            let pins = self.pins;
            let reg = self.grab();
            self.code.flag(condition, reg);
            self.pins = pins;
            let limb = &mut self.limbs[id as usize];
            limb.kind = Kind::Held;
            limb.reg = reg;
            self.owner[reg as usize] = id;
        }
        self.flag = ZERO;
    }

    pub fn raise(&mut self, condition: u8) -> Word {
        let id = self.add(Limb { kind: Kind::Flag(condition), reg: NONE, home: Home::None, bits: 1, refs: 1, used: 0 });
        self.flag = id;
        [id, self.zero(), self.zero(), self.zero()]
    }

    pub fn zero(&mut self) -> u32 {
        self.share(ZERO)
    }

    pub fn known_zero(&mut self, id: u32) {
        let limb = &mut self.limbs[id as usize];
        let reg = limb.reg;
        let home = limb.home;
        limb.kind = Kind::Set(0);
        limb.bits = 0;
        limb.reg = NONE;
        limb.home = Home::None;
        if reg != NONE {
            self.owner[reg as usize] = ZERO;
        }
        if let Home::Spill(cell) = home {
            self.spare.push(cell);
        }
    }

    fn at(position: i32) -> usize {
        (position + BIAS) as usize
    }

    pub fn reach(&mut self, depth: i32) {
        let bottom = self.height - depth;
        if bottom < -REACH {
            self.overflow = true;
            return;
        }
        while self.floor > bottom {
            self.floor -= 1;
            let position = self.floor;
            let mut word = [ZERO; 4];
            let mut index: usize = 0;
            while index < 4 {
                word[index] = self.add(Limb {
                    kind: Kind::Held,
                    reg: NONE,
                    home: Home::Slot(position, index as u8),
                    bits: 64,
                    refs: 1,
                    used: 0,
                });
                index += 1;
            }
            self.words[Pool::at(position)] = word;
        }
    }

    pub fn peek(&mut self, depth: i32) -> Word {
        self.reach(depth);
        if self.overflow {
            return [ZERO; 4];
        }
        self.words[Pool::at(self.height - depth)]
    }

    pub fn pop(&mut self) -> Word {
        let word = self.peek(1);
        self.height -= 1;
        word
    }

    pub fn push(&mut self, word: Word) {
        if self.height >= REACH {
            self.overflow = true;
            return;
        }
        self.words[Pool::at(self.height)] = word;
        self.height += 1;
    }

    pub fn exchange_out(&mut self, above: i32) -> Word {
        let word = self.peek(above + 1);
        let mut depth = above;
        while depth > 0 {
            let held = self.peek(depth);
            self.words[Pool::at(self.height - depth - 1)] = held;
            depth -= 1;
        }
        self.height -= 1;
        word
    }

    pub fn exchange(&mut self, depth: i32) {
        self.reach(depth + 1);
        if self.overflow {
            return;
        }
        let top = Pool::at(self.height - 1);
        let other = Pool::at(self.height - 1 - depth);
        let held = self.words[top];
        self.words[top] = self.words[other];
        self.words[other] = held;
    }

    pub fn write_back(&mut self, cold: Option<&mut Code>, keep: i32) {
        self.transfer(cold, self.floor.max(self.height - keep), &[]);
    }

    pub fn transfer(&mut self, cold: Option<&mut Code>, floor: i32, targets: &[Place]) {
        let count = ((self.height - floor).max(0) as usize) * 4;
        let base = floor * 32;
        let mut destinations = [usize::MAX; 16];
        for (index, target) in targets.iter().enumerate() {
            if let Place::Reg(reg) = target {
                destinations[*reg as usize] = index;
            }
        }
        let destination = |index: usize| -> Place {
            if !targets.is_empty() {
                targets[index]
            } else {
                Place::At(At::Base { base: RBP, disp: base + (index as i32) * 8 })
            }
        };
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
            let word = self.words[Pool::at(position)];
            let at_home = |limb: usize| self.limbs[word[limb] as usize].home == Home::Slot(position, limb as u8);
            if targets.is_empty() && at_home(0) && at_home(1) && at_home(2) && at_home(3) {
                index += 4;
                continue;
            }
            for (limb, id) in word.iter().enumerate() {
                let place = self.place(*id);
                let target = destination(index + limb);
                let settled = matches!(target, Place::Set(_)) || place == target || (at_home(limb) && target == Place::At(home_at(Home::Slot(position, limb as u8))));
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
        let code = match cold {
            Some(cold) => cold,
            None => &mut self.code,
        };
        let mut zeroed = false;
        let mut done_to: usize = if targets.is_empty() { 0 } else { count };
        for first in dirty.iter() {
            let index = first / 4 * 4;
            if index < done_to {
                continue;
            }
            done_to = index + 4;
            if readers[index..index + 4] == [0u16; 4] {
                let word = [places[index], places[index + 1], places[index + 2], places[index + 3]];
                let at = At::Base { base: RBP, disp: base + (index as i32) * 8 };
                let done = store_short(code, at, word, &mut zeroed);
                for limb in 0..4 {
                    if done[limb] {
                        if let Some(source) = word[limb].and_then(source_of) {
                            readers[source] -= 1;
                        }
                        places[index + limb] = None;
                    }
                }
            }
        }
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
