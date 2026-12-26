const ARITY: usize = 4;
const SIDE: usize = 33;
pub const REACH: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slot {
    pub key: u128,
    pub seq: u64,
    pub who: u32,
}

pub fn before(left: &Slot, right: &Slot) -> bool {
    left.key > right.key || (left.key == right.key && left.seq < right.seq)
}

fn bits(value: u32) -> usize {
    (32 - value.leading_zeros()) as usize
}

fn least(bits: usize) -> u32 {
    if bits == 0 { 0 } else { 1 << (bits - 1) }
}

fn most(bits: usize) -> u32 {
    if bits >= 32 { u32::MAX } else { (1 << bits) - 1 }
}

pub fn bin_of(gas: u32, size: u32) -> u16 {
    (bits(gas) * SIDE + bits(size)) as u16
}

#[derive(Default)]
struct Rank {
    slots: Vec<Slot>,
    failed: Option<(u32, u32)>,
}

impl Rank {
    fn add(&mut self, places: &mut [u32], slot: Slot) {
        self.failed = None;
        self.slots.push(slot);
        let at = self.slots.len() - 1;
        places[slot.who as usize] = at as u32 + 1;
        self.rise(places, at);
    }

    fn change(&mut self, places: &mut [u32], at: usize, slot: Slot) {
        let old = self.slots[at];
        self.failed = None;
        self.slots[at] = slot;
        if before(&slot, &old) {
            self.rise(places, at);
        } else {
            self.sink(places, at);
        }
    }

    fn leave(&mut self, places: &mut [u32], at: usize) {
        let gone = self.slots[at];
        self.failed = None;
        places[gone.who as usize] = 0;
        let last = self.slots.len() - 1;
        let moved = self.slots[last];
        let _ = self.slots.pop();
        if at != last {
            self.slots[at] = moved;
            places[moved.who as usize] = at as u32 + 1;
            if before(&moved, &gone) {
                self.rise(places, at);
            } else {
                self.sink(places, at);
            }
        }
    }

    fn rise(&mut self, places: &mut [u32], start: usize) {
        let mut at = start;
        let slot = self.slots[at];
        while at > 0 {
            let parent = (at - 1) / ARITY;
            let above = self.slots[parent];
            if !before(&slot, &above) {
                break;
            }
            self.slots[at] = above;
            places[above.who as usize] = at as u32 + 1;
            at = parent;
        }
        self.slots[at] = slot;
        places[slot.who as usize] = at as u32 + 1;
    }

    fn sink(&mut self, places: &mut [u32], start: usize) {
        let mut at = start;
        let count = self.slots.len();
        let slot = self.slots[at];
        loop {
            let first = at * ARITY + 1;
            if first >= count {
                break;
            }
            let end = if first + ARITY < count { first + ARITY } else { count };
            let mut best = first;
            let mut child = first + 1;
            while child < end {
                if before(&self.slots[child], &self.slots[best]) {
                    best = child;
                }
                child += 1;
            }
            let below = self.slots[best];
            if !before(&below, &slot) {
                break;
            }
            self.slots[at] = below;
            places[below.who as usize] = at as u32 + 1;
            at = best;
        }
        self.slots[at] = slot;
        places[slot.who as usize] = at as u32 + 1;
    }

    fn reach<F: Fn(u32) -> bool>(&self, fits: &F) -> Option<Slot> {
        let count = self.slots.len();
        let mut open = [0usize; 3 * REACH + 1];
        let mut held = 0;
        let mut at = 0;
        let mut seen = 0;
        loop {
            let slot = self.slots[at];
            if fits(slot.who) {
                return Some(slot);
            }
            seen += 1;
            if seen == REACH {
                return None;
            }
            let first = at * ARITY + 1;
            let end = if first + ARITY < count { first + ARITY } else { count };
            let mut child = first;
            while child < end {
                let mut spot = held;
                while spot > 0 && before(&self.slots[open[spot - 1]], &self.slots[child]) {
                    open[spot] = open[spot - 1];
                    spot -= 1;
                }
                open[spot] = child;
                held += 1;
                child += 1;
            }
            if held == 0 {
                return None;
            }
            held -= 1;
            at = open[held];
        }
    }

    fn ordered(&self) -> bool {
        let mut at = 1;
        while at < self.slots.len() {
            if before(&self.slots[at], &self.slots[(at - 1) / ARITY]) {
                return false;
            }
            at += 1;
        }
        true
    }
}

#[derive(Default)]
pub struct Heap {
    rank: Rank,
    places: Vec<u32>,
}

impl Heap {
    pub fn new() -> Heap {
        Heap { rank: Rank::default(), places: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.rank.slots.len()
    }

    pub fn top(&self) -> Option<Slot> {
        self.rank.slots.first().copied()
    }

    pub fn find(&self, who: u32) -> Option<Slot> {
        let index = who as usize;
        if index < self.places.len() && self.places[index] != 0 {
            Some(self.rank.slots[self.places[index] as usize - 1])
        } else {
            None
        }
    }

    pub fn set(&mut self, who: u32, key: u128, seq: u64) {
        let index = who as usize;
        while self.places.len() <= index {
            self.places.push(0);
        }
        let slot = Slot { key, seq, who };
        if self.places[index] == 0 {
            self.rank.add(&mut self.places, slot);
        } else {
            let at = self.places[index] as usize - 1;
            self.rank.change(&mut self.places, at, slot);
        }
    }

    pub fn remove(&mut self, who: u32) -> bool {
        let index = who as usize;
        if index >= self.places.len() || self.places[index] == 0 {
            return false;
        }
        let at = self.places[index] as usize - 1;
        self.rank.leave(&mut self.places, at);
        true
    }

    pub fn sound(&self) -> bool {
        let mut held = 0;
        let mut who = 0;
        while who < self.places.len() {
            let place = self.places[who] as usize;
            if place != 0 {
                if place > self.rank.slots.len() || self.rank.slots[place - 1].who as usize != who {
                    return false;
                }
                held += 1;
            }
            who += 1;
        }
        self.rank.ordered() && held == self.rank.slots.len()
    }
}

pub struct Bins {
    ranks: Vec<Rank>,
    places: Vec<u32>,
    homes: Vec<u16>,
    order: Vec<u16>,
    count: usize,
}

impl Default for Bins {
    fn default() -> Bins {
        Bins::new()
    }
}

impl Bins {
    pub fn new() -> Bins {
        let mut ranks = Vec::with_capacity(SIDE * SIDE);
        while ranks.len() < SIDE * SIDE {
            ranks.push(Rank::default());
        }
        Bins { ranks, places: Vec::new(), homes: Vec::new(), order: Vec::new(), count: 0 }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn top(&self) -> Option<Slot> {
        self.order.first().map(|bin| self.ranks[*bin as usize].slots[0])
    }

    pub fn find(&self, who: u32) -> Option<Slot> {
        let index = who as usize;
        if index < self.places.len() && self.places[index] != 0 {
            Some(self.ranks[self.homes[index] as usize].slots[self.places[index] as usize - 1])
        } else {
            None
        }
    }

    pub fn home(&self, who: u32) -> Option<u16> {
        let index = who as usize;
        if index < self.places.len() && self.places[index] != 0 { Some(self.homes[index]) } else { None }
    }

    pub fn put(&mut self, who: u32, key: u128, seq: u64, gas: u32, size: u32) {
        let index = who as usize;
        while self.places.len() <= index {
            self.places.push(0);
            self.homes.push(0);
        }
        let slot = Slot { key, seq, who };
        let bin = bin_of(gas, size);
        if self.places[index] != 0 {
            if self.homes[index] == bin {
                let at = self.places[index] as usize - 1;
                let rank = &mut self.ranks[bin as usize];
                let top = rank.slots[0];
                rank.change(&mut self.places, at, slot);
                if rank.slots[0] != top {
                    self.settle(bin);
                }
                return;
            }
            let _ = self.remove(who);
        }
        let rank = &mut self.ranks[bin as usize];
        rank.add(&mut self.places, slot);
        let leads = rank.slots[0] == slot;
        self.homes[index] = bin;
        self.count += 1;
        if leads {
            self.settle(bin);
        }
    }

    pub fn remove(&mut self, who: u32) -> bool {
        let index = who as usize;
        if index >= self.places.len() || self.places[index] == 0 {
            return false;
        }
        let bin = self.homes[index];
        let at = self.places[index] as usize - 1;
        self.ranks[bin as usize].leave(&mut self.places, at);
        self.count -= 1;
        if at == 0 {
            self.settle(bin);
        }
        true
    }

    pub fn top_fit<F: Fn(u32) -> bool>(&mut self, gas: u32, size: u32, fits: F) -> Option<Slot> {
        let mut best: Option<Slot> = None;
        let mut turn = 0;
        while turn < self.order.len() {
            let bin = self.order[turn] as usize;
            turn += 1;
            let rank = &mut self.ranks[bin];
            let top = rank.slots[0];
            if let Some(found) = best {
                if !before(&top, &found) {
                    break;
                }
            }
            let gas_bits = bin / SIDE;
            let size_bits = bin % SIDE;
            if least(gas_bits) > gas || least(size_bits) > size {
                continue;
            }
            if most(gas_bits) <= gas && most(size_bits) <= size {
                return Some(top);
            }
            if rank.failed.is_some_and(|(wide, long)| gas <= wide && size <= long) {
                continue;
            }
            match rank.reach(&fits) {
                Some(found) => {
                    if best.is_none_or(|held| before(&found, &held)) {
                        best = Some(found);
                    }
                }
                None => rank.failed = Some((gas, size)),
            }
        }
        best
    }

    fn settle(&mut self, bin: u16) {
        let mut at = 0;
        while at < self.order.len() && self.order[at] != bin {
            at += 1;
        }
        if at < self.order.len() {
            let _ = self.order.remove(at);
        }
        let rank = &self.ranks[bin as usize];
        if rank.slots.is_empty() {
            return;
        }
        let top = rank.slots[0];
        let mut low = 0;
        let mut high = self.order.len();
        while low < high {
            let middle = (low + high) / 2;
            if before(&self.ranks[self.order[middle] as usize].slots[0], &top) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        self.order.insert(low, bin);
    }

    pub fn sound(&self) -> bool {
        let mut held = 0;
        let mut who = 0;
        while who < self.places.len() {
            let place = self.places[who] as usize;
            if place != 0 {
                let rank = &self.ranks[self.homes[who] as usize];
                if place > rank.slots.len() || rank.slots[place - 1].who as usize != who {
                    return false;
                }
                held += 1;
            }
            who += 1;
        }
        let mut inside = 0;
        let mut full = 0;
        let mut bin = 0;
        while bin < self.ranks.len() {
            let rank = &self.ranks[bin];
            if !rank.ordered() {
                return false;
            }
            inside += rank.slots.len();
            if !rank.slots.is_empty() {
                full += 1;
                if self.order.iter().filter(|listed| **listed as usize == bin).count() != 1 {
                    return false;
                }
            }
            bin += 1;
        }
        let mut turn = 1;
        while turn < self.order.len() {
            if before(&self.ranks[self.order[turn] as usize].slots[0], &self.ranks[self.order[turn - 1] as usize].slots[0]) {
                return false;
            }
            turn += 1;
        }
        full == self.order.len() && held == inside && inside == self.count
    }
}
