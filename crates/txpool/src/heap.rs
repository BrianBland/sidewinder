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
    if bits == 0 { 0 } else { 1u32.wrapping_shl((bits - 1) as u32) }
}

fn most(bits: usize) -> u32 {
    if bits >= 32 { u32::MAX } else { (1u32 << bits).wrapping_sub(1) }
}

pub fn bin_of(gas: u32, size: u32) -> u16 {
    bits(gas).wrapping_mul(SIDE).wrapping_add(bits(size)) as u16
}

#[derive(Default)]
struct Rank {
    slots: Vec<Slot>,
    failed: Option<(u32, u32)>,
}

fn note(places: &mut [u32], who: u32, at: usize) {
    if let Some(place) = places.get_mut(who as usize) {
        *place = (at as u32).wrapping_add(1);
    }
}

fn place_of(places: &[u32], who: u32) -> Option<usize> {
    match places.get(who as usize) {
        Some(place) => (*place as usize).checked_sub(1),
        None => None,
    }
}

impl Rank {
    fn top(&self) -> Option<Slot> {
        self.slots.first().copied()
    }

    fn add(&mut self, places: &mut [u32], slot: Slot) {
        self.failed = None;
        let at = self.slots.len();
        self.slots.push(slot);
        note(places, slot.who, at);
        self.rise(places, at);
    }

    fn change(&mut self, places: &mut [u32], at: usize, slot: Slot) {
        self.failed = None;
        let Some(held) = self.slots.get_mut(at) else { return };
        let old = *held;
        *held = slot;
        if before(&slot, &old) {
            self.rise(places, at);
        } else {
            self.sink(places, at);
        }
    }

    fn leave(&mut self, places: &mut [u32], at: usize) {
        let Some(gone) = self.slots.get(at).copied() else { return };
        self.failed = None;
        if let Some(place) = places.get_mut(gone.who as usize) {
            *place = 0;
        }
        let Some(moved) = self.slots.pop() else { return };
        if let Some(held) = self.slots.get_mut(at) {
            *held = moved;
            note(places, moved.who, at);
            if before(&moved, &gone) {
                self.rise(places, at);
            } else {
                self.sink(places, at);
            }
        }
    }

    fn rise(&mut self, places: &mut [u32], start: usize) {
        let mut at = start;
        let Some(slot) = self.slots.get(at).copied() else { return };
        while at > 0 {
            let parent = (at - 1) / ARITY;
            let Some(above) = self.slots.get(parent).copied() else { break };
            if !before(&slot, &above) {
                break;
            }
            if let Some(held) = self.slots.get_mut(at) {
                *held = above;
            }
            note(places, above.who, at);
            at = parent;
        }
        if let Some(held) = self.slots.get_mut(at) {
            *held = slot;
        }
        note(places, slot.who, at);
    }

    fn sink(&mut self, places: &mut [u32], start: usize) {
        let mut at = start;
        let count = self.slots.len();
        let Some(slot) = self.slots.get(at).copied() else { return };
        loop {
            let first = at.wrapping_mul(ARITY).wrapping_add(1);
            if first >= count {
                break;
            }
            let end = if first.wrapping_add(ARITY) < count { first.wrapping_add(ARITY) } else { count };
            let Some(children) = self.slots.get(first..end) else { break };
            let Some((head, others)) = children.split_first() else { break };
            let mut least = head;
            let mut best = first;
            let mut child = first;
            for next in others {
                child = child.wrapping_add(1);
                if before(next, least) {
                    best = child;
                    least = next;
                }
            }
            let below = *least;
            if !before(&below, &slot) {
                break;
            }
            if let Some(held) = self.slots.get_mut(at) {
                *held = below;
            }
            note(places, below.who, at);
            at = best;
        }
        if let Some(held) = self.slots.get_mut(at) {
            *held = slot;
        }
        note(places, slot.who, at);
    }

    fn reach<F: Fn(u32) -> bool>(&self, fits: &F) -> Option<Slot> {
        let count = self.slots.len();
        let mut open = [0usize; 3 * REACH + 1];
        let mut held: usize = 0;
        let mut at: usize = 0;
        let mut seen: usize = 0;
        loop {
            let slot = *self.slots.get(at)?;
            if fits(slot.who) {
                return Some(slot);
            }
            seen = seen.wrapping_add(1);
            if seen >= REACH {
                return None;
            }
            let first = at.wrapping_mul(ARITY).wrapping_add(1);
            let end = if first.wrapping_add(ARITY) < count { first.wrapping_add(ARITY) } else { count };
            let mut child = first;
            while child < end {
                let entering = self.slots.get(child)?;
                let mut spot = held;
                while spot > 0 {
                    let above = *open.get(spot - 1)?;
                    if !before(self.slots.get(above)?, entering) {
                        break;
                    }
                    *open.get_mut(spot)? = above;
                    spot -= 1;
                }
                *open.get_mut(spot)? = child;
                held = held.wrapping_add(1);
                child += 1;
            }
            if held == 0 {
                return None;
            }
            held -= 1;
            at = *open.get(held)?;
        }
    }

    fn ordered(&self) -> bool {
        let mut at: usize = 1;
        while let Some(slot) = self.slots.get(at) {
            let Some(above) = self.slots.get(at.saturating_sub(1) / ARITY) else { return false };
            if before(slot, above) {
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
        self.rank.slots.get(place_of(self.places.as_slice(), who)?).copied()
    }

    pub fn set(&mut self, who: u32, key: u128, seq: u64) {
        let index = who as usize;
        while self.places.len() <= index {
            self.places.push(0);
        }
        let slot = Slot { key, seq, who };
        match place_of(self.places.as_slice(), who) {
            Some(at) => self.rank.change(&mut self.places, at, slot),
            None => self.rank.add(&mut self.places, slot),
        }
    }

    pub fn remove(&mut self, who: u32) -> bool {
        match place_of(self.places.as_slice(), who) {
            Some(at) => {
                self.rank.leave(&mut self.places, at);
                true
            }
            None => false,
        }
    }

    pub fn sound(&self) -> bool {
        let mut held: usize = 0;
        for (who, place) in self.places.iter().enumerate() {
            if let Some(at) = (*place as usize).checked_sub(1) {
                let Some(slot) = self.rank.slots.get(at) else { return false };
                if slot.who as usize != who {
                    return false;
                }
                held = held.wrapping_add(1);
            }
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
        self.ranks.get(*self.order.first()? as usize)?.top()
    }

    pub fn find(&self, who: u32) -> Option<Slot> {
        let at = place_of(self.places.as_slice(), who)?;
        let home = *self.homes.get(who as usize)?;
        self.ranks.get(home as usize)?.slots.get(at).copied()
    }

    pub fn home(&self, who: u32) -> Option<u16> {
        let _ = place_of(self.places.as_slice(), who)?;
        self.homes.get(who as usize).copied()
    }

    pub fn put(&mut self, who: u32, key: u128, seq: u64, gas: u32, size: u32) {
        let index = who as usize;
        while self.places.len() <= index {
            self.places.push(0);
            self.homes.push(0);
        }
        let slot = Slot { key, seq, who };
        let bin = bin_of(gas, size);
        if let Some(at) = place_of(self.places.as_slice(), who) {
            if self.homes.get(index).copied() == Some(bin) {
                let Some(rank) = self.ranks.get_mut(bin as usize) else { return };
                let top = rank.top();
                rank.change(&mut self.places, at, slot);
                if rank.top() != top {
                    self.settle(bin);
                }
                return;
            }
            let _ = self.remove(who);
        }
        let Some(rank) = self.ranks.get_mut(bin as usize) else { return };
        rank.add(&mut self.places, slot);
        let leads = rank.top() == Some(slot);
        if let Some(home) = self.homes.get_mut(index) {
            *home = bin;
        }
        self.count = self.count.wrapping_add(1);
        if leads {
            self.settle(bin);
        }
    }

    pub fn remove(&mut self, who: u32) -> bool {
        let Some(at) = place_of(self.places.as_slice(), who) else { return false };
        let Some(bin) = self.homes.get(who as usize).copied() else { return false };
        let Some(rank) = self.ranks.get_mut(bin as usize) else { return false };
        rank.leave(&mut self.places, at);
        self.count = self.count.saturating_sub(1);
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
            let Some(rank) = self.ranks.get_mut(bin) else { continue };
            let Some(top) = rank.top() else { continue };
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

    fn top_of(&self, bin: u16) -> Option<&Slot> {
        self.ranks.get(bin as usize)?.slots.first()
    }

    fn settle(&mut self, bin: u16) {
        let mut at = 0;
        while at < self.order.len() && self.order[at] != bin {
            at += 1;
        }
        if at < self.order.len() {
            let _ = self.order.remove(at);
        }
        let Some(top) = self.top_of(bin).copied() else { return };
        let mut low = 0;
        let mut high = self.order.len();
        while low < high {
            let middle = low.wrapping_add(high) / 2;
            let ahead = match self.order.get(middle) {
                Some(listed) => self.top_of(*listed).is_some_and(|held| before(held, &top)),
                None => false,
            };
            if ahead {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        self.order.insert(low.min(self.order.len()), bin);
    }

    pub fn sound(&self) -> bool {
        let mut held: usize = 0;
        for (who, place) in self.places.iter().enumerate() {
            if let Some(at) = (*place as usize).checked_sub(1) {
                let Some(home) = self.homes.get(who) else { return false };
                let Some(rank) = self.ranks.get(*home as usize) else { return false };
                let Some(slot) = rank.slots.get(at) else { return false };
                if slot.who as usize != who {
                    return false;
                }
                held = held.wrapping_add(1);
            }
        }
        let mut inside: usize = 0;
        let mut full: usize = 0;
        for (bin, rank) in self.ranks.iter().enumerate() {
            if !rank.ordered() {
                return false;
            }
            inside = inside.wrapping_add(rank.slots.len());
            if !rank.slots.is_empty() {
                full = full.wrapping_add(1);
                let mut listed: usize = 0;
                for other in self.order.iter() {
                    if *other as usize == bin {
                        listed = listed.wrapping_add(1);
                    }
                }
                if listed != 1 {
                    return false;
                }
            }
        }
        let mut last: Option<Slot> = None;
        for bin in self.order.iter() {
            let Some(top) = self.top_of(*bin).copied() else { return false };
            if last.is_some_and(|earlier| before(&top, &earlier)) {
                return false;
            }
            last = Some(top);
        }
        full == self.order.len() && held == inside && inside == self.count
    }
}
