use crate::door::Checkpoint;
use crate::door::Hash;
use crate::door::Root;
use crate::amiss::Amiss;
use crate::votes::NONE;

pub const THREE: u8 = 1;
pub const FULL: u8 = 2;
pub const FINAL: u8 = 4;
pub const TIMELY: u8 = 8;
pub const PTC_TIMELY: u8 = 16;
pub const PTC_AGREED: u8 = 32;
pub const FULL_INVALID: u8 = 64;

pub const PENDING: u32 = 0;
pub const EMPTY: u32 = 1;
pub const FILLED: u32 = 2;

pub const GONE: u32 = u32::MAX - 1;
const DEAD: u32 = u32::MAX - 1;
const OWN: u32 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sight {
    pub now: u64,
    pub epoch: u64,
    pub epoch_start: u64,
    pub justified_epoch: u64,
    pub boost: u32,
    pub boost_gwei: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Tree {
    pub roots: Vec<Root>,
    pub parent: Vec<u32>,
    pub link: Vec<u32>,
    pub slot: Vec<u64>,
    pub proposer: Vec<u64>,
    pub flags: Vec<u8>,
    pub justified_epoch: Vec<u64>,
    pub unrealized_epoch: Vec<u64>,
    pub unrealized_root: Vec<Root>,
    pub target: Vec<u32>,
    pub peak: Vec<u64>,
    pub payload_hash: Vec<Hash>,
    pub parent_payload_hash: Vec<Hash>,
    pub direct: Vec<u64>,
    pub weight: Vec<u64>,
    pub best: Vec<u32>,
    below: Vec<[u64; 2]>,
    picks: Vec<Pick>,
    reached: Vec<u8>,
    reached_for: Option<[u64; 3]>,
    pub amiss: Amiss,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Pick {
    top: [u32; 2],
    weight: [u64; 2],
}

struct Rare<'a> {
    slots: &'a [u64],
    roots: &'a [Root],
}

fn reaches(slot: u64, unrealized: u64, justified: u64, key: &[u64; 3]) -> bool {
    let voting = if slot < key[0] { unrealized } else { justified };
    key[1] == 0 || voting == key[1] || voting.saturating_add(2) >= key[2]
}

fn viable_leaf(slot: u64, unrealized: u64, justified: u64, flags: u8, sight: &Sight) -> bool {
    reaches(slot, unrealized, justified, &[sight.epoch_start, sight.justified_epoch, sight.epoch]) && flags & FINAL != 0
}

fn best_under(amiss: &Amiss, best: &[u32], top: u32, own: u32, viable: bool) -> u32 {
    if top == NONE {
        if viable { own } else { NONE }
    } else if top == DEAD {
        NONE
    } else {
        amiss.read(best, top as usize, NONE)
    }
}

#[inline]
fn later(roots: &[Root], own: usize, rival: usize) -> bool {
    match (roots.get(own), roots.get(rival)) {
        (Some(own), Some(rival)) => own > rival,
        _ => false,
    }
}

#[inline]
fn of<T: Copy>(column: &[T], at: usize, otherwise: T) -> T {
    match column.get(at) {
        Some(found) => *found,
        None => otherwise,
    }
}

#[inline]
fn put<T: Copy>(column: &mut [T], at: usize, value: T) {
    if let Some(cell) = column.get_mut(at) {
        *cell = value;
    }
}

fn pack<T: Copy>(column: &mut Vec<T>, places: &[u32], kept: usize, width: usize) {
    let mut at = 0;
    while at < column.len() {
        if let (Some(to), Some(value)) = (places.get(at / width.max(1)), column.get(at)) {
            let value = *value;
            if *to != NONE {
                put(column, (*to as usize).wrapping_mul(width).wrapping_add(at % width.max(1)), value);
            }
        }
        at = at.wrapping_add(1);
    }
    column.truncate(kept.wrapping_mul(width));
}

pub struct Leaf {
    pub root: Root,
    pub parent: u32,
    pub side: u32,
    pub slot: u64,
    pub proposer: u64,
    pub flags: u8,
    pub justified_epoch: u64,
    pub unrealized: Checkpoint,
    pub target: u32,
    pub payload_hash: Hash,
    pub parent_payload_hash: Hash,
}

impl Tree {
    pub fn new() -> Tree {
        Tree {
            roots: Vec::new(),
            parent: Vec::new(),
            link: Vec::new(),
            slot: Vec::new(),
            proposer: Vec::new(),
            flags: Vec::new(),
            justified_epoch: Vec::new(),
            unrealized_epoch: Vec::new(),
            unrealized_root: Vec::new(),
            target: Vec::new(),
            peak: Vec::new(),
            payload_hash: Vec::new(),
            parent_payload_hash: Vec::new(),
            direct: Vec::new(),
            weight: Vec::new(),
            best: Vec::new(),
            below: Vec::new(),
            picks: Vec::new(),
            reached: Vec::new(),
            reached_for: None,
            amiss: Amiss::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.parent.len()
    }

    pub fn push(&mut self, leaf: &Leaf) -> u32 {
        let at = self.parent.len() as u32;
        let peak = match self.peak.last() {
            Some(peak) => (*peak).max(leaf.slot),
            None => leaf.slot,
        };
        self.roots.push(leaf.root);
        self.parent.push(leaf.parent);
        self.link.push(if leaf.parent == NONE { NONE } else { leaf.parent.wrapping_mul(2).wrapping_add(leaf.side) });
        self.slot.push(leaf.slot);
        self.proposer.push(leaf.proposer);
        self.flags.push(leaf.flags);
        self.justified_epoch.push(leaf.justified_epoch);
        self.unrealized_epoch.push(leaf.unrealized.epoch);
        self.unrealized_root.push(leaf.unrealized.root);
        self.target.push(if leaf.target == NONE { at } else { leaf.target });
        self.peak.push(peak);
        self.payload_hash.push(leaf.payload_hash);
        self.parent_payload_hash.push(leaf.parent_payload_hash);
        self.direct.extend_from_slice(&[0, 0, 0]);
        self.weight.extend_from_slice(&[0, 0, 0]);
        self.best.push(NONE);
        self.below.push([0, 0]);
        self.picks.push(Pick { top: [NONE, NONE], weight: [0, 0] });
        let reached = match &self.reached_for {
            Some(key) => reaches(leaf.slot, leaf.unrealized.epoch, leaf.justified_epoch, key),
            None => false,
        };
        self.reached.push(reached as u8);
        at
    }

    pub fn root(&self, at: u32) -> Root {
        self.amiss.read(&self.roots, at as usize, [0u8; 32])
    }

    pub fn parent(&self, at: u32) -> u32 {
        self.amiss.read(&self.parent, at as usize, NONE)
    }

    pub fn slot(&self, at: u32) -> u64 {
        self.amiss.read(&self.slot, at as usize, 0)
    }

    pub fn proposer(&self, at: u32) -> u64 {
        self.amiss.read(&self.proposer, at as usize, 0)
    }

    pub fn flags(&self, at: u32) -> u8 {
        self.amiss.read(&self.flags, at as usize, 0)
    }

    pub fn justified_epoch(&self, at: u32) -> u64 {
        self.amiss.read(&self.justified_epoch, at as usize, 0)
    }

    pub fn unrealized_epoch(&self, at: u32) -> u64 {
        self.amiss.read(&self.unrealized_epoch, at as usize, 0)
    }

    pub fn target(&self, at: u32) -> u32 {
        self.amiss.read(&self.target, at as usize, GONE)
    }

    pub fn peak(&self, at: u32) -> u64 {
        self.amiss.read(&self.peak, at as usize, 0)
    }

    pub fn payload_hash(&self, at: u32) -> Hash {
        self.amiss.read(&self.payload_hash, at as usize, [0u8; 32])
    }

    pub fn parent_payload_hash(&self, at: u32) -> Hash {
        self.amiss.read(&self.parent_payload_hash, at as usize, [0u8; 32])
    }

    pub fn weight(&self, node: u32) -> u64 {
        self.amiss.read(&self.weight, node as usize, 0)
    }

    pub fn best(&self, at: u32) -> u32 {
        self.amiss.read(&self.best, at as usize, NONE)
    }

    pub fn has(&self, at: u32, flag: u8) -> bool {
        self.flags(at) & flag != 0
    }

    pub fn raise(&mut self, at: u32, flag: u8) {
        let flags = self.flags(at) | flag;
        self.amiss.write(&mut self.flags, at as usize, flags);
    }

    pub fn lower(&mut self, at: u32, flag: u8) {
        let flags = self.flags(at) & !flag;
        self.amiss.write(&mut self.flags, at as usize, flags);
    }

    pub fn clear(&mut self, node: u32) {
        self.amiss.write(&mut self.direct, node as usize, 0);
    }

    pub fn side(&self, at: u32) -> u32 {
        let link = self.amiss.read(&self.link, at as usize, NONE);
        if link == NONE { 0 } else { link & 1 }
    }

    pub fn unrealized(&self, at: u32) -> Checkpoint {
        Checkpoint { epoch: self.unrealized_epoch(at), root: self.amiss.read(&self.unrealized_root, at as usize, [0u8; 32]) }
    }

    pub fn ancestor(&self, from: u32, slot: u64) -> u32 {
        let mut at = from;
        while self.slot(at) > slot && self.parent(at) != NONE {
            at = self.parent(at);
        }
        at
    }

    pub fn ancestor_node(&self, from: u32, slot: u64) -> u32 {
        let mut node = from;
        loop {
            let at = node / 3;
            if self.slot(at) <= slot || self.parent(at) == NONE {
                return node;
            }
            node = self.above(at);
        }
    }

    pub fn above(&self, at: u32) -> u32 {
        let parent = self.parent(at);
        let pending = parent.wrapping_mul(3);
        if self.has(parent, THREE) { pending.wrapping_add(EMPTY).wrapping_add(self.side(at)) } else { pending }
    }

    pub fn descends(&self, node: u32, from: u32) -> bool {
        let found = self.ancestor_node(node, self.slot(from / 3));
        found == from || (found / 3 == from / 3 && from % 3 == PENDING)
    }

    pub fn common(&self, left: u32, right: u32) -> u32 {
        let mut left = left;
        let mut right = right;
        while left != right {
            if left > right {
                left = self.parent(left);
            } else {
                right = self.parent(right);
            }
            if left == NONE || right == NONE {
                return 0;
            }
        }
        left
    }

    pub fn weigh(&mut self) {
        let direct = std::mem::take(&mut self.direct);
        let mut weight = std::mem::take(&mut self.weight);
        self.weigh_into(&direct, &mut weight);
        self.direct = direct;
        self.weight = weight;
    }

    pub fn weigh_into(&mut self, direct: &[u64], weight: &mut [u64]) {
        let blocks = self.parent.len().min(direct.len() / 3).min(weight.len() / 3).min(self.below.len()).min(self.link.len());
        let nodes = blocks.wrapping_mul(3);
        let (below, links, direct, weight) = match (self.below.get_mut(..blocks), self.link.get(..blocks), direct.get(..nodes), weight.get_mut(..nodes)) {
            (Some(below), Some(links), Some(direct), Some(weight)) => (below, links, direct, weight),
            _ => return self.amiss.note(),
        };
        let mut at = blocks;
        while at > 0 {
            at -= 1;
            let first = at.wrapping_mul(3);
            let (votes, sums) = match (direct.get(first..first.wrapping_add(3)), weight.get_mut(first..first.wrapping_add(3))) {
                (Some(votes), Some(sums)) => (votes, sums),
                _ => break,
            };
            let under = of(below, at, [0, 0]);
            put(below, at, [0, 0]);
            let empty = of(votes, 1, 0).wrapping_add(under[0]);
            let full = of(votes, 2, 0).wrapping_add(under[1]);
            let pending = of(votes, 0, 0).wrapping_add(empty).wrapping_add(full);
            put(sums, 0, pending);
            put(sums, 1, empty);
            put(sums, 2, full);
            let link = of(links, at, NONE);
            if let Some(above) = below.get_mut((link >> 1) as usize) {
                let side = (link & 1) as usize;
                if let Some(cell) = above.get_mut(side) {
                    *cell = cell.wrapping_add(pending);
                }
            }
        }
    }

    pub fn leaf_viable(&self, at: usize, sight: &Sight) -> bool {
        let at = at as u32;
        viable_leaf(self.slot(at), self.unrealized_epoch(at), self.justified_epoch(at), self.flags(at), sight)
    }

    pub fn choose(&mut self, sight: &Sight) {
        let boosted = sight.boost != NONE && sight.boost_gwei != 0;
        let mut cursor = if boosted { sight.boost } else { NONE };
        let mut cursor_side = OWN;
        let extends_boost = if sight.boost == NONE { true } else { self.side(sight.boost) == 1 };
        let boost_parent = if sight.boost == NONE { NONE } else { self.parent(sight.boost) };
        let key = [sight.epoch_start, sight.justified_epoch, sight.epoch];
        let blocks = self.parent.len().min(self.reached.len()).min(self.slot.len()).min(self.unrealized_epoch.len()).min(self.justified_epoch.len());
        if self.reached_for != Some(key) {
            let mut at = 0;
            while at < blocks {
                let reached = reaches(of(&self.slot, at, 0), of(&self.unrealized_epoch, at, 0), of(&self.justified_epoch, at, 0), &key) as u8;
                put(&mut self.reached, at, reached);
                at += 1;
            }
            self.reached_for = Some(key);
        }
        let blocks = blocks.min(self.roots.len()).min(self.flags.len()).min(self.link.len()).min(self.weight.len() / 3).min(self.picks.len()).min(self.best.len());
        let nodes = blocks.wrapping_mul(3);
        let (slots, roots, reached, flags, links, weight) = match (self.slot.get(..blocks), self.roots.get(..blocks), self.reached.get(..blocks), self.flags.get(..blocks), self.link.get(..blocks), self.weight.get(..nodes)) {
            (Some(slots), Some(roots), Some(reached), Some(flags), Some(links), Some(weight)) => (slots, roots, reached, flags, links, weight),
            _ => return self.amiss.note(),
        };
        let (picks, best) = match (self.picks.get_mut(..blocks), self.best.get_mut(..blocks)) {
            (Some(picks), Some(best)) => (picks, best),
            _ => return self.amiss.note(),
        };
        let rare = Rare { slots, roots };
        let amiss = &self.amiss;
        let mut at = blocks;
        while at > 0 {
            at -= 1;
            let flag = amiss.read(flags, at, 0);
            let tops = match picks.get_mut(at) {
                Some(pick) => std::mem::replace(&mut pick.top, [NONE, NONE]),
                None => break,
            };
            let on_path = at as u32 == cursor;
            let node = at.wrapping_mul(3) as u32;
            let first = at.wrapping_mul(3);
            let sums = match weight.get(first..first.wrapping_add(3)) {
                Some(sums) => sums,
                None => break,
            };
            let chosen = if flag & THREE == 0 {
                if tops[0] < DEAD {
                    amiss.read(best, tops[0] as usize, NONE)
                } else if tops[0] == NONE && flag & FINAL != 0 && amiss.read(reached, at, 0) != 0 {
                    node
                } else {
                    NONE
                }
            } else {
                let bare = tops[0] == NONE || (flag & FULL != 0 && tops[1] == NONE);
                let leaf = bare && flag & FINAL != 0 && amiss.read(reached, at, 0) != 0;
                let empty = best_under(amiss, best, tops[0], node.wrapping_add(EMPTY), leaf);
                let full = if flag & FULL != 0 { best_under(amiss, best, tops[1], node.wrapping_add(FILLED), leaf) } else { NONE };
                if full == NONE {
                    empty
                } else if empty == NONE {
                    full
                } else {
                    let full_wins = if amiss.read(rare.slots, at, 0).wrapping_add(1) == sight.now {
                        flag & PTC_AGREED != 0 || boost_parent != at as u32 || extends_boost
                    } else {
                        let mut empty_weight = amiss.read(sums, 1, 0);
                        let mut full_weight = amiss.read(sums, 2, 0);
                        if on_path && cursor_side == 0 {
                            empty_weight = empty_weight.wrapping_add(sight.boost_gwei);
                        }
                        if on_path && cursor_side == 1 {
                            full_weight = full_weight.wrapping_add(sight.boost_gwei);
                        }
                        full_weight >= empty_weight
                    };
                    if full_wins { full } else { empty }
                }
            };
            amiss.write(best, at, chosen);
            let link = amiss.read(links, at, NONE);
            let side = (link & 1) as usize;
            if let Some(above) = picks.get_mut((link >> 1) as usize) {
                let rival = above.top[side];
                if chosen == NONE {
                    if rival == NONE {
                        above.top[side] = DEAD;
                    }
                } else {
                    let own = amiss.read(sums, 0, 0);
                    let key = if on_path { own.wrapping_add(sight.boost_gwei) } else { own };
                    if rival >= DEAD || key > above.weight[side] || (key == above.weight[side] && later(rare.roots, at, rival as usize)) {
                        above.top[side] = at as u32;
                        above.weight[side] = key;
                    }
                }
                if on_path {
                    cursor = link >> 1;
                    cursor_side = link & 1;
                }
            }
        }
    }

    pub fn viable(&self, sight: &Sight) -> Vec<bool> {
        let blocks = self.parent.len();
        let mut viable = vec![false; blocks.wrapping_mul(3)];
        let mut children = vec![0u8; blocks.wrapping_mul(2)];
        let mut at = blocks;
        while at > 0 {
            at -= 1;
            let leaf = self.leaf_viable(at, sight);
            let flags = self.flags(at as u32);
            let lone = flags & THREE == 0;
            let below_empty = of(&children, at.wrapping_mul(2), 0);
            let below_full = of(&children, at.wrapping_mul(2).wrapping_add(1), 0);
            let empty = if below_empty == 0 { leaf } else { below_empty == 2 };
            let full = flags & FULL != 0 && !lone && if below_full == 0 { leaf } else { below_full == 2 };
            let first = at.wrapping_mul(3);
            if lone {
                put(&mut viable, first, empty);
            } else {
                put(&mut viable, first.wrapping_add(1), empty);
                put(&mut viable, first.wrapping_add(2), full);
                put(&mut viable, first, empty || full);
            }
            let link = of(&self.link, at, NONE);
            if link != NONE {
                let seen = of(&children, link as usize, 0);
                put(&mut children, link as usize, if of(&viable, first, false) { 2 } else { seen.max(1) });
            }
        }
        viable
    }

    pub fn exists(&self, node: u32) -> bool {
        let flags = match self.flags.get((node / 3) as usize) {
            Some(flags) => *flags,
            None => return false,
        };
        match node % 3 {
            PENDING => true,
            EMPTY => flags & THREE != 0,
            _ => flags & THREE != 0 && flags & FULL != 0,
        }
    }

    pub fn keep(&mut self, places: &[u32], kept: usize) {
        let blocks = self.parent.len();
        if places.len() != blocks || kept > blocks {
            self.amiss.note();
        }
        let mut peak = 0;
        let mut at = 0;
        while at < blocks {
            let to = of(places, at, NONE);
            if to != NONE {
                let parent = of(&self.parent, at, NONE);
                let above = if parent == NONE { NONE } else { of(places, parent as usize, NONE) };
                let side = self.side(at as u32);
                let aimed = of(&self.target, at, GONE);
                let target = if aimed == GONE { NONE } else { of(places, aimed as usize, NONE) };
                peak = if to == 0 { of(&self.slot, at, 0) } else { peak.max(of(&self.slot, at, 0)) };
                put(&mut self.parent, to as usize, above);
                put(&mut self.link, to as usize, if above == NONE { NONE } else { above.wrapping_mul(2).wrapping_add(side) });
                put(&mut self.target, to as usize, if target == NONE { GONE } else { target });
                put(&mut self.peak, to as usize, peak);
            }
            at += 1;
        }
        self.parent.truncate(kept);
        self.link.truncate(kept);
        self.target.truncate(kept);
        self.peak.truncate(kept);
        pack(&mut self.roots, places, kept, 1);
        pack(&mut self.slot, places, kept, 1);
        pack(&mut self.proposer, places, kept, 1);
        pack(&mut self.flags, places, kept, 1);
        pack(&mut self.justified_epoch, places, kept, 1);
        pack(&mut self.unrealized_epoch, places, kept, 1);
        pack(&mut self.unrealized_root, places, kept, 1);
        pack(&mut self.payload_hash, places, kept, 1);
        pack(&mut self.parent_payload_hash, places, kept, 1);
        pack(&mut self.reached, places, kept, 1);
        pack(&mut self.direct, places, kept, 3);
        self.weight.truncate(kept.wrapping_mul(3));
        self.best.truncate(kept);
        self.below.truncate(kept);
        self.picks.truncate(kept);
    }
}
