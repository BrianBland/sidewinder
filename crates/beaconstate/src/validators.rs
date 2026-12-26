use bls12_381::g1::G1Affine;
use hashtree::RootColumn;
use hashtree::Shape;
use keyed::HashMap;
use sha256::PAIR_LANES;
use sha256::sha256_64_many;

use crate::bytes::key_at;
use crate::bytes::root_at;
use crate::bytes::u64_at;
use crate::forms::VALIDATOR_BYTES;
use crate::keys::KeyIndex;

pub const FAR: u64 = u64::MAX;
const FAR_MARK: u32 = u32::MAX;
const WIDE_MARK: u32 = u32::MAX - 1;

pub const ELIGIBILITY: usize = 0;
pub const ACTIVATION: usize = 1;
pub const EXIT: usize = 2;
pub const WITHDRAWABLE: usize = 3;

pub struct Validator {
    pub pubkey: [u8; 48],
    pub credentials: [u8; 32],
    pub effective_balance: u64,
    pub slashed: bool,
    pub epochs: [u64; 4],
}

pub struct Validators {
    pubkeys: Vec<[u8; 48]>,
    credentials: Vec<[u8; 32]>,
    effective: Vec<u64>,
    slashed: Vec<u8>,
    epochs: [Vec<u32>; 4],
    wide: HashMap<u64, u64>,
    roots: RootColumn,
    stale: Vec<u32>,
    marked: Vec<u8>,
    index: Option<KeyIndex>,
    points: Vec<G1Affine>,
    point_of: Vec<u32>,
}

fn narrow(epoch: u64) -> u32 {
    if epoch == FAR {
        FAR_MARK
    } else if epoch >= WIDE_MARK as u64 {
        WIDE_MARK
    } else {
        epoch as u32
    }
}

fn pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 64] {
    let mut both = [0u8; 64];
    both[..32].copy_from_slice(left);
    both[32..].copy_from_slice(right);
    both
}

fn number(value: u64) -> [u8; 32] {
    let mut chunk = [0u8; 32];
    chunk[..8].copy_from_slice(&value.to_le_bytes());
    chunk
}

fn hashed(blocks: &[[u8; 64]], out: &mut Vec<[u8; 32]>) {
    let empty = [0u8; 64];
    let mut at: usize = 0;
    while at < blocks.len() {
        let mut lanes: [&[u8; 64]; PAIR_LANES] = [&empty; PAIR_LANES];
        let mut lane: usize = 0;
        while lane < PAIR_LANES && at + lane < blocks.len() {
            lanes[lane] = &blocks[at + lane];
            lane += 1;
        }
        let digests = sha256_64_many(lanes);
        out.extend_from_slice(&digests[..lane]);
        at += lane;
    }
}

impl Validators {
    pub fn new(shape: Shape) -> Validators {
        Validators {
            pubkeys: Vec::new(),
            credentials: Vec::new(),
            effective: Vec::new(),
            slashed: Vec::new(),
            epochs: [Vec::new(), Vec::new(), Vec::new(), Vec::new()],
            wide: HashMap::default(),
            roots: RootColumn::new(shape, Vec::new()),
            stale: Vec::new(),
            marked: Vec::new(),
            index: None,
            points: Vec::new(),
            point_of: Vec::new(),
        }
    }

    pub fn decode(shape: Shape, bytes: &[u8], limit: u64, threads: usize) -> Option<Validators> {
        if bytes.len() % VALIDATOR_BYTES != 0 {
            return None;
        }
        let count = bytes.len() / VALIDATOR_BYTES;
        if count as u64 > limit || count >= WIDE_MARK as usize {
            return None;
        }
        let mut held = Validators::new(shape);
        held.pubkeys.reserve(count);
        held.credentials.reserve(count);
        held.effective.reserve(count);
        held.slashed.reserve(count);
        let mut index: usize = 0;
        while index < count {
            let at = index * VALIDATOR_BYTES;
            if bytes[at + 88] > 1 {
                return None;
            }
            held.pubkeys.push(key_at(bytes, at));
            held.credentials.push(root_at(bytes, at + 48));
            held.effective.push(u64_at(bytes, at + 80));
            held.slashed.push(bytes[at + 88]);
            let mut column: usize = 0;
            while column < 4 {
                let epoch = u64_at(bytes, at + 89 + 8 * column);
                let mark = narrow(epoch);
                if mark == WIDE_MARK {
                    held.wide.insert((index as u64) * 4 + column as u64, epoch);
                }
                held.epochs[column].push(mark);
                column += 1;
            }
            index += 1;
        }
        held.marked = vec![0u8; count];
        let roots = held.all_roots(threads);
        held.roots = RootColumn::new(shape, roots);
        Some(held)
    }

    pub fn write_ssz(&self, out: &mut Vec<u8>) {
        out.reserve(self.len() * VALIDATOR_BYTES);
        let mut index: usize = 0;
        while index < self.len() {
            out.extend_from_slice(&self.pubkeys[index]);
            out.extend_from_slice(&self.credentials[index]);
            out.extend_from_slice(&self.effective[index].to_le_bytes());
            out.push(self.slashed[index]);
            let mut column: usize = 0;
            while column < 4 {
                out.extend_from_slice(&self.epoch(column, index).to_le_bytes());
                column += 1;
            }
            index += 1;
        }
    }

    pub fn len(&self) -> usize {
        self.pubkeys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pubkeys.is_empty()
    }

    pub fn pubkeys(&self) -> &[[u8; 48]] {
        self.pubkeys.as_slice()
    }

    pub fn credentials(&self) -> &[[u8; 32]] {
        self.credentials.as_slice()
    }

    pub fn effective_balances(&self) -> &[u64] {
        self.effective.as_slice()
    }

    pub fn slashed(&self) -> &[u8] {
        self.slashed.as_slice()
    }

    pub fn epoch(&self, column: usize, index: usize) -> u64 {
        let mark = self.epochs[column][index];
        if mark < WIDE_MARK {
            mark as u64
        } else if mark == FAR_MARK {
            FAR
        } else {
            match self.wide.get(&((index as u64) * 4 + column as u64)) {
                Some(epoch) => *epoch,
                None => FAR,
            }
        }
    }

    pub fn get(&self, index: usize) -> Validator {
        Validator {
            pubkey: self.pubkeys[index],
            credentials: self.credentials[index],
            effective_balance: self.effective[index],
            slashed: self.slashed[index] != 0,
            epochs: [self.epoch(0, index), self.epoch(1, index), self.epoch(2, index), self.epoch(3, index)],
        }
    }

    fn touch(&mut self, index: usize) {
        if self.marked[index] == 0 {
            self.marked[index] = 1;
            self.stale.push(index as u32);
        }
    }

    pub fn set_epoch(&mut self, column: usize, index: usize, epoch: u64) -> u64 {
        let old = self.epoch(column, index);
        let key = (index as u64) * 4 + column as u64;
        if self.epochs[column][index] == WIDE_MARK {
            self.wide.remove(&key);
        }
        let mark = narrow(epoch);
        if mark == WIDE_MARK {
            self.wide.insert(key, epoch);
        }
        self.epochs[column][index] = mark;
        self.touch(index);
        old
    }

    pub fn set_effective_balance(&mut self, index: usize, value: u64) -> u64 {
        let old = std::mem::replace(&mut self.effective[index], value);
        self.touch(index);
        old
    }

    pub fn set_slashed(&mut self, index: usize, value: bool) -> bool {
        let old = std::mem::replace(&mut self.slashed[index], value as u8);
        self.touch(index);
        old != 0
    }

    pub fn set_credentials(&mut self, index: usize, value: [u8; 32]) -> [u8; 32] {
        let old = std::mem::replace(&mut self.credentials[index], value);
        self.touch(index);
        old
    }

    pub fn swap_effective_balances(&mut self, values: Vec<u64>) -> Vec<u64> {
        if values.len() != self.effective.len() {
            return values;
        }
        let mut index: usize = 0;
        while index < values.len() {
            if values[index] != self.effective[index] {
                self.touch(index);
            }
            index += 1;
        }
        std::mem::replace(&mut self.effective, values)
    }

    pub fn push(&mut self, validator: &Validator) -> bool {
        let index = self.len();
        if index + 1 >= WIDE_MARK as usize {
            return false;
        }
        self.pubkeys.push(validator.pubkey);
        self.credentials.push(validator.credentials);
        self.effective.push(validator.effective_balance);
        self.slashed.push(validator.slashed as u8);
        let mut column: usize = 0;
        while column < 4 {
            let mark = narrow(validator.epochs[column]);
            if mark == WIDE_MARK {
                self.wide.insert((index as u64) * 4 + column as u64, validator.epochs[column]);
            }
            self.epochs[column].push(mark);
            column += 1;
        }
        self.marked.push(0);
        self.roots.push([0u8; 32]);
        self.touch(index);
        if !self.point_of.is_empty() {
            self.point_of.push(0);
        }
        if let Some(found) = self.index.as_mut() {
            found.added(self.pubkeys.as_slice());
        }
        true
    }

    pub fn pop(&mut self) {
        let len = self.len();
        if len == 0 {
            return;
        }
        let index = len - 1;
        let mut column: usize = 0;
        while column < 4 {
            if self.epochs[column][index] == WIDE_MARK {
                self.wide.remove(&((index as u64) * 4 + column as u64));
            }
            self.epochs[column].truncate(index);
            column += 1;
        }
        self.pubkeys.truncate(index);
        self.credentials.truncate(index);
        self.effective.truncate(index);
        self.slashed.truncate(index);
        self.marked.truncate(index);
        self.roots.truncate(index);
        if self.point_of.len() > index {
            self.point_of.truncate(index);
        }
    }

    pub fn find(&mut self, key: &[u8; 48]) -> Option<usize> {
        if self.index.is_none() {
            self.index = Some(KeyIndex::new(self.pubkeys.as_slice()));
        }
        match self.index.as_ref() {
            Some(found) => found.find(self.pubkeys.as_slice(), key),
            None => None,
        }
    }

    fn ready_points(&mut self) {
        if self.point_of.len() != self.len() {
            self.point_of = vec![0u32; self.len()];
            self.points.clear();
        }
    }

    pub fn point(&mut self, index: usize) -> Option<G1Affine> {
        if index >= self.len() {
            return None;
        }
        self.ready_points();
        let held = self.point_of[index];
        if held == u32::MAX {
            return None;
        }
        if held != 0 {
            return Some(self.points[(held - 1) as usize]);
        }
        match beacon::signature::public_key(&self.pubkeys[index]) {
            Some(point) => {
                self.points.push(point);
                self.point_of[index] = self.points.len() as u32;
                Some(point)
            }
            None => {
                self.point_of[index] = u32::MAX;
                None
            }
        }
    }

    pub fn held_point(&self, index: usize) -> Option<G1Affine> {
        if index >= self.point_of.len() {
            return None;
        }
        let held = self.point_of[index];
        if held == 0 || held == u32::MAX { None } else { Some(self.points[(held - 1) as usize]) }
    }

    pub fn warm_points(&mut self, wanted: &[u32], threads: usize) {
        self.ready_points();
        let mut missing: Vec<u32> = Vec::with_capacity(wanted.len());
        let mut at: usize = 0;
        while at < wanted.len() {
            let index = wanted[at] as usize;
            if index < self.len() && self.point_of[index] == 0 {
                missing.push(wanted[at]);
            }
            at += 1;
        }
        if missing.is_empty() {
            return;
        }
        let lanes = if threads == 0 { 1 } else { threads };
        let share = missing.len().div_ceil(lanes);
        let pubkeys = self.pubkeys.as_slice();
        let mut found: Vec<Vec<Option<G1Affine>>> = Vec::new();
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let mut start: usize = 0;
            while start < missing.len() {
                let end = if missing.len() - start < share { missing.len() } else { start + share };
                let part = &missing[start..end];
                handles.push(scope.spawn(move || {
                    let mut out: Vec<Option<G1Affine>> = Vec::with_capacity(part.len());
                    let mut at: usize = 0;
                    while at < part.len() {
                        out.push(beacon::signature::public_key(&pubkeys[part[at] as usize]));
                        at += 1;
                    }
                    out
                }));
                start = end;
            }
            for handle in handles {
                found.push(handle.join().expect("public keys"));
            }
        });
        let mut next: usize = 0;
        let mut part: usize = 0;
        while part < found.len() {
            let mut at: usize = 0;
            while at < found[part].len() {
                let index = missing[next] as usize;
                if self.point_of[index] == 0 {
                    match found[part][at] {
                        Some(point) => {
                            self.points.push(point);
                            self.point_of[index] = self.points.len() as u32;
                        }
                        None => self.point_of[index] = u32::MAX,
                    }
                }
                next += 1;
                at += 1;
            }
            part += 1;
        }
    }

    fn roots_of(&self, picks: &[u32], out: &mut Vec<[u8; 32]>) {
        let count = picks.len();
        let mut blocks: Vec<[u8; 64]> = Vec::with_capacity(count * 4);
        let mut at: usize = 0;
        while at < count {
            let mut block = [0u8; 64];
            block[..48].copy_from_slice(&self.pubkeys[picks[at] as usize]);
            blocks.push(block);
            at += 1;
        }
        let mut keys: Vec<[u8; 32]> = Vec::with_capacity(count);
        hashed(blocks.as_slice(), &mut keys);
        blocks.clear();
        at = 0;
        while at < count {
            let index = picks[at] as usize;
            blocks.push(pair(&keys[at], &self.credentials[index]));
            blocks.push(pair(&number(self.effective[index]), &number(self.slashed[index] as u64)));
            blocks.push(pair(&number(self.epoch(0, index)), &number(self.epoch(1, index))));
            blocks.push(pair(&number(self.epoch(2, index)), &number(self.epoch(3, index))));
            at += 1;
        }
        let mut level: Vec<[u8; 32]> = Vec::with_capacity(count * 4);
        hashed(blocks.as_slice(), &mut level);
        blocks.clear();
        at = 0;
        while at < level.len() {
            blocks.push(pair(&level[at], &level[at + 1]));
            at += 2;
        }
        level.clear();
        hashed(blocks.as_slice(), &mut level);
        blocks.clear();
        at = 0;
        while at < level.len() {
            blocks.push(pair(&level[at], &level[at + 1]));
            at += 2;
        }
        hashed(blocks.as_slice(), out);
    }

    fn range_roots(&self, start: usize, end: usize, out: &mut Vec<[u8; 32]>) {
        let step: usize = 1024;
        let mut picks: Vec<u32> = Vec::with_capacity(step);
        let mut from = start;
        while from < end {
            let to = if end - from < step { end } else { from + step };
            picks.clear();
            let mut index = from;
            while index < to {
                picks.push(index as u32);
                index += 1;
            }
            self.roots_of(picks.as_slice(), out);
            from = to;
        }
    }

    fn all_roots(&self, threads: usize) -> Vec<[u8; 32]> {
        let count = self.len();
        let mut roots: Vec<[u8; 32]> = Vec::with_capacity(count);
        if threads <= 1 || count < 16384 {
            self.range_roots(0, count, &mut roots);
            return roots;
        }
        let share = count.div_ceil(threads);
        let mut parts: Vec<Vec<[u8; 32]>> = Vec::new();
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            let mut start: usize = 0;
            while start < count {
                let end = if count - start < share { count } else { start + share };
                handles.push(scope.spawn(move || {
                    let mut part: Vec<[u8; 32]> = Vec::with_capacity(end - start);
                    self.range_roots(start, end, &mut part);
                    part
                }));
                start = end;
            }
            for handle in handles {
                parts.push(handle.join().expect("validator roots"));
            }
        });
        let mut at: usize = 0;
        while at < parts.len() {
            roots.extend_from_slice(parts[at].as_slice());
            at += 1;
        }
        roots
    }

    pub fn settle(&mut self) {
        if self.stale.is_empty() {
            return;
        }
        let len = self.len();
        let mut picks: Vec<u32> = Vec::with_capacity(self.stale.len());
        let mut at: usize = 0;
        while at < self.stale.len() {
            let index = self.stale[at] as usize;
            if index < len && self.marked[index] != 0 {
                self.marked[index] = 0;
                picks.push(index as u32);
            }
            at += 1;
        }
        self.stale.clear();
        let mut fresh: Vec<[u8; 32]> = Vec::with_capacity(picks.len());
        self.roots_of(picks.as_slice(), &mut fresh);
        at = 0;
        while at < picks.len() {
            self.roots.set(picks[at] as usize, fresh[at]);
            at += 1;
        }
    }

    pub fn root(&mut self, threads: usize) -> [u8; 32] {
        self.settle();
        self.roots.list_root(threads)
    }

    pub fn record_root(&mut self, index: usize) -> Option<[u8; 32]> {
        self.settle();
        self.roots.get(index)
    }
}
