use roots::leaf::shared_nibbles;
use crate::strip::CellRef;
use crate::subtrie::nibble_at;
use coil::AccountValue;
use keccak::{keccak256_many_padded, RATE};
use trie::{encode_extension, NodeRef};

const LANES: usize = 64;
const LEAF_END: usize = 256;
const LEAF_ROW: usize = LEAF_END + RATE;
const LIST_AT: usize = 3;
const WIDEST_BRANCH: usize = LIST_AT + 17 + 16 * 32;
const BRANCH_ROW: usize = 704;
const MOST_BLOCKS: usize = WIDEST_BRANCH / RATE + 1;
const CHILD: usize = 33;
const SLOT: usize = 64;
const WINDOW: usize = 1 << 19;
const LEVELS: usize = 64;

pub trait Value {
    fn write_before(&self, row: &mut [u8; LEAF_ROW], end: usize) -> Option<usize>;
}

pub struct Word(pub [u8; 32]);

pub struct Account(pub AccountValue);

#[derive(Clone, Copy)]
struct Last {
    left: usize,
    path_end: usize,
}

#[derive(Clone, Copy)]
struct Branch {
    row: usize,
    depth: usize,
    children: usize,
    nibbles: u16,
    payload: usize,
}

#[derive(Clone, Copy)]
struct Closed {
    branch: Branch,
    hang: usize,
    target: usize,
    key: [u8; 32],
}

#[derive(Clone, Copy)]
enum Cell {
    Empty,
    Leaf(usize),
    Branch(usize),
}

pub struct Subtries {
    base: usize,
    key: [u8; 32],
    last: Option<Last>,
    open: Vec<Branch>,
    levels: Vec<[Vec<Closed>; MOST_BLOCKS]>,
    rows: Vec<u8>,
    used: usize,
    leaves: Vec<[u8; LEAF_ROW]>,
    ready: Vec<(usize, usize)>,
    slots: Vec<Cell>,
    cells: Vec<CellRef>,
    broken: bool,
    pub leaves_hashed: u64,
    pub nodes_hashed: u64,
}

#[inline(always)]
fn put<const N: usize>(row: &mut [u8], at: usize, bytes: &[u8; N]) -> Option<()> {
    *row.get_mut(at..)?.first_chunk_mut::<N>()? = *bytes;
    Some(())
}

fn copy(rows: &mut [u8], at: usize, bytes: &[u8]) -> Option<()> {
    let room = rows.get_mut(at..at + bytes.len())?;
    room.iter_mut().zip(bytes).for_each(|(room, byte)| *room = *byte);
    Some(())
}

#[inline(always)]
fn number_before(row: &mut [u8; LEAF_ROW], end: usize, word: &[u8; 32]) -> Option<usize> {
    let zeros = word.chunks_exact(8).filter_map(|some| some.first_chunk()).map(|some| u64::from_be_bytes(*some).leading_zeros() as usize / 8);
    let zeros = zeros.fold((0, true), |(all, still), some| (all + if still { some } else { 0 }, still && some == 8)).0;
    put(row, end - 32, word)?;
    match 32 - zeros {
        1 if word[31] < 0x80 => Some(end - 1),
        len => {
            put(row, end - len - 1, &[0x80 + len as u8])?;
            Some(end - len - 1)
        }
    }
}

impl Value for Word {
    #[inline(always)]
    fn write_before(&self, row: &mut [u8; LEAF_ROW], end: usize) -> Option<usize> {
        let start = number_before(row, end, &self.0)?;
        if *row.get(start)? < 0x80 {
            return Some(start);
        }
        put(row, start - 1, &[0x80 + (end - start) as u8])?;
        Some(start - 1)
    }
}

impl Value for Account {
    #[inline(always)]
    fn write_before(&self, row: &mut [u8; LEAF_ROW], end: usize) -> Option<usize> {
        let Account(value) = self;
        put(row, end - 32, &value.code_hash)?;
        put(row, end - 33, &[0xa0])?;
        put(row, end - 65, &value.storage_root)?;
        put(row, end - 66, &[0xa0])?;
        let balance = number_before(row, end - 66, &value.balance.to_be_bytes())?;
        let mut nonce = [0u8; 32];
        put(&mut nonce, 24, &value.nonce.to_be_bytes())?;
        let fields = number_before(row, balance, &nonce)?;
        let list = list_before(row, fields, end)?;
        put(row, list - 2, &[0xb8, (end - list) as u8])?;
        Some(list - 2)
    }
}

#[inline(always)]
fn list_before(row: &mut [u8], at: usize, end: usize) -> Option<usize> {
    let payload = end - at;
    if payload < 56 {
        put(row, at - 1, &[0xc0 + payload as u8])?;
        Some(at - 1)
    } else if payload < 256 {
        put(row, at - 2, &[0xf8, payload as u8])?;
        Some(at - 2)
    } else {
        put(row, at - 3, &[0xf9, (payload >> 8) as u8, payload as u8])?;
        Some(at - 3)
    }
}

#[inline(always)]
fn path_before(row: &mut [u8; LEAF_ROW], key: &[u8; 32], hang: usize, end: usize) -> Option<usize> {
    let skipped = hang / 2;
    put(row, end - 32, key)?;
    let path = if hang % 2 == 0 {
        put(row, end + skipped - 33, &[0x20])?;
        33 - skipped
    } else {
        put(row, end + skipped - 32, &[0x30 | nibble_at(key, hang)])?;
        32 - skipped
    };
    if path == 1 {
        return Some(end - 1);
    }
    put(row, end - path - 1, &[0x80 + path as u8])?;
    Some(end - path - 1)
}

fn listed(payload: usize) -> usize {
    payload + 1 + (payload >= 56) as usize + (payload >= 256) as usize
}

fn linked(len: usize) -> usize {
    if len < 32 { len } else { CHILD }
}

fn short_len(head: u8) -> usize {
    (head.saturating_sub(0xc0) as usize + 1).min(31)
}

fn reference(rows: &[u8], slot: usize) -> Option<NodeRef> {
    Some(match rows.get(slot..)?.first_chunk::<CHILD>()? {
        [0xa0, hash @ ..] => NodeRef::hash(hash),
        short => NodeRef::of_node(short.get(..short_len(short[0]))?),
    })
}

#[inline(always)]
fn pad(row: &mut [u8], start: usize, end: usize) -> Option<&[u8]> {
    put(row, end, &[0u8; RATE])?;
    let padded = start + ((end - start) / RATE + 1) * RATE;
    put(row, end, &[0x01])?;
    *row.get_mut(padded - 1)? |= 0x80;
    row.get(start..padded)
}

impl Subtries {
    pub fn new() -> Subtries {
        Subtries {
            base: 0,
            key: [0u8; 32],
            last: None,
            open: Vec::new(),
            levels: (0..LEVELS).map(|_| Default::default()).collect(),
            rows: vec![0u8; WINDOW],
            used: 0,
            leaves: vec![[0u8; LEAF_ROW]; LANES],
            ready: Vec::with_capacity(LANES),
            slots: Vec::new(),
            cells: Vec::new(),
            broken: false,
            leaves_hashed: 0,
            nodes_hashed: 0,
        }
    }

    pub fn take(&mut self) -> Vec<CellRef> {
        std::mem::take(&mut self.cells)
    }

    pub fn closed(&self) -> usize {
        self.cells.len() + self.slots.len()
    }

    #[cfg(test)]
    pub fn room_held(&self) -> usize {
        self.rows.len()
    }

    pub fn open(&mut self, base: usize) {
        self.base = base;
    }

    fn room(&mut self, bytes: usize) -> usize {
        let at = self.used;
        self.used += bytes;
        if self.used > self.rows.len() {
            self.rows.resize(2 * self.used, 0);
        }
        at
    }

    #[inline(always)]
    fn branch(&mut self, depth: usize) -> Option<()> {
        let row = self.room(BRANCH_ROW);
        put(&mut self.rows, row, &[0x80; WIDEST_BRANCH])?;
        self.open.push(Branch { row, depth, children: 0, nibbles: 0, payload: 17 });
        Some(())
    }

    #[inline(always)]
    fn target(&mut self, hang: usize, len: usize, cell: fn(usize) -> Cell) -> Option<usize> {
        if hang > self.base {
            let parent = self.open.last_mut()?;
            let nibble = nibble_at(&self.key, hang - 1) as usize;
            let target = parent.row + LIST_AT + nibble + 32 * parent.children;
            parent.children += 1;
            parent.nibbles |= 1 << nibble;
            parent.payload += linked(len) - 1;
            return Some(target);
        }
        let slot = self.room(SLOT);
        self.slots.push(cell(slot));
        Some(slot)
    }

    #[inline(always)]
    pub fn leaf<V: Value>(&mut self, key: &[u8; 32], value: &V) {
        self.broken |= self.lay(key, value).is_none();
    }

    #[inline(always)]
    fn lay<V: Value>(&mut self, key: &[u8; 32], value: &V) -> Option<()> {
        let mut left = self.base;
        if let Some(last) = self.last {
            let shared = shared_nibbles(&self.key, key);
            if shared < self.base || shared >= 64 || nibble_at(&self.key, shared) > nibble_at(key, shared) {
                return None;
            }
            left = shared + 1;
            self.settle(last, left)?;
            if self.used > WINDOW {
                self.hash_all()?;
            }
        }
        let row = self.leaves.get_mut(self.ready.len())?;
        self.last = Some(Last { left, path_end: value.write_before(row, LEAF_END)? });
        self.key = *key;
        Some(())
    }

    #[inline(always)]
    fn settle(&mut self, last: Last, right: usize) -> Option<()> {
        let hang = last.left.max(right);
        if right > last.left {
            self.branch(right - 1)?;
        }
        let at = self.ready.len();
        let row = self.leaves.get_mut(at)?;
        let path = path_before(row, &self.key, hang, last.path_end)?;
        let start = list_before(row, path, LEAF_END)?;
        let target = self.target(hang, LEAF_END - start, Cell::Leaf)?;
        if LEAF_END - start < 32 {
            copy(&mut self.rows, target, self.leaves.get(at)?.get(start..LEAF_END)?)?;
        } else {
            self.ready.push((start, target));
            if self.ready.len() == LANES {
                self.hash_leaves()?;
            }
        }
        while let Some(branch) = self.open.pop_if(|branch| branch.depth >= right) {
            self.shut(branch, right)?;
        }
        Some(())
    }

    #[inline(always)]
    fn shut(&mut self, branch: Branch, right: usize) -> Option<()> {
        let outer = self.open.last().map_or(self.base, |outer| outer.depth + 1);
        let hang = outer.max(right);
        if hang > outer {
            self.branch(hang - 1)?;
        }
        let whole = listed(branch.payload);
        let path = branch.depth - hang;
        let packed = path / 2 + 1;
        let len = if path > 0 { listed(packed + (packed > 1) as usize + linked(whole)) } else { whole };
        let target = self.target(hang, len, if path == 0 { Cell::Branch } else { Cell::Leaf })?;
        self.levels.get_mut(branch.depth)?.get_mut(whole / RATE)?.push(Closed { branch, hang, target, key: self.key });
        Some(())
    }

    pub fn close(&mut self) {
        let Some(last) = self.last.take() else {
            self.slots.push(Cell::Empty);
            return;
        };
        self.broken |= self.settle(last, self.base).is_none();
        if self.used + 2 * BRANCH_ROW > WINDOW {
            self.hash();
        }
    }

    fn hash_leaves(&mut self) -> Option<()> {
        let mut inputs = [&[] as &[u8]; LANES];
        let mut hashes = [[0u8; 32]; LANES];
        let count = self.ready.len();
        for ((row, (start, _)), input) in self.leaves.iter_mut().zip(&self.ready).zip(&mut inputs) {
            *input = pad(row, *start, LEAF_END)?;
        }
        keccak256_many_padded(inputs.get(..count)?, &mut hashes);
        for ((_, target), hash) in self.ready.iter().zip(&hashes) {
            link(&mut self.rows, *target, hash)?;
        }
        self.ready.clear();
        self.leaves_hashed += count as u64;
        Some(())
    }

    fn hash_branches(&mut self, closed: &[Closed]) -> Option<()> {
        let mut spans = [(0usize, 0usize); LANES];
        let mut inputs = [&[] as &[u8]; LANES];
        let mut hashes = [[0u8; 32]; LANES];
        for (span, one) in spans.iter_mut().zip(closed) {
            let (start, end) = finish(&mut self.rows, &one.branch)?;
            *span = (start, pad(&mut self.rows, start, end)?.len());
        }
        for (input, (start, len)) in inputs.iter_mut().zip(spans).take(closed.len()) {
            *input = self.rows.get(start..start + len)?;
        }
        keccak256_many_padded(inputs.get(..closed.len())?, &mut hashes);
        self.nodes_hashed += closed.len() as u64;
        for ((one, (start, _)), hash) in closed.iter().zip(spans).zip(&hashes) {
            if one.hang == one.branch.depth && one.branch.payload >= 56 {
                link(&mut self.rows, one.target, hash)?;
            } else {
                self.hang(one, start, hash)?;
            }
        }
        Some(())
    }

    fn hang(&mut self, one: &Closed, start: usize, hash: &[u8; 32]) -> Option<()> {
        let len = listed(one.branch.payload);
        let mut node = if len < 32 { NodeRef::of_node(self.rows.get(start..start + len)?) } else { NodeRef::hash(hash) };
        if one.hang < one.branch.depth {
            let path: Vec<u8> = (one.hang..one.branch.depth).map(|at| nibble_at(&one.key, at)).collect();
            let mut link = Vec::with_capacity(SLOT);
            encode_extension(&mut link, &path, &node);
            node = NodeRef::of_node(&link);
            self.nodes_hashed += 1;
        }
        match node.as_hash() {
            Some(hash) => link(&mut self.rows, one.target, &hash),
            None => copy(&mut self.rows, one.target, node.inline_node()),
        }
    }

    pub fn hash(&mut self) -> bool {
        self.broken |= self.last.is_some() || !self.open.is_empty();
        self.broken = self.broken || self.hash_all().is_none();
        !self.broken
    }

    fn hash_all(&mut self) -> Option<()> {
        self.hash_leaves()?;
        let mut levels = std::mem::take(&mut self.levels);
        for closed in levels.iter_mut().rev().flatten() {
            closed.chunks(LANES).try_for_each(|some| self.hash_branches(some))?;
            closed.clear();
        }
        self.levels = levels;
        for cell in &self.slots {
            self.cells.push(match cell {
                Cell::Empty => CellRef { node: NodeRef::empty(), branch: false },
                Cell::Leaf(slot) => CellRef { node: reference(&self.rows, *slot)?, branch: false },
                Cell::Branch(slot) => CellRef { node: reference(&self.rows, *slot)?, branch: true },
            });
        }
        self.slots.clear();
        self.used = 0;
        for branch in &mut self.open {
            let row = *self.rows.get(branch.row..)?.first_chunk::<BRANCH_ROW>()?;
            put(&mut self.rows, self.used, &row)?;
            branch.row = self.used;
            self.used += BRANCH_ROW;
        }
        Some(())
    }
}

#[inline(always)]
fn link(rows: &mut [u8], target: usize, hash: &[u8; 32]) -> Option<()> {
    put(rows, target, &[0xa0])?;
    put(rows, target + 1, hash)
}

fn finish(rows: &mut [u8], branch: &Branch) -> Option<(usize, usize)> {
    let body = branch.row + LIST_AT;
    let end = body + branch.payload;
    if branch.payload != 17 + 32 * branch.children {
        let (mut from, mut to) = (body, body);
        for nibble in 0..16 {
            let child = *rows.get(from..)?.first_chunk::<CHILD>()?;
            let (width, len) = match child[0] {
                _ if branch.nibbles >> nibble & 1 == 0 => (1, 1),
                0xa0 => (CHILD, CHILD),
                head => (CHILD, short_len(head)),
            };
            copy(rows, to, child.get(..width)?)?;
            (from, to) = (from + width, to + len);
        }
        put(rows, to, &[0x80])?;
    }
    Some((list_before(rows, body, end)?, end))
}
