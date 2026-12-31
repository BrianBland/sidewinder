use crate::cell::{CellHasher, CellRef};
use crate::memo::{Leaf, LeafValue, MemoKey, Shelf};
use crate::state::Error;
use crate::strip::Strip;
use crate::subtrie::{prefix_end, prefix_start, MAX_DEPTH, TAG_EMPTY};
use coil::changes::SlotChange;
use coil::frontier::TrieRead;
use coil::view::{Miss, StoreRead};
use coil::AccountValue;
use roots::lanes::{append_range, climb_all, lay_write, root_ref_of, split_close_core, Climb, FrontierRead};
use std::sync::atomic::{AtomicUsize, Ordering as Memory};
use u256::U256;

pub use roots::lanes::{
    fold_cell, merge_accounts, merge_storage, resolve, split_leaf, AccountMerge, AccountOverlay, SlotMerge, Write, MODE_DELETE, MODE_INHERIT, MODE_SET,
};
pub use roots::subtrie::ref_entry;

const WINDOW: usize = 1 << 14;

#[derive(Clone, Copy)]
struct Reader<'a>(TrieRead<'a>);

impl FrontierRead for Reader<'_> {
    fn get(&self, level: usize, index: usize) -> (u8, [u8; 32]) {
        let (tag, bytes) = self.0.get(level, index);
        match bytes.first_chunk::<32>() {
            Some(arr) => (tag, *arr),
            None => {
                self.0.trip_fault();
                (TAG_EMPTY, [0u8; 32])
            }
        }
    }

    fn children(&self, level: usize, index: usize, tags: &mut [u8; 16], refs: &mut [u8; 512]) {
        let (base_tags, base_refs) = self.0.children(level, index);
        if let (Some(t), Some(r)) = (base_tags.first_chunk::<16>(), base_refs.first_chunk::<512>()) {
            *tags = *t;
            *refs = *r;
        } else {
            self.0.trip_fault();
            tags.fill(TAG_EMPTY);
            refs.fill(0);
        }
    }
}

fn lay_storage(strip: &mut Strip<U256>, reads: &StoreRead, account: &[u8; 32], prefix: usize, depth: usize, slots: &[SlotChange]) -> Result<(u64, u64), Miss> {
    let mut merge = SlotMerge::new(strip, slots);
    let scanned = reads.scan_storage(account, &prefix_start(prefix, depth), prefix_end(prefix, depth).as_ref(), |key, value| {
        merge.leaf(key, value);
        true
    });
    if let Err(miss) = scanned {
        strip.drop_open();
        return Err(miss);
    }
    Ok(merge.finish(depth))
}

fn lay_accounts(strip: &mut Strip<AccountValue>, reads: &StoreRead, prefix: usize, depth: usize, overlay: &mut [AccountOverlay]) -> Result<(u64, u64), Miss> {
    let mut merge = AccountMerge::new(strip, overlay);
    let scanned = reads.scan_accounts(&prefix_start(prefix, depth), prefix_end(prefix, depth).as_ref(), |key, value| {
        merge.leaf(key, value);
        true
    });
    if let Err(miss) = scanned {
        strip.drop_open();
        return Err(miss);
    }
    Ok(merge.finish(depth))
}

pub struct Lane {
    pub cells: CellHasher,
    pub slots: Strip<U256>,
    pub accounts: Strip<AccountValue>,
    scratch: Vec<u8>,
    nodes: Vec<u8>,
    jobs: Vec<(usize, usize, u8, usize, usize)>,
    refs: Vec<CellRef>,
}

impl Lane {
    pub fn new() -> Lane {
        Lane { cells: CellHasher::new(), slots: Strip::new(), accounts: Strip::new(), scratch: Vec::new(), nodes: Vec::new(), jobs: Vec::new(), refs: Vec::new() }
    }

    pub fn is_broken(&self) -> bool {
        self.cells.is_broken() || self.slots.is_broken() || self.accounts.is_broken()
    }

    pub fn leaves_hashed(&self) -> u64 {
        self.cells.leaves_hashed + self.slots.leaves_hashed + self.accounts.leaves_hashed
    }

    pub fn nodes_hashed(&self) -> u64 {
        self.cells.nodes_hashed + self.slots.nodes_hashed + self.accounts.nodes_hashed
    }

    pub fn fold_cell<V: LeafValue>(&mut self, leaves: Vec<Leaf<V>>, depth: usize) -> Result<(Vec<Leaf<V>>, CellRef, u64), Error> {
        fold_cell(&mut self.cells, &mut self.refs, leaves, depth).ok_or(Error::Corrupt)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Held {
    Ask,
    Store,
    Hand,
}

pub struct SlotWork<V: LeafValue> {
    pub prefix: usize,
    pub key: MemoKey,
    pub old: Vec<Leaf<V>>,
    pub source: Held,
    pub weight: usize,
    pub keep: bool,
    pub low: usize,
    pub high: usize,
}

impl<V: LeafValue> SlotWork<V> {
    pub fn ask(prefix: usize, key: MemoKey, weight: usize, low: usize, high: usize) -> SlotWork<V> {
        SlotWork { prefix, key, old: Vec::new(), source: Held::Ask, weight: weight.saturating_add(high.saturating_sub(low)), keep: true, low, high }
    }
}

pub struct TrieWork {
    pub entry: usize,
    pub account: [u8; 32],
    pub id: u32,
    pub depth: usize,
    pub top: usize,
    pub count: u64,
    pub weight: usize,
    pub items: Vec<SlotWork<U256>>,
}

pub struct AccountWork {
    pub first: usize,
    pub last: usize,
    pub items: Vec<SlotWork<AccountValue>>,
    pub early: Vec<SlotWork<AccountValue>>,
    pub ready: Vec<Write>,
}

impl AccountWork {
    pub fn put_off(&mut self, mut late: impl FnMut(&SlotWork<AccountValue>) -> bool) {
        let (put, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.early).into_iter().partition(|item| late(item));
        self.early = kept;
        if !put.is_empty() {
            self.items.extend(put);
            self.items.sort_unstable_by_key(|item| item.low);
        }
    }
}

pub struct TrieDone<V: LeafValue> {
    pub writes: Vec<Write>,
    pub ranges: [(usize, usize); MAX_DEPTH + 1],
    pub fresh: Vec<Option<Vec<Leaf<V>>>>,
    pub lent: Lent<V>,
    pub before: u64,
    pub after: u64,
    pub hashed: u64,
    pub nodes: u64,
    pub cell_nodes: u64,
    pub error: Option<trie::Error>,
    pub chained: bool,
    pub scanned: u64,
    pub found: u64,
    pub miss: Option<Miss>,
    pub overlay: Vec<AccountOverlay>,
}

impl<V: LeafValue> TrieDone<V> {
    pub fn new() -> TrieDone<V> {
        TrieDone {
            writes: Vec::new(),
            ranges: [(0usize, 0usize); MAX_DEPTH + 1],
            fresh: Vec::new(),
            lent: Vec::new(),
            before: 0,
            after: 0,
            hashed: 0,
            nodes: 0,
            cell_nodes: 0,
            error: None,
            chained: false,
            scanned: 0,
            found: 0,
            miss: None,
            overlay: Vec::new(),
        }
    }

    pub fn absorb(&mut self, other: TrieDone<V>) {
        self.lent.extend(other.lent);
        self.before += other.before;
        self.after += other.after;
        self.hashed += other.hashed;
        self.nodes += other.nodes;
        self.cell_nodes += other.cell_nodes;
        self.scanned += other.scanned;
        self.found += other.found;
    }

    pub fn root_ref(&self) -> Result<(u8, [u8; 32]), Error> {
        root_ref_of(self.writes.as_slice(), &self.ranges).ok_or(Error::Corrupt)
    }
}

fn finish_climbs<V: LeafValue>(climbs: Vec<Climb<Reader>>, dones: &mut [TrieDone<V>], live: &[usize]) -> Result<(), Error> {
    if climbs.len() != live.len() {
        return Err(Error::Corrupt);
    }
    for (climb, at) in climbs.into_iter().zip(live.iter()) {
        let done = dones.get_mut(*at).ok_or(Error::Corrupt)?;
        done.nodes += climb.nodes;
        if climb.error.is_some() {
            done.error = climb.error;
            continue;
        }
        if climb.chained {
            done.chained = true;
            continue;
        }
        done.ranges = climb.view.ranges;
        done.writes = climb.writes;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Laid {
    Cell(usize),
    Range(usize),
}

pub type Lent<V> = Vec<(MemoKey, Vec<Leaf<V>>)>;

fn borrow<'a, V: LeafValue>(shelf: &Shelf<V>, item: &'a SlotWork<V>, lent: &'a mut Lent<V>) -> Option<&'a [Leaf<V>]> {
    match item.source {
        Held::Hand => return Some(item.old.as_slice()),
        Held::Store => return None,
        Held::Ask => {}
    }
    lent.push((item.key, shelf.take(&item.key)?));
    lent.last().map(|last| last.1.as_slice())
}

fn settle<V: LeafValue>(shelf: &Shelf<V>, items: &[SlotWork<V>], done: &mut TrieDone<V>) -> Result<(), Error> {
    if done.miss.is_some() || done.chained || done.error.is_some() {
        return Ok(());
    }
    let fresh = std::mem::take(&mut done.fresh);
    if fresh.len() != items.len() {
        return Err(Error::Corrupt);
    }
    for (item, fresh) in items.iter().zip(fresh) {
        if let Some(fresh) = fresh {
            shelf.put(item.key, fresh);
        }
    }
    if done.lent.iter().map(|lent| lent.1.len()).sum::<usize>() >= WINDOW {
        done.lent = Vec::new();
    }
    Ok(())
}

struct Laying<'a, V: LeafValue> {
    cells: Vec<Vec<Leaf<V>>>,
    depths: Vec<usize>,
    laid: Vec<(usize, &'a SlotWork<V>, Laid)>,
    leaves: usize,
}

impl<'a, V: LeafValue> Laying<'a, V> {
    fn new(items: usize) -> Laying<'a, V> {
        Laying { cells: Vec::new(), depths: Vec::new(), laid: Vec::with_capacity(items.min(WINDOW)), leaves: 0 }
    }

    fn hash(
        &mut self,
        cells: &mut CellHasher,
        refs: &mut Vec<CellRef>,
        strip: &mut Strip<V>,
        shelf: &Shelf<V>,
        mut place: impl FnMut(usize, &SlotWork<V>, CellRef, Option<Vec<Leaf<V>>>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.cells.len() != self.depths.len() || !cells.hash_cells(self.cells.as_mut_slice(), self.depths.as_slice(), refs) {
            return Err(Error::Corrupt);
        }
        if !strip.hash() {
            return Err(Error::Corrupt);
        }
        for &(owner, item, at) in self.laid.iter() {
            let (cell, fresh) = match at {
                Laid::Cell(at) => {
                    let cell = *refs.get(at).ok_or(Error::Corrupt)?;
                    let leaves = self.cells.get_mut(at).ok_or(Error::Corrupt)?;
                    (cell, Some(std::mem::take(leaves)))
                }
                Laid::Range(at) => {
                    let keep = if item.source == Held::Ask { shelf.worth_keeping(&item.key) } else { item.keep };
                    let root = strip.root(at).ok_or(Error::Corrupt)?;
                    let leaves = if keep { Some(strip.leaves(at).ok_or(Error::Corrupt)?) } else { None };
                    (root, leaves)
                }
            };
            place(owner, item, cell, fresh)?;
        }
        self.laid.clear();
        self.cells.clear();
        self.depths.clear();
        self.leaves = 0;
        strip.clear();
        Ok(())
    }
}

pub fn run_storage(lane: &mut Lane, readers: &[Option<TrieRead>], reads: &StoreRead, shelf: &Shelf<U256>, slots: &[SlotChange], work: &[TrieWork], low: usize, high: usize) -> Result<Vec<(usize, Done)>, Error> {
    let work = work.get(low..high).ok_or(Error::Corrupt)?;
    let count = work.len();
    let mut dones: Vec<TrieDone<U256>> = Vec::with_capacity(count);
    let mut writes: Vec<Vec<Write>> = Vec::with_capacity(count);
    let mut laying: Laying<U256> = Laying::new(work.iter().map(|job| job.items.len()).sum());
    let leaves_before = lane.leaves_hashed();
    let nodes_before = lane.nodes_hashed();
    lane.slots.clear();
    for (task, job) in work.iter().enumerate() {
        dones.push(TrieDone::new());
        writes.push(Vec::new());
        for item in job.items.iter() {
            let done = dones.get_mut(task).ok_or(Error::Corrupt)?;
            let changes = slots.get(item.low..item.high).ok_or(Error::Corrupt)?;
            let (before, after) = match borrow(shelf, item, &mut done.lent) {
                Some(old) => {
                    let fresh = merge_storage(old, changes, 0, changes.len()).ok_or(Error::Corrupt)?;
                    let sizes = (old.len() as u64, fresh.len() as u64);
                    laying.laid.push((task, item, Laid::Cell(laying.cells.len())));
                    laying.cells.push(fresh);
                    laying.depths.push(job.depth);
                    done.found += !old.is_empty() as u64;
                    sizes
                }
                None => {
                    laying.laid.push((task, item, Laid::Range(lane.slots.ranges())));
                    match lay_storage(&mut lane.slots, reads, &job.account, item.prefix, job.depth, changes) {
                        Ok((before, after)) => {
                            done.scanned += before;
                            (before, after)
                        }
                        Err(miss) => {
                            while laying.laid.pop_if(|last| last.0 == task).is_some() {}
                            done.miss = Some(miss);
                            break;
                        }
                    }
                }
            };
            done.before += before;
            done.after += after;
            laying.leaves += after as usize;
            if laying.leaves >= WINDOW {
                laying.hash(&mut lane.cells, &mut lane.refs, &mut lane.slots, shelf, |owner, item, cell, fresh| {
                    let out_writes = writes.get_mut(owner).ok_or(Error::Corrupt)?;
                    let owner_job = work.get(owner).ok_or(Error::Corrupt)?;
                    let owner_done = dones.get_mut(owner).ok_or(Error::Corrupt)?;
                    lay_write(out_writes, owner_job.depth, item.prefix, cell);
                    owner_done.fresh.push(fresh);
                    Ok(())
                })?;
            }
        }
    }
    laying.hash(&mut lane.cells, &mut lane.refs, &mut lane.slots, shelf, |owner, item, cell, fresh| {
        let out_writes = writes.get_mut(owner).ok_or(Error::Corrupt)?;
        let owner_job = work.get(owner).ok_or(Error::Corrupt)?;
        let owner_done = dones.get_mut(owner).ok_or(Error::Corrupt)?;
        lay_write(out_writes, owner_job.depth, item.prefix, cell);
        owner_done.fresh.push(fresh);
        Ok(())
    })?;
    if let Some(done) = dones.iter_mut().find(|done| done.miss.is_none()) {
        done.hashed += lane.leaves_hashed() - leaves_before;
        done.cell_nodes += lane.nodes_hashed() - nodes_before;
    }
    let mut climbs: Vec<Climb<Reader>> = Vec::new();
    let mut live: Vec<usize> = Vec::new();
    for (task, list) in writes.into_iter().enumerate() {
        let done = dones.get(task).ok_or(Error::Corrupt)?;
        if done.miss.is_some() {
            continue;
        }
        let job = work.get(task).ok_or(Error::Corrupt)?;
        let reader = if job.depth > 0 { (*readers.get(low + task).ok_or(Error::Corrupt)?).map(Reader) } else { None };
        climbs.push(Climb::cells(reader, job.depth, job.top, list).ok_or(Error::Corrupt)?);
        live.push(task);
    }
    if !climb_all(&mut lane.nodes, &mut lane.jobs, &mut lane.scratch, climbs.as_mut_slice()) {
        return Err(Error::Corrupt);
    }
    finish_climbs(climbs, dones.as_mut_slice(), live.as_slice())?;
    if dones.len() != work.len() {
        return Err(Error::Corrupt);
    }
    for (done, job) in dones.iter_mut().zip(work.iter()).filter(|(_, job)| job.depth > 0) {
        settle(shelf, job.items.as_slice(), done)?;
    }
    let mut out = Vec::with_capacity(count);
    for (task, done) in dones.into_iter().enumerate() {
        out.push((low + task, Done::Storage(done)));
    }
    Ok(out)
}

fn hash_accounts(lane: &mut Lane, reads: &StoreRead, shelf: &Shelf<AccountValue>, depth: usize, overlay: &mut [AccountOverlay], items: &[SlotWork<AccountValue>], done: &mut TrieDone<AccountValue>) -> Result<(), Error> {
    let mut laying: Laying<AccountValue> = Laying::new(items.len());
    let leaves_before = lane.leaves_hashed();
    let nodes_before = lane.nodes_hashed();
    lane.accounts.clear();
    for (at, item) in items.iter().enumerate() {
        let (before, after) = match borrow(shelf, item, &mut done.lent) {
            Some(old) => {
                let fresh = merge_accounts(old, overlay, item.low, item.high).ok_or(Error::Corrupt)?;
                let sizes = (old.len() as u64, fresh.len() as u64);
                laying.laid.push((0, item, Laid::Cell(laying.cells.len())));
                laying.cells.push(fresh);
                laying.depths.push(depth);
                done.found += !old.is_empty() as u64;
                sizes
            }
            None => {
                laying.laid.push((0, item, Laid::Range(lane.accounts.ranges())));
                let slice = overlay.get_mut(item.low..item.high).ok_or(Error::Corrupt)?;
                match lay_accounts(&mut lane.accounts, reads, item.prefix, depth, slice) {
                    Ok((before, after)) => {
                        done.scanned += before;
                        (before, after)
                    }
                    Err(miss) => {
                        done.miss = Some(miss);
                        return Ok(());
                    }
                }
            }
        };
        done.before += before;
        done.after += after;
        laying.leaves += after as usize;
        if laying.leaves >= WINDOW || at + 1 == items.len() {
            laying.hash(&mut lane.cells, &mut lane.refs, &mut lane.accounts, shelf, |_, item, cell, fresh| {
                lay_write(&mut done.writes, depth, item.prefix, cell);
                done.fresh.push(fresh);
                Ok(())
            })?;
        }
    }
    done.hashed += lane.leaves_hashed() - leaves_before;
    done.cell_nodes += lane.nodes_hashed() - nodes_before;
    Ok(())
}

fn climb_accounts(lane: &mut Lane, reader: TrieRead, depth: usize, top: usize, mut done: TrieDone<AccountValue>) -> Result<TrieDone<AccountValue>, Error> {
    let climb = Climb::cells(Some(Reader(reader)), depth, top, std::mem::take(&mut done.writes)).ok_or(Error::Corrupt)?;
    let mut climbs = vec![climb];
    if !climb_all(&mut lane.nodes, &mut lane.jobs, &mut lane.scratch, climbs.as_mut_slice()) {
        return Err(Error::Corrupt);
    }
    let mut dones = vec![done];
    finish_climbs(climbs, dones.as_mut_slice(), &[0usize])?;
    dones.pop().ok_or(Error::Corrupt)
}

pub fn run_early(lane: &mut Lane, reader: TrieRead, reads: &StoreRead, shelf: &Shelf<AccountValue>, depth: usize, top: usize, overlay: &[AccountOverlay], work: &AccountWork) -> Result<TrieDone<AccountValue>, Error> {
    let mut done = TrieDone::new();
    let mut overlay = overlay.get(work.first..work.last).ok_or(Error::Corrupt)?.to_vec();
    hash_accounts(lane, reads, shelf, depth, overlay.as_mut_slice(), work.early.as_slice(), &mut done)?;
    done.overlay = overlay;
    if work.items.is_empty() && done.miss.is_none() {
        done = climb_accounts(lane, reader, depth, top, done)?;
    }
    settle(shelf, work.early.as_slice(), &mut done)?;
    Ok(done)
}

pub fn run_accounts(lane: &mut Lane, reader: TrieRead, reads: &StoreRead, shelf: &Shelf<AccountValue>, depth: usize, top: usize, overlay: &[AccountOverlay], work: &AccountWork) -> Result<TrieDone<AccountValue>, Error> {
    let mut done = TrieDone::new();
    let mut overlay = overlay.get(work.first..work.last).ok_or(Error::Corrupt)?.to_vec();
    hash_accounts(lane, reads, shelf, depth, overlay.as_mut_slice(), work.items.as_slice(), &mut done)?;
    done.overlay = overlay;
    if done.miss.is_some() {
        return Ok(done);
    }
    if !work.ready.is_empty() {
        done.writes.extend_from_slice(work.ready.as_slice());
        done.writes.sort_unstable_by_key(|write| write.index);
    }
    let mut done = climb_accounts(lane, reader, depth, top, done)?;
    settle(shelf, work.items.as_slice(), &mut done)?;
    Ok(done)
}

pub fn join_tops<V: LeafValue>(lane: &mut Lane, reader: TrieRead, parts: &[TrieDone<V>], depth: usize, top: usize) -> TrieDone<V> {
    let mut done = TrieDone::new();
    if depth > MAX_DEPTH || top > depth {
        done.error = Some(trie::Error::InvalidNode);
        return done;
    }
    let mut writes: Vec<Write> = Vec::new();
    let mut ranges = [(0usize, 0usize); MAX_DEPTH + 1];
    let mut level = depth;
    loop {
        let first = writes.len();
        for part in parts.iter() {
            let Some(&range) = part.ranges.get(level) else {
                done.error = Some(trie::Error::InvalidNode);
                return done;
            };
            if !append_range(&mut writes, part.writes.as_slice(), range) {
                done.error = Some(trie::Error::InvalidNode);
                return done;
            }
        }
        if let Some(slot) = ranges.get_mut(level) {
            *slot = (first, writes.len());
        } else {
            done.error = Some(trie::Error::InvalidNode);
            return done;
        }
        if level == top {
            break;
        }
        level -= 1;
    }
    if top == 0 {
        done.ranges = ranges;
        done.writes = writes;
        return done;
    }
    let Some(climb) = Climb::for_join(Reader(reader), ranges, depth, top, writes) else {
        done.error = Some(trie::Error::InvalidNode);
        return done;
    };
    let mut climbs = vec![climb];
    if !climb_all(&mut lane.nodes, &mut lane.jobs, &mut lane.scratch, climbs.as_mut_slice()) {
        let mut failed = TrieDone::new();
        failed.error = Some(trie::Error::InvalidNode);
        return failed;
    }
    let mut dones = vec![done];
    if finish_climbs(climbs, dones.as_mut_slice(), &[0usize]).is_err() {
        let mut failed = TrieDone::new();
        failed.error = Some(trie::Error::InvalidNode);
        return failed;
    }
    match dones.pop() {
        Some(done) => done,
        None => {
            let mut failed = TrieDone::new();
            failed.error = Some(trie::Error::InvalidNode);
            failed
        }
    }
}

pub struct Split {
    pub low: usize,
    pub high: usize,
    pub writes: Vec<Write>,
    pub miss: Option<Miss>,
    pub wrong: bool,
    pub scanned: u64,
    pub hashed: u64,
    pub nodes: u64,
}

pub fn split_close<V: LeafValue>(strip: &mut Strip<V>, reader: &TrieRead, depth: usize, low: usize, high: usize, open: usize, scanned: u64) -> Split {
    match split_close_core(strip, &Reader(*reader), depth, low, high, open) {
        Some((writes, wrong, hashed, nodes)) => Split { low, high, writes, miss: None, wrong, scanned, hashed, nodes },
        None => Split { low, high, writes: Vec::new(), miss: None, wrong: true, scanned, hashed: 0, nodes: 0 },
    }
}

pub fn run_split(lane: &mut Lane, reader: &TrieRead, reads: &StoreRead, owner: Option<&[u8; 32]>, depth: usize, low: usize, high: usize) -> Split {
    let Some(last) = high.checked_sub(1) else {
        return Split { low, high, writes: Vec::new(), miss: None, wrong: true, scanned: 0, hashed: 0, nodes: 0 };
    };
    let start = prefix_start(low, depth);
    let end = prefix_end(last, depth);
    let mut open = low * 16;
    let mut scanned = 0u64;
    let found = match owner {
        Some(account) => {
            let strip = &mut lane.slots;
            strip.clear();
            reads.scan_storage(account, &start, end.as_ref(), |key, value| {
                scanned += 1;
                split_leaf(strip, depth, &mut open, key, value);
                true
            })
        }
        None => {
            let strip = &mut lane.accounts;
            strip.clear();
            reads.scan_accounts(&start, end.as_ref(), |key, value| {
                scanned += 1;
                split_leaf(strip, depth, &mut open, key, *value);
                true
            })
        }
    };
    if let Err(miss) = found {
        return Split { low, high, writes: Vec::new(), miss: Some(miss), wrong: false, scanned: 0, hashed: 0, nodes: 0 };
    }
    match owner {
        Some(_) => split_close(&mut lane.slots, reader, depth, low, high, open, scanned),
        None => split_close(&mut lane.accounts, reader, depth, low, high, open, scanned),
    }
}

#[derive(Clone, Copy)]
pub struct Beside<'a> {
    pub reader: TrieRead<'a>,
    pub shelf: &'a Shelf<AccountValue>,
    pub depth: usize,
    pub top: usize,
    pub overlay: &'a [AccountOverlay],
    pub work: &'a [AccountWork],
    pub turn: &'a [usize],
}

pub enum Batch<'a> {
    Storage { readers: &'a [Option<TrieRead<'a>>], shelf: &'a Shelf<U256>, slots: &'a [SlotChange], work: &'a [TrieWork], packs: &'a [(usize, usize)], beside: Option<Beside<'a>> },
    Accounts { reader: TrieRead<'a>, shelf: &'a Shelf<AccountValue>, depth: usize, top: usize, overlay: &'a [AccountOverlay], work: &'a [AccountWork], late: &'a [usize] },
    Split { reader: TrieRead<'a>, owner: Option<&'a [u8; 32]>, depth: usize, chunks: &'a [(usize, usize)] },
}

pub enum Done {
    Storage(TrieDone<U256>),
    Accounts(TrieDone<AccountValue>),
    Split(Split),
}

fn run_one(lane: &mut Lane, reads: &StoreRead, batch: &Batch, at: usize, out: &mut Vec<(usize, Done)>) -> Result<(), Error> {
    match batch {
        Batch::Storage { readers, shelf, slots, work, packs, beside } => match (packs.get(at), beside) {
            (Some((low, high)), _) => out.extend(run_storage(lane, readers, reads, shelf, slots, work, *low, *high)?),
            (None, Some(side)) => {
                let offset = at.checked_sub(packs.len()).ok_or(Error::Corrupt)?;
                let &task = side.turn.get(offset).ok_or(Error::Corrupt)?;
                let item = side.work.get(task).ok_or(Error::Corrupt)?;
                out.push((work.len() + task, Done::Accounts(run_early(lane, side.reader, reads, side.shelf, side.depth, side.top, side.overlay, item)?)));
            }
            (None, None) => return Err(Error::Corrupt),
        },
        Batch::Accounts { reader, shelf, depth, top, overlay, work, late } => {
            let &task = late.get(at).ok_or(Error::Corrupt)?;
            let item = work.get(task).ok_or(Error::Corrupt)?;
            out.push((task, Done::Accounts(run_accounts(lane, *reader, reads, shelf, *depth, *top, overlay, item)?)));
        }
        Batch::Split { reader, owner, depth, chunks } => {
            let &(low, high) = chunks.get(at).ok_or(Error::Corrupt)?;
            out.push((at, Done::Split(run_split(lane, reader, reads, *owner, *depth, low, high))));
        }
    }
    Ok(())
}

fn batch_len(batch: &Batch) -> usize {
    match batch {
        Batch::Storage { packs, beside, .. } => packs.len() + beside.map_or(0, |side| side.turn.len()),
        Batch::Accounts { late, .. } => late.len(),
        Batch::Split { chunks, .. } => chunks.len(),
    }
}

pub fn drain(lane: &mut Lane, reads: &StoreRead, batch: &Batch, next: &AtomicUsize) -> Result<Vec<(usize, Done)>, Error> {
    let mut out: Vec<(usize, Done)> = Vec::new();
    let total = batch_len(batch);
    loop {
        let at = next.fetch_add(1, Memory::Relaxed);
        if at >= total {
            return Ok(out);
        }
        run_one(lane, reads, batch, at, &mut out)?;
    }
}
