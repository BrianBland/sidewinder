use crate::memo::{Leaf, LeafValue, MemoKey, Shelf, cell_key};
use crate::state::Error;
use crate::strip::Strip;
use crate::subtrie::{prefix_end, prefix_start, MAX_DEPTH, TAG_EMPTY};
use coil::changes::SlotChange;
use coil::frontier::TrieRead;
use coil::view::{Cursor, Miss, StoreRead};
use coil::{AccountValue, Leaves};
use roots::lanes::{Climb, Desk, FrontierRead, Merge};
use std::sync::atomic::{AtomicUsize, Ordering as Memory};
use u256::U256;

pub use roots::lanes::{AccountEntry, Change, Span, Wanted, Write};

const WINDOW: usize = 1 << 14;
const LARGE: u64 = 1 << 16;

#[derive(Clone, Copy)]
pub enum Tops<'a> {
    Blank,
    Arena(TrieRead<'a>),
}

impl FrontierRead for Tops<'_> {
    fn get(&self, level: usize, index: usize) -> (u8, [u8; 32]) {
        let Tops::Arena(trie) = self else { return (TAG_EMPTY, [0u8; 32]) };
        let (tag, bytes) = trie.get(level, index);
        match bytes.first_chunk::<32>() {
            Some(bytes) => (tag, *bytes),
            None => {
                trie.trip_fault();
                (TAG_EMPTY, [0u8; 32])
            }
        }
    }

    fn children(&self, level: usize, index: usize, tags: &mut [u8; 16], refs: &mut [u8; 512]) {
        tags.fill(TAG_EMPTY);
        refs.fill(0);
        let Tops::Arena(trie) = self else { return };
        let (some, bytes) = trie.children(level, index);
        match (some.first_chunk::<16>(), bytes.first_chunk::<512>()) {
            (Some(some), Some(bytes)) => {
                *tags = *some;
                *refs = *bytes;
            }
            _ => trie.trip_fault(),
        }
    }
}

pub enum Reads<'a, 'b> {
    View(&'a StoreRead<'b>),
    Store(&'a mut dyn Leaves),
}

pub enum Halt {
    Away,
    Large,
    Failed(Error),
}

impl From<Miss> for Halt {
    fn from(miss: Miss) -> Halt {
        match miss {
            Miss::Need(_) | Miss::Either { .. } | Miss::Passed { .. } => Halt::Away,
            Miss::Corrupt => Halt::Failed(Error::Corrupt),
        }
    }
}

impl From<coil::Error> for Halt {
    fn from(error: coil::Error) -> Halt {
        Halt::Failed(Error::Store(error))
    }
}

pub struct Shelves {
    accounts: Shelf<AccountValue>,
    slots: Shelf<U256>,
}

impl Shelves {
    pub fn new(budget: usize) -> Shelves {
        Shelves { accounts: Shelf::new(budget / 3), slots: Shelf::new(budget / 3 * 2) }
    }

    pub fn trim(&self) {
        self.accounts.trim();
        self.slots.trim();
    }
}

pub trait Kind: LeafValue + 'static {
    type Change: Change<Self> + 'static;
    fn account(owner: &[u8; 32]) -> Option<&[u8; 32]>;
    fn scan<F: FnMut(&[u8; 32], Self) -> bool>(reads: &mut Reads, owner: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, visit: F) -> Result<(), Halt>;
    fn strip(lane: &mut Lane) -> &mut Strip<Self>;
    fn shelf(shelves: &Shelves) -> &Shelf<Self>;
}

impl Kind for AccountValue {
    type Change = AccountEntry;

    fn account(_owner: &[u8; 32]) -> Option<&[u8; 32]> {
        None
    }

    fn scan<F: FnMut(&[u8; 32], Self) -> bool>(reads: &mut Reads, _owner: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Halt> {
        match reads {
            Reads::View(view) => view.scan_accounts(&mut Cursor::new(start), end, |key, value| visit(key, *value)).map_err(Halt::from),
            Reads::Store(store) => store.scan_accounts(start, end, &mut |key, value| visit(key, *value)).map_err(Halt::from),
        }
    }

    fn strip(lane: &mut Lane) -> &mut Strip<Self> {
        &mut lane.accounts
    }

    fn shelf(shelves: &Shelves) -> &Shelf<Self> {
        &shelves.accounts
    }
}

impl Kind for U256 {
    type Change = SlotChange;

    fn account(owner: &[u8; 32]) -> Option<&[u8; 32]> {
        Some(owner)
    }

    fn scan<F: FnMut(&[u8; 32], Self) -> bool>(reads: &mut Reads, owner: &[u8; 32], start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Halt> {
        match reads {
            Reads::View(view) => view.scan_storage(owner, &mut Cursor::new(start), end, visit).map_err(Halt::from),
            Reads::Store(store) => store.scan_storage(owner, start, end, &mut visit).map_err(Halt::from),
        }
    }

    fn strip(lane: &mut Lane) -> &mut Strip<Self> {
        &mut lane.slots
    }

    fn shelf(shelves: &Shelves) -> &Shelf<Self> {
        &shelves.slots
    }
}

pub struct Lane {
    pub slots: Strip<U256>,
    pub accounts: Strip<AccountValue>,
    desk: Desk,
}

impl Lane {
    pub fn new() -> Lane {
        Lane { slots: Strip::new(), accounts: Strip::new(), desk: Desk::new() }
    }

    pub fn is_broken(&self) -> bool {
        self.slots.is_broken() || self.accounts.is_broken()
    }

    fn hashed(&self) -> (u64, u64) {
        (self.slots.leaves_hashed + self.accounts.leaves_hashed, self.slots.nodes_hashed + self.accounts.nodes_hashed + self.desk.nodes_hashed)
    }
}

#[derive(Clone, Copy)]
pub enum Kept {
    Never,
    Whole,
    Cells { trie: u32, generation: u32 },
}

pub struct Part<'a, V: Kind> {
    pub slot: usize,
    pub owner: [u8; 32],
    pub kept: Kept,
    pub tops: Tops<'a>,
    pub depth: usize,
    pub from: usize,
    pub top: usize,
    pub changes: &'a [V::Change],
    pub spans: Vec<Span>,
    pub ready: Vec<Write>,
}

impl<V: Kind> Part<'_, V> {
    pub fn memo_key(&self, span: &Span) -> Option<MemoKey> {
        match self.kept {
            Kept::Never => None,
            Kept::Whole => Some(self.owner),
            Kept::Cells { trie, generation } => Some(cell_key(trie, generation, self.depth, span.from)),
        }
    }

    pub fn cell(&self, cell: usize) -> Span {
        let low = self.changes.partition_point(|change| crate::subtrie::prefix_of(change.key(), self.depth) < cell);
        let high = self.changes.partition_point(|change| crate::subtrie::prefix_of(change.key(), self.depth) <= cell);
        Span { from: cell, to: cell + 1, low, high }
    }

    pub fn weight(&self) -> usize {
        let each = if let Kept::Whole = self.kept { 48 } else { 8 };
        self.spans.iter().map(|span| each + span.high - span.low).sum()
    }
}

pub struct Folded<V: LeafValue> {
    pub writes: Vec<Write>,
    pub top_at: usize,
    pub before: u64,
    pub after: u64,
    pub olds: Vec<(usize, Option<V>)>,
}

impl<V: LeafValue> Folded<V> {
    fn new() -> Folded<V> {
        Folded { writes: Vec::new(), top_at: 0, before: 0, after: 0, olds: Vec::new() }
    }

    pub fn tops(&self) -> Result<&[Write], Error> {
        self.writes.get(self.top_at..).ok_or(Error::Corrupt)
    }

    pub fn absorb(&mut self, early: &Folded<V>) {
        self.before += early.before;
        self.after += early.after;
        self.olds.extend_from_slice(early.olds.as_slice());
    }
}

pub enum Outcome<V: LeafValue> {
    Folded(Folded<V>),
    Away(usize),
    Large,
}

#[derive(Clone, Copy, Default)]
pub struct Tally {
    pub cells: u64,
    pub hits: u64,
    pub scanned: u64,
    pub rehung: u64,
    pub leaves_hashed: u64,
    pub nodes_hashed: u64,
}

impl Tally {
    pub fn absorb(&mut self, other: &Tally) {
        self.cells += other.cells;
        self.hits += other.hits;
        self.scanned += other.scanned;
        self.rehung += other.rehung;
        self.leaves_hashed += other.leaves_hashed;
        self.nodes_hashed += other.nodes_hashed;
    }
}

struct Laid {
    part: usize,
    range: usize,
    cells: usize,
    first: usize,
    keep: Option<MemoKey>,
}

struct Rehung {
    climb: usize,
    at: usize,
    range: usize,
}

struct Work<V: LeafValue> {
    outcome: Outcome<V>,
    fresh: Vec<(MemoKey, Vec<Leaf<V>>)>,
    tally: Tally,
}

struct Bench<'a, 'b, 'c, 'd, V: Kind> {
    lane: &'a mut Lane,
    reads: Reads<'d, 'b>,
    shelves: &'a Shelves,
    parts: &'a [Part<'c, V>],
    works: Vec<Work<V>>,
    laid: Vec<Laid>,
}

impl<V: Kind> Bench<'_, '_, '_, '_, V> {
    fn lay(&mut self, part: usize, span: &Span, base: usize, olds: &mut Vec<(usize, Option<V>)>) -> Result<(Laid, Tally, (u64, u64)), Halt> {
        let job = self.parts.get(part).ok_or(Halt::Failed(Error::Corrupt))?;
        let strip = V::strip(self.lane);
        let shelf = V::shelf(self.shelves);
        let range = strip.ranges();
        let key = job.memo_key(span);
        let held = key.as_ref().and_then(|key| shelf.get(key));
        let mut merge = Merge::new(strip, job.changes, span, job.depth, base, olds);
        let mut room = if let Kept::Whole = job.kept { LARGE } else { u64::MAX };
        match &held {
            Some(leaves) => leaves.iter().for_each(|leaf| merge.leaf(*leaf)),
            None => {
                let end = span.to.checked_sub(1).and_then(|last| prefix_end(last, job.depth));
                let scanned = V::scan(&mut self.reads, &job.owner, &prefix_start(span.from, job.depth), end.as_ref(), |key, value| {
                    merge.leaf(Leaf::fresh(*key, value));
                    room -= 1;
                    room > 0
                });
                if let Err(halt) = scanned.and(if room == 0 { Err(Halt::Large) } else { Ok(()) }) {
                    merge.abandon();
                    return Err(halt);
                }
            }
        }
        let (before, after) = merge.finish();
        let hit = held.is_some();
        let tally = Tally { cells: 1, hits: (hit && before > 0) as u64, scanned: if hit { 0 } else { before }, ..Tally::default() };
        let keep = key.filter(|key| hit || shelf.worth_keeping(key));
        Ok((Laid { part, range, cells: span.to - span.from, first: span.from, keep }, tally, (before, after)))
    }

    fn lay_parts(&mut self) -> Result<(), Error> {
        let parts = self.parts;
        for (at, part) in parts.iter().enumerate() {
            self.works.push(Work { outcome: Outcome::Folded(Folded::new()), fresh: Vec::new(), tally: Tally::default() });
            let mut olds = Vec::new();
            for span in part.spans.iter() {
                let laid = self.lay(at, span, part.depth, &mut olds);
                let work = self.works.get_mut(at).ok_or(Error::Corrupt)?;
                match (laid, &mut work.outcome) {
                    (Ok((laid, tally, (before, after))), Outcome::Folded(folded)) => {
                        folded.before += before;
                        folded.after += after;
                        work.tally.absorb(&tally);
                        self.laid.push(laid);
                    }
                    (Err(Halt::Away), _) => {
                        work.outcome = Outcome::Away(span.from);
                        break;
                    }
                    (Err(Halt::Large), _) => {
                        work.outcome = Outcome::Large;
                        break;
                    }
                    (Err(Halt::Failed(error)), _) => return Err(error),
                    (Ok(_), Outcome::Away(_) | Outcome::Large) => return Err(Error::Corrupt),
                }
                if V::strip(self.lane).open() >= WINDOW {
                    self.hash()?;
                }
            }
            if let Some(Work { outcome: Outcome::Folded(folded), .. }) = self.works.get_mut(at) {
                folded.olds = olds;
            }
        }
        self.hash()
    }

    fn hash(&mut self) -> Result<(), Error> {
        let strip = V::strip(self.lane);
        if !strip.hash() {
            return Err(Error::Corrupt);
        }
        for laid in std::mem::take(&mut self.laid) {
            let depth = self.parts.get(laid.part).ok_or(Error::Corrupt)?.depth;
            let work = self.works.get_mut(laid.part).ok_or(Error::Corrupt)?;
            let Outcome::Folded(folded) = &mut work.outcome else { continue };
            for at in 0..laid.cells {
                let cell = strip.root(laid.range + at).ok_or(Error::Corrupt)?;
                folded.writes.push(Write::of(depth, laid.first + at, &cell));
            }
            if let Some(key) = laid.keep {
                work.fresh.push((key, strip.leaves(laid.range).ok_or(Error::Corrupt)?));
            }
        }
        strip.clear();
        Ok(())
    }

    fn climb(&mut self) -> Result<(), Error> {
        let mut climbs: Vec<Climb<Tops>> = Vec::new();
        let mut owners: Vec<usize> = Vec::new();
        for (at, (part, work)) in self.parts.iter().zip(self.works.iter_mut()).enumerate() {
            let Outcome::Folded(folded) = &mut work.outcome else { continue };
            if !part.ready.is_empty() {
                folded.writes.extend_from_slice(part.ready.as_slice());
                folded.writes.sort_unstable_by_key(|write| write.index);
            }
            if part.top < part.from {
                climbs.push(Climb::new(part.tops, part.depth, part.from, part.top, std::mem::take(&mut folded.writes)).ok_or(Error::Corrupt)?);
                owners.push(at);
            }
        }
        if climbs.is_empty() {
            return Ok(());
        }
        for level in (0..MAX_DEPTH).rev() {
            if !self.lane.desk.climb(climbs.as_mut_slice(), level) {
                return Err(Error::Corrupt);
            }
            self.rehang(climbs.as_mut_slice(), owners.as_slice())?;
        }
        for (climb, owner) in climbs.into_iter().zip(owners) {
            if let Outcome::Folded(folded) = &mut self.works.get_mut(owner).ok_or(Error::Corrupt)?.outcome {
                (folded.writes, folded.top_at) = climb.into_writes();
            }
        }
        Ok(())
    }

    fn rehang(&mut self, climbs: &mut [Climb<Tops>], owners: &[usize]) -> Result<(), Error> {
        let mut hung: Vec<Rehung> = Vec::new();
        for (index, climb) in climbs.iter_mut().enumerate() {
            for hang in std::mem::take(&mut climb.hangs) {
                let owner = *owners.get(index).ok_or(Error::Corrupt)?;
                let span = self.parts.get(owner).ok_or(Error::Corrupt)?.cell(hang.cell);
                let laid = self.lay(owner, &span, hang.base, &mut Vec::new());
                let work = self.works.get_mut(owner).ok_or(Error::Corrupt)?;
                match laid {
                    Ok((laid, some, _)) => {
                        hung.push(Rehung { climb: index, at: hang.at, range: laid.range });
                        work.tally.scanned += some.scanned;
                        work.tally.rehung += 1;
                    }
                    Err(Halt::Away) => {
                        work.outcome = Outcome::Away(hang.cell);
                        climb.stop();
                        break;
                    }
                    Err(Halt::Large) => return Err(Error::Corrupt),
                    Err(Halt::Failed(error)) => return Err(error),
                }
            }
        }
        if hung.is_empty() {
            return Ok(());
        }
        let strip = V::strip(self.lane);
        if !strip.hash() {
            return Err(Error::Corrupt);
        }
        for one in hung {
            let cell = strip.root(one.range).filter(|cell| !cell.node.is_empty()).ok_or(Error::Corrupt)?;
            if !climbs.get_mut(one.climb).is_some_and(|climb| climb.place(one.at, &cell.node)) {
                return Err(Error::Corrupt);
            }
        }
        strip.clear();
        Ok(())
    }
}

pub fn run_parts<V: Kind>(lane: &mut Lane, reads: Reads, shelves: &Shelves, parts: &[Part<V>], tally: &mut Tally) -> Result<Vec<(usize, Outcome<V>)>, Error> {
    let (leaves, nodes) = lane.hashed();
    V::strip(lane).clear();
    let mut bench = Bench { lane, reads, shelves, parts, works: Vec::with_capacity(parts.len()), laid: Vec::new() };
    bench.lay_parts()?;
    bench.climb()?;
    let (all_leaves, all_nodes) = bench.lane.hashed();
    tally.leaves_hashed += all_leaves - leaves;
    tally.nodes_hashed += all_nodes - nodes;
    if bench.works.len() != parts.len() {
        return Err(Error::Corrupt);
    }
    let mut out = Vec::with_capacity(parts.len());
    for (part, work) in parts.iter().zip(bench.works) {
        if let Outcome::Folded(_) = &work.outcome {
            tally.absorb(&work.tally);
            for (key, leaves) in work.fresh {
                V::shelf(shelves).put(key, leaves);
            }
        }
        out.push((part.slot, work.outcome));
    }
    Ok(out)
}

pub struct Batch<'a> {
    pub storage: Vec<Part<'a, U256>>,
    pub packs: Vec<(usize, usize)>,
    pub accounts: Vec<Part<'a, AccountValue>>,
    pub shelves: &'a Shelves,
}

impl Batch<'_> {
    pub fn len(&self) -> usize {
        self.packs.len() + self.accounts.len()
    }

    fn run(&self, lane: &mut Lane, reads: &StoreRead, at: usize, done: &mut Done) -> Result<(), Error> {
        if let Some(&(low, high)) = self.packs.get(at) {
            let parts = self.storage.get(low..high).ok_or(Error::Corrupt)?;
            done.storage.extend(run_parts(lane, Reads::View(reads), self.shelves, parts, &mut done.tally)?);
        } else {
            let part = at.checked_sub(self.packs.len()).and_then(|at| self.accounts.get(at)).ok_or(Error::Corrupt)?;
            done.accounts.extend(run_parts(lane, Reads::View(reads), self.shelves, std::slice::from_ref(part), &mut done.tally)?);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Done {
    pub storage: Vec<(usize, Outcome<U256>)>,
    pub accounts: Vec<(usize, Outcome<AccountValue>)>,
    pub tally: Tally,
}

impl Done {
    pub fn absorb(&mut self, other: Done) {
        self.storage.extend(other.storage);
        self.accounts.extend(other.accounts);
        self.tally.absorb(&other.tally);
    }
}

pub fn drain(lane: &mut Lane, reads: &StoreRead, batch: &Batch, next: &AtomicUsize) -> Result<Done, Error> {
    let mut done = Done::default();
    loop {
        let at = next.fetch_add(1, Memory::Relaxed);
        if at >= batch.len() {
            return Ok(done);
        }
        batch.run(lane, reads, at, &mut done)?;
    }
}
