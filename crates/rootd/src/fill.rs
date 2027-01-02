use crate::lanes::{Done, Lane, Tally, Tops, Write};
use crate::state::{Error, RootState};
use crate::subtrie::{depth_for, prefix_end, prefix_start, root_of, root_of_ref, MAX_DEPTH};
use crate::subtries::{Account, Subtries, Word};
use crate::table::TrieState;
use coil::codec::{decode_account, inline_blob, Home};
use coil::frontier::Fresh;
use coil::page::Entry;
use coil::roster::ACCOUNTS;
use coil::view::{head, packed_words, Cursor, Miss, StoreRead};
use coil::{AccountValue, Bulk, Leaves, Stream, EMPTY_STORAGE_ROOT};
use roots::lanes::{Climb, Desk, Hang};
use std::collections::{BTreeMap, VecDeque};
use std::ops::{Range, RangeInclusive};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use sys::time::monotonic_nanos;
use u256::U256;

const FRAMES: usize = 1024;
const COUNTED_PAGES: usize = if cfg!(test) { 6 } else { 512 };
const SAMPLED_PAGES: usize = if cfg!(test) { 3 } else { 128 };
const PIECE_LEAVES: u64 = if cfg!(test) { 64 } else { 1 << 15 };
const SETTLED_CELLS: usize = 1 << 12;
const GAPS_AT_ONCE: usize = 1 << 10;
const ZERO_KEY: [u8; 32] = [0u8; 32];

pub type Owner = Option<[u8; 32]>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Gap {
    Chunk(Owner, usize),
    Trie(Owner),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Storages {
    Built,
    Noted,
    Kept,
}

#[derive(Clone, Copy)]
enum Source<'f> {
    Stored(u32),
    Packed(&'f [([u8; 32], U256)]),
}

#[derive(Clone, Copy)]
struct Trie<'f> {
    owner: Owner,
    source: Source<'f>,
    root: Option<[u8; 32]>,
    depth: usize,
}

#[derive(Default)]
struct Gathered {
    pieces: usize,
    leaves: u64,
    tops: Vec<Write>,
}

struct Kept {
    state: TrieState,
    cells: Option<Fresh>,
}

enum Above {
    Nothing,
    Chunk { level: usize, index: usize },
}

struct Large<'f> {
    trie: Trie<'f>,
    above: Above,
    level: usize,
    kept: Kept,
    gathered: Mutex<Gathered>,
}

enum Goal<'p> {
    Whole(Trie<'p>),
    Piece(&'p Large<'p>),
}

struct Laid<'p> {
    goal: Goal<'p>,
    first: usize,
    cells: Range<usize>,
    leaves: u64,
}

enum Step<'p> {
    Whole(Trie<'p>, u32),
    Sample(Trie<'p>, u32, [u8; 32]),
    Piece(&'p Large<'p>, usize),
}

struct Plan<'p, 'a> {
    roots: &'p Mutex<&'a mut RootState>,
    storages: Storages,
    larges: &'p [Large<'p>],
    tries: &'p [Trie<'p>],
    next: Mutex<(usize, usize)>,
    found: Mutex<Vec<(Trie<'static>, u64)>>,
    failed: AtomicBool,
    stop: &'p (dyn Fn() -> bool + Sync),
}

struct Span<'f> {
    trie: Trie<'f>,
    cells: Range<usize>,
    base: usize,
}

pub struct Filler {
    bulk: Bulk,
    subtries: Subtries,
    inline: Subtries,
}

impl Filler {
    fn new() -> Result<Filler, Error> {
        Ok(Filler { bulk: Bulk::new(FRAMES)?, subtries: Subtries::new(), inline: Subtries::new() })
    }
}

pub(crate) fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

fn cell_of(key: &[u8; 32], depth: usize) -> usize {
    (head(key) >> 32 >> (32 - 4 * depth as u32)) as usize
}

fn check(root: [u8; 32], expected: Option<[u8; 32]>) -> Result<(), Error> {
    if expected.is_some_and(|expected| expected != root) { Err(Error::RootMismatch) } else { Ok(()) }
}

fn cut(count: u64, levels: usize) -> usize {
    (0..levels).find(|level| count >> (4 * level) as u32 <= PIECE_LEAVES).unwrap_or(levels)
}

impl RootState {
    fn keep(&mut self, wanted: usize, count: u64) -> Result<Kept, Error> {
        let depth = self.arena.reach(wanted, 0);
        self.stats.refused += (depth < wanted) as u64;
        if depth == 0 {
            return Ok(Kept { state: TrieState { depth, id: 0, count }, cells: None });
        }
        let id = self.arena.alloc(depth, depth)?;
        Ok(Kept { state: TrieState { depth, id, count }, cells: Some(self.arena.frontier.fresh(id)) })
    }
}

impl<'f> Large<'f> {
    fn fresh(roots: &mut RootState, trie: Trie<'f>, count: u64) -> Result<Large<'f>, Error> {
        let kept = roots.keep(depth_for(count, roots.config.leaves_of(&trie.owner)), 0)?;
        let depth = kept.state.depth;
        Ok(Large { trie: Trie { depth, ..trie }, above: Above::Nothing, level: cut(count, depth), kept, gathered: Mutex::default() })
    }

    fn chunk(roots: &RootState, owner: Owner, index: usize, source: Source<'f>) -> Large<'f> {
        let state = roots.state_of(&owner);
        let known = roots.arena.frontier.known(state.id);
        let trie = Trie { owner, source, root: None, depth: state.depth };
        let level = known + cut(state.count >> (4 * known) as u32, state.depth.saturating_sub(known));
        Large { trie, above: Above::Chunk { level: known, index }, level, kept: Kept { state, cells: Some(roots.arena.frontier.fresh(state.id)) }, gathered: Mutex::default() }
    }

    fn top(&self) -> (usize, usize) {
        match self.above {
            Above::Nothing => (0, 0),
            Above::Chunk { level, index } => (level, index),
        }
    }

    fn pieces(&self) -> Range<usize> {
        let (level, index) = self.top();
        let width = 4 * (self.level - level);
        index << width..(index + 1) << width
    }

    fn write(&self, writes: &[Write], levels: RangeInclusive<usize>) {
        if let Some(cells) = self.kept.cells.as_ref().map(Fresh::cells) {
            writes.iter().filter(|write| levels.contains(&write.level) && write.level <= cells.depth()).for_each(|write| cells.put(write.level, write.index, write.tag, &write.bytes));
        }
    }

    fn close(&self, roots: &mut RootState, top: &Write, leaves: u64) -> Result<(), Error> {
        let root = root_of_ref(top.tag, &top.bytes);
        match self.above {
            Above::Nothing => {
                check(root, self.trie.root)?;
                self.write(std::slice::from_ref(top), 0..=0);
                if self.trie.owner.is_none() {
                    roots.root = root;
                }
                roots.keep_track(&self.trie.owner, TrieState { count: leaves, ..self.kept.state })?;
            }
            Above::Chunk { level, index } => {
                let known = roots.arena.read(self.kept.state.id, level, index);
                let holds = if level == 0 { root == root_of_ref(known.tag, &known.bytes) } else { known == *top };
                if !holds {
                    return Err(Error::RootMismatch);
                }
                roots.arena.frontier.arrived(self.kept.state.id, index);
                roots.stats.fills += 1;
            }
        }
        roots.note_shape(&self.trie.owner);
        Ok(())
    }
}

impl<'p> Plan<'p, '_> {
    fn claim(&self, reads: &StoreRead<'_>) -> Option<Step<'p>> {
        let mut next = held(&self.next);
        if self.failed.load(Ordering::Relaxed) || (next.0 > 0 && next.1 == 0 && (self.stop)()) {
            return None;
        }
        let Some(large) = self.larges.get(next.0) else {
            let trie = self.tries.get(next.0 - self.larges.len())?;
            next.0 += 1;
            return step_of(*trie, reads);
        };
        let pieces = large.pieces();
        let piece = pieces.start + next.1;
        *next = if piece + 1 < pieces.end { (next.0, next.1 + 1) } else { (next.0 + 1, 0) };
        Some(Step::Piece(large, piece))
    }

    fn work(&self, lane: &mut Lane, reads: &StoreRead<'_>) -> Result<Done, Error> {
        let done = Work::run(lane, self, reads);
        self.failed.fetch_or(done.is_err(), Ordering::Relaxed);
        Ok(Done { tally: done?, ..Done::default() })
    }

    fn keep(&self, trie: &Trie<'p>, writes: &[Write], tops: &[Write], leaves: u64) -> Result<(), Error> {
        let top = tops.first().ok_or(Error::Corrupt)?;
        check(root_of_ref(top.tag, &top.bytes), trie.root)?;
        let kept = held(self.roots).keep(trie.depth, leaves)?;
        let whole = Large { trie: *trie, above: Above::Nothing, level: 0, kept, gathered: Mutex::default() };
        whole.write(writes, 1..=MAX_DEPTH);
        whole.close(&mut held(self.roots), top, leaves)
    }
}

fn step_of<'p>(trie: Trie<'p>, reads: &StoreRead<'_>) -> Option<Step<'p>> {
    let Source::Stored(storage) = trie.source else { return None };
    Some(sample_end(reads, storage).map_or(Step::Whole(trie, storage), |end| Step::Sample(trie, storage, end)))
}

fn sample_end(reads: &StoreRead<'_>, storage: u32) -> Option<[u8; 32]> {
    reads.places(storage, &ZERO_KEY, None).nth(COUNTED_PAGES)?;
    reads.places(storage, &ZERO_KEY, None).nth(SAMPLED_PAGES).map(|place| prefix_start((place.lower() >> 32) as usize, 8))
}

fn count(stream: &mut Stream<'_, '_>, storage: u32, end: Option<&[u8; 32]>) -> Result<u64, Error> {
    let seen = stream.count(storage, &ZERO_KEY, end)?;
    let Some(end) = end else { return Ok(seen) };
    stream.scan(storage, &ZERO_KEY, Some(end), |_, _| Ok::<(), Error>(()))?;
    let whole = ((seen as u128) << 64) / head(end).max(1) as u128;
    Ok((whole + whole / 32).min(u64::MAX as u128) as u64)
}

enum Found {
    Gone,
    Packed(Vec<([u8; 32], U256)>),
    Stored(u32, [u8; 32]),
}

fn look_up(reads: &StoreRead<'_>, owner: &[u8; 32]) -> Result<Found, Miss> {
    let Some((value, home)) = reads.account(owner)? else { return Ok(Found::Gone) };
    let mut packed = Vec::new();
    match home {
        Home::Stored(storage) => return Ok(Found::Stored(storage, value.storage_root)),
        Home::Inline | Home::Empty => reads.scan_home(home, owner, &mut Cursor::new(&ZERO_KEY), None, |key, word| {
            packed.push((*key, word));
            true
        })?,
    }
    Ok(Found::Packed(packed))
}

fn find(store: &mut dyn Leaves, gaps: &[Gap]) -> Result<BTreeMap<[u8; 32], Found>, Error> {
    let mut owners: Vec<[u8; 32]> = gaps.iter().filter_map(|gap| match gap {
        Gap::Chunk(owner, _) | Gap::Trie(owner) => *owner,
    }).collect();
    owners.sort_unstable();
    owners.dedup();
    let mut found = BTreeMap::new();
    for some in std::iter::once(owners.as_slice()).chain(owners.chunks(1)) {
        let left: Vec<[u8; 32]> = some.iter().filter(|owner| !found.contains_key(*owner)).copied().collect();
        store.bring_each(left.len(), &mut |reads, at| {
            let owner = left.get(at).ok_or(Miss::Corrupt)?;
            found.insert(*owner, look_up(reads, owner)?);
            Ok(())
        })?;
    }
    if found.len() == owners.len() { Ok(found) } else { Err(Error::Store(coil::Error::PoolFull)) }
}

impl RootState {
    fn outline<'f>(&self, found: &'f BTreeMap<[u8; 32], Found>, gaps: &[Gap]) -> (Vec<Large<'f>>, Vec<Trie<'f>>) {
        let (mut larges, mut tries) = (Vec::new(), Vec::new());
        for gap in gaps {
            let (Gap::Chunk(owner, _) | Gap::Trie(owner)) = *gap;
            let (source, root) = match owner.map(|owner| found.get(&owner)) {
                None => (Source::Stored(ACCOUNTS), self.root),
                Some(Some(Found::Stored(storage, root))) => (Source::Stored(*storage), *root),
                Some(Some(Found::Packed(words))) => (Source::Packed(words), EMPTY_STORAGE_ROOT),
                Some(Some(Found::Gone) | None) => continue,
            };
            match *gap {
                Gap::Chunk(_, index) => larges.push(Large::chunk(self, owner, index, source)),
                Gap::Trie(_) if self.state_of(&owner).depth > 0 => {}
                Gap::Trie(_) => tries.push(Trie { owner, source, root: Some(root).filter(|_| self.storages != Storages::Kept), depth: 0 }),
            }
        }
        (larges, tries)
    }

    fn run_fill(&mut self, reads: &StoreRead<'_>, larges: &[Large<'_>], tries: &[Trie<'_>], storages: Storages, stop: &(dyn Fn() -> bool + Sync)) -> Result<usize, Error> {
        let mut crew = self.workers.lend_crew()?;
        let roots = Mutex::new(&mut *self);
        let plan = Plan { roots: &roots, storages, larges, tries, next: Mutex::default(), found: Mutex::default(), failed: AtomicBool::new(false), stop };
        let parts = larges.iter().map(|large| large.pieces().len()).sum::<usize>() + tries.len();
        let done = crew.run(parts, &|lane: &mut Lane| plan.work(lane, reads));
        let (begun, mut found) = (held(&plan.next).0, std::mem::take(&mut *held(&plan.found)));
        self.workers.give_back(crew);
        self.stats.count(&done?.tally);
        if found.is_empty() {
            return Ok(begun);
        }
        found.sort_unstable_by_key(|(trie, _)| trie.owner);
        let larges = found.into_iter().map(|(trie, count)| Large::fresh(self, trie, count)).collect::<Result<Vec<Large>, Error>>()?;
        self.run_fill(reads, &larges, &[], storages, &|| false)?;
        Ok(begun)
    }

    fn fill_while(&mut self, store: &mut dyn Leaves, gaps: &[Gap], storages: Storages, budget: Option<u64>) -> Result<Vec<Owner>, Error> {
        let found = find(store, gaps)?;
        let (larges, tries) = self.outline(&found, gaps);
        let began = monotonic_nanos();
        let late = || budget.is_some_and(|budget| monotonic_nanos() - began >= budget);
        let mut done = Err(Error::Corrupt);
        store.read(&mut |reads| done = self.run_fill(reads, &larges, &tries, storages, &late))?;
        Ok(tries.iter().skip(done?.saturating_sub(larges.len())).map(|trie| trie.owner).collect())
    }

    pub(crate) fn fill_some(&mut self, store: &mut dyn Leaves, budget: u64) -> Result<(), Error> {
        let frontier = &self.arena.frontier;
        let chunks = self.hollow.iter().flat_map(|owner| frontier.lacking(self.state_of(owner).id).map(|chunk| Gap::Chunk(*owner, chunk)));
        let mut gaps: Vec<Gap> = chunks.take(GAPS_AT_ONCE).collect();
        if gaps.is_empty() {
            gaps.extend((0..GAPS_AT_ONCE).map_while(|_| self.waiting.pop()).map(|owner| Gap::Trie(Some(owner))));
        }
        let left = self.fill_while(store, &gaps, Storages::Built, Some(budget))?;
        self.waiting.extend(left.into_iter().flatten());
        Ok(())
    }

    pub(crate) fn fill(&mut self, store: &mut dyn Leaves, mut gaps: Vec<Gap>) -> Result<(), Error> {
        gaps.sort_unstable();
        gaps.dedup();
        let storages = if self.storages == Storages::Kept { Storages::Kept } else { Storages::Noted };
        self.fill_while(store, &gaps, storages, None)?;
        Ok(())
    }

    pub(crate) fn rebuild(&mut self, store: &mut dyn Leaves, storages: Storages, block: u64) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        self.poisoned = true;
        self.arena.release(self.accounts);
        self.track_accounts(TrieState::untracked());
        self.storages = storages;
        let trie = Trie { owner: None, source: Source::Stored(ACCOUNTS), root: None, depth: 0 };
        let mut done = Err(Error::Corrupt);
        store.read(&mut |reads| done = self.run_fill(reads, &[], &[trie], storages, &|| false))?;
        let _ = done?;
        self.check_fault()?;
        self.arrive(self.root, block);
        Ok(self.root)
    }
}

struct Work<'b, 'r, 'p> {
    stream: Stream<'b, 'r>,
    subtries: &'b mut Subtries,
    inline: &'b mut Subtries,
    desk: &'b mut Desk,
    steps: VecDeque<Step<'p>>,
    inline_roots: Vec<[u8; 32]>,
    laid: Vec<Laid<'p>>,
    tally: Tally,
}

impl<'b, 'r, 'p> Work<'b, 'r, 'p> {
    fn run(lane: &'b mut Lane, plan: &Plan<'p, '_>, reads: &StoreRead<'r>) -> Result<Tally, Error> {
        if lane.filler.is_none() {
            lane.filler = Some(Filler::new()?);
        }
        let Lane { filler: Some(Filler { bulk, subtries, inline }), desk, .. } = lane else { return Err(Error::Corrupt) };
        let hashed = |subtries: &Subtries, inline: &Subtries, desk: &Desk| (subtries.leaves_hashed + inline.leaves_hashed, subtries.nodes_hashed + inline.nodes_hashed + desk.nodes_hashed);
        let before = hashed(subtries, inline, desk);
        let mut work = Work { stream: bulk.stream(reads), subtries, inline, desk, steps: VecDeque::new(), inline_roots: Vec::new(), laid: Vec::new(), tally: Tally::default() };
        work.take_steps(plan)?;
        let after = hashed(work.subtries, work.inline, work.desk);
        Ok(Tally { leaves_hashed: after.0 - before.0, nodes_hashed: after.1 - before.1, ..work.tally })
    }

    fn take_steps(&mut self, plan: &Plan<'p, '_>) -> Result<(), Error> {
        loop {
            self.claim(plan)?;
            match self.steps.pop_front() {
                None => return self.settle(plan),
                Some(Step::Whole(trie, storage)) => {
                    let leaves = held(plan.roots).config.leaves_of(&trie.owner);
                    let depth = depth_for(count(&mut self.stream, storage, None)?, leaves);
                    self.lay(Goal::Whole(Trie { depth, ..trie }), 0..1 << (4 * depth), plan)?;
                }
                Some(Step::Sample(trie, storage, end)) => {
                    let count = count(&mut self.stream, storage, Some(&end))?;
                    held(&plan.found).push((Trie { owner: trie.owner, source: Source::Stored(storage), root: trie.root, depth: 0 }, count));
                }
                Some(Step::Piece(large, piece)) => {
                    let width = 4 * (large.trie.depth - large.level);
                    self.lay(Goal::Piece(large), piece << width..(piece + 1) << width, plan)?;
                }
            }
            if self.subtries.closed() >= SETTLED_CELLS {
                self.settle(plan)?;
            }
        }
    }

    fn claim(&mut self, plan: &Plan<'p, '_>) -> Result<(), Error> {
        while self.steps.is_empty() || self.stream.is_hungry() {
            let Some(step) = plan.claim(&self.stream.reads()) else { return Ok(()) };
            self.expect(step)?;
        }
        Ok(())
    }

    fn expect(&mut self, step: Step<'p>) -> Result<(), Error> {
        match &step {
            Step::Whole(_, storage) => self.stream.expect(*storage, &ZERO_KEY, None)?,
            Step::Sample(_, storage, end) => self.stream.expect(*storage, &ZERO_KEY, Some(end))?,
            Step::Piece(large, piece) => {
                if let Source::Stored(storage) = large.trie.source {
                    self.stream.expect(storage, &prefix_start(*piece, large.level), prefix_end(*piece, large.level).as_ref())?;
                }
            }
        }
        self.steps.push_back(step);
        Ok(())
    }

    fn lay(&mut self, goal: Goal<'p>, cells: Range<usize>, plan: &Plan<'p, '_>) -> Result<(), Error> {
        let (first, from, trie) = (cells.start, self.subtries.closed(), goal.trie());
        let (inline, inline_roots, mut stored) = (&mut *self.inline, &mut self.inline_roots, Vec::new());
        let span = Span { trie, cells, base: trie.depth };
        let leaves = lay_span(&mut self.stream, self.subtries, &span, |key, value, home, entry| match home {
            _ if plan.storages == Storages::Kept => Ok(()),
            Home::Empty => check(EMPTY_STORAGE_ROOT, Some(value.storage_root)),
            Home::Stored(storage) => {
                stored.push(Trie { owner: Some(*key), source: Source::Stored(storage), root: Some(value.storage_root), depth: 0 });
                Ok(())
            }
            Home::Inline => {
                for entry in packed_words(entry.stored().and_then(inline_blob).ok_or(Error::Corrupt)?) {
                    let (key, word) = entry.ok_or(Error::Corrupt)?;
                    inline.leaf(&key, &Word(word.to_be_bytes()));
                }
                inline.close();
                inline_roots.push(value.storage_root);
                Ok(())
            }
        })?;
        self.tally.scanned += leaves;
        self.laid.push(Laid { goal, first, cells: from..self.subtries.closed(), leaves });
        if stored.is_empty() { Ok(()) } else { self.follow(stored, plan) }
    }

    fn follow(&mut self, mut stored: Vec<Trie<'p>>, plan: &Plan<'p, '_>) -> Result<(), Error> {
        let mut roots = held(plan.roots);
        stored.retain(|trie| roots.state_of(&trie.owner).depth == 0);
        if plan.storages == Storages::Noted {
            roots.waiting.extend(std::mem::take(&mut stored).into_iter().filter_map(|trie| trie.owner));
        }
        drop(roots);
        let reads = self.stream.reads();
        stored.into_iter().filter_map(|trie| step_of(trie, &reads)).try_for_each(|step| self.expect(step))
    }

    fn settle(&mut self, plan: &Plan<'p, '_>) -> Result<(), Error> {
        if !self.subtries.hash() || !self.inline.hash() {
            return Err(Error::Corrupt);
        }
        for (cell, root) in self.inline.take().iter().zip(&self.inline_roots) {
            check(root_of(&cell.node), Some(*root))?;
        }
        self.inline_roots.clear();
        let (cells, laid) = (self.subtries.take(), std::mem::take(&mut self.laid));
        let tries: Vec<Trie> = laid.iter().map(|one| one.goal.trie()).collect();
        let mut climbs = Vec::with_capacity(laid.len());
        for (one, trie) in laid.iter().zip(&tries) {
            let cells = cells.get(one.cells.clone()).ok_or(Error::Corrupt)?;
            let writes = cells.iter().enumerate().map(|(at, cell)| Write::of(trie.depth, one.first + at, cell)).collect();
            climbs.push(Climb::new(Tops::Blank, trie.depth, trie.depth, one.goal.level(), writes).ok_or(Error::Corrupt)?);
        }
        self.climb(&mut climbs, &tries)?;
        for (one, climb) in laid.into_iter().zip(climbs) {
            let (writes, top) = climb.into_writes();
            let tops = writes.get(top..).ok_or(Error::Corrupt)?;
            match one.goal {
                Goal::Whole(trie) => plan.keep(&trie, &writes, tops, one.leaves)?,
                Goal::Piece(large) => {
                    large.write(&writes, large.level + 1..=MAX_DEPTH);
                    self.gather(plan, large, one.leaves, tops)?;
                }
            }
        }
        Ok(())
    }

    fn gather(&mut self, plan: &Plan<'p, '_>, large: &'p Large<'p>, leaves: u64, tops: &[Write]) -> Result<(), Error> {
        let mut gathered = held(&large.gathered);
        gathered.pieces += 1;
        gathered.leaves += leaves;
        gathered.tops.extend_from_slice(tops);
        if gathered.pieces < large.pieces().len() {
            return Ok(());
        }
        let mut tops = std::mem::take(&mut gathered.tops);
        tops.sort_unstable_by_key(|write| write.index);
        let (from, _) = large.top();
        if large.level > from {
            let reader = large.kept.cells.as_ref().map_or(Tops::Blank, |fresh| Tops::Arena(fresh.cells()));
            let mut climbs = [Climb::new(reader, large.trie.depth, large.level, from, tops).ok_or(Error::Corrupt)?];
            self.climb(&mut climbs, &[large.trie])?;
            let [climb] = climbs;
            let (writes, top) = climb.into_writes();
            large.write(&writes, from + 1..=MAX_DEPTH);
            tops = writes.get(top..).ok_or(Error::Corrupt)?.to_vec();
        }
        large.close(&mut held(plan.roots), tops.first().ok_or(Error::Corrupt)?, gathered.leaves)
    }

    fn climb(&mut self, climbs: &mut [Climb<Tops<'_>>], tries: &[Trie<'p>]) -> Result<(), Error> {
        for level in (0..MAX_DEPTH).rev() {
            if !self.desk.climb(climbs, level) {
                return Err(Error::Corrupt);
            }
            for (climb, trie) in climbs.iter_mut().zip(tries) {
                std::mem::take(&mut climb.hangs).into_iter().try_for_each(|hang| self.rehang(climb, trie, hang))?;
            }
        }
        Ok(())
    }

    fn rehang(&mut self, climb: &mut Climb<Tops<'_>>, trie: &Trie<'p>, hang: Hang) -> Result<(), Error> {
        self.tally.rehung += 1;
        let span = Span { trie: *trie, cells: hang.cell..hang.cell + 1, base: hang.base };
        lay_span(&mut self.stream, self.subtries, &span, |_, _, _, _| Ok(()))?;
        let hashed = self.subtries.hash();
        match self.subtries.take().as_slice() {
            [cell] if hashed && climb.place(hang.at, &cell.node) => Ok(()),
            _ => Err(Error::Corrupt),
        }
    }
}

impl<'p> Goal<'p> {
    fn trie(&self) -> Trie<'p> {
        match self {
            Goal::Whole(trie) => *trie,
            Goal::Piece(large) => large.trie,
        }
    }

    fn level(&self) -> usize {
        match self {
            Goal::Whole(_) => 0,
            Goal::Piece(large) => large.level,
        }
    }
}

fn lay_span(stream: &mut Stream<'_, '_>, subtries: &mut Subtries, span: &Span<'_>, mut account: impl FnMut(&[u8; 32], &AccountValue, Home, &Entry<'_>) -> Result<(), Error>) -> Result<u64, Error> {
    let Span { trie, cells, base } = span;
    let (start, end) = (prefix_start(cells.start, trie.depth), cells.end.checked_sub(1).and_then(|last| prefix_end(last, trie.depth)));
    let (mut cell, mut leaves) = (cells.start, 0u64);
    subtries.open(*base);
    let mut reach = |subtries: &mut Subtries, at: usize| {
        (cell..at).for_each(|_| subtries.close());
        cell = at;
    };
    match trie.source {
        Source::Packed(words) => {
            for (key, word) in words.iter().filter(|(key, _)| *key >= start && end.is_none_or(|end| *key < end)) {
                reach(subtries, cell_of(key, trie.depth));
                leaves += 1;
                subtries.leaf(key, &Word(word.to_be_bytes()));
            }
        }
        Source::Stored(storage) => stream.scan(storage, &start, end.as_ref(), |key, entry| {
            reach(subtries, cell_of(key, trie.depth));
            leaves += 1;
            if storage != ACCOUNTS {
                subtries.leaf(key, &Word(entry.bytes().ok_or(Error::Corrupt)?));
                return Ok(());
            }
            let (value, home) = entry.stored().and_then(decode_account).ok_or(Error::Corrupt)?;
            subtries.leaf(key, &Account(value));
            account(key, &value, home, entry)
        })?,
    }
    reach(subtries, cells.end);
    Ok(leaves)
}
