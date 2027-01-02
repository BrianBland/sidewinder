use crate::fans::Fans;
use crate::fill::Filler;
use crate::state::Error;
use crate::strip::Strip;
use crate::subtrie::{prefix_end, prefix_of, prefix_start, ref_entry, MAX_DEPTH, TAG_EMPTY};
use crate::tops::Old;
use coil::changes::SlotChange;
use coil::frontier::Cells;
use coil::view::{Cursor, Miss, StoreRead};
use coil::codec::Home;
use coil::roster::ACCOUNTS;
use coil::{AccountValue, Leaves};
use roots::fan::Fan;
use roots::lanes::{Climb, Crown, Desk, FrontierRead, Merge};
use roots::leaf::{CellKey, Leaf, LeafValue, cell_key};
use std::sync::atomic::{AtomicUsize, Ordering as Memory};
use trie::NodeRef;
use u256::U256;

pub use roots::lanes::{AccountEntry, Change, Span, Wanted, Write};

const WINDOW: usize = 1 << 14;
const LARGE: u64 = 1 << 10;

#[derive(Clone, Copy)]
pub enum Tops<'a> {
    Blank,
    Arena(Cells<'a>),
}

impl Tops<'_> {
    fn approach(&self, level: usize, index: usize) {
        if let Tops::Arena(trie) = self {
            trie.approach(level, index);
        }
    }

    pub fn chunk_missing(&self, level: usize, index: usize) -> Option<usize> {
        match self {
            Tops::Blank => None,
            Tops::Arena(trie) => trie.chunk_missing(level, index),
        }
    }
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

    fn is_missing(&self, level: usize, index: usize) -> bool {
        self.chunk_missing(level, index).is_some()
    }
}

pub enum Reads<'a, 'b> {
    View(&'a StoreRead<'b>),
    Store(&'a mut dyn Leaves),
}

pub enum Halt {
    Away,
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

pub trait Kind: LeafValue + 'static {
    type Change: Change<Self> + 'static;
    fn account(owner: &[u8; 32]) -> Option<&[u8; 32]>;
    fn scan<F: FnMut(&[u8; 32], Self) -> bool>(reads: &mut Reads, owner: &[u8; 32], home: Option<Home>, start: &[u8; 32], end: Option<&[u8; 32]>, visit: F) -> Result<(), Halt>;
    fn homes(view: &StoreRead, parts: &[Part<Self>]) -> Vec<Option<Home>>;
    fn strip(lane: &mut Lane) -> &mut Strip<Self>;
}

impl Kind for AccountValue {
    type Change = AccountEntry;

    fn account(_owner: &[u8; 32]) -> Option<&[u8; 32]> {
        None
    }

    fn scan<F: FnMut(&[u8; 32], Self) -> bool>(reads: &mut Reads, _owner: &[u8; 32], _home: Option<Home>, start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Halt> {
        match reads {
            Reads::View(view) => view.scan_accounts(&mut Cursor::new(start), end, |key, value| visit(key, *value)).map_err(Halt::from),
            Reads::Store(store) => store.scan_accounts(start, end, &mut |key, value| visit(key, *value)).map_err(Halt::from),
        }
    }

    fn homes(_view: &StoreRead, parts: &[Part<Self>]) -> Vec<Option<Home>> {
        vec![Some(Home::Stored(ACCOUNTS)); parts.len()]
    }

    fn strip(lane: &mut Lane) -> &mut Strip<Self> {
        &mut lane.accounts
    }
}

impl Kind for U256 {
    type Change = SlotChange;

    fn account(owner: &[u8; 32]) -> Option<&[u8; 32]> {
        Some(owner)
    }

    fn scan<F: FnMut(&[u8; 32], Self) -> bool>(reads: &mut Reads, owner: &[u8; 32], home: Option<Home>, start: &[u8; 32], end: Option<&[u8; 32]>, mut visit: F) -> Result<(), Halt> {
        match reads {
            Reads::View(view) => {
                let home = home.map_or_else(|| view.home(owner), Ok)?;
                view.scan_home(home, owner, &mut Cursor::new(start), end, visit).map_err(Halt::from)
            }
            Reads::Store(store) => store.scan_storage(owner, start, end, &mut visit).map_err(Halt::from),
        }
    }

    fn homes(view: &StoreRead, parts: &[Part<Self>]) -> Vec<Option<Home>> {
        view.homes(parts.iter().map(|part| part.owner).collect::<Vec<_>>().as_slice())
    }

    fn strip(lane: &mut Lane) -> &mut Strip<Self> {
        &mut lane.slots
    }
}

pub struct Lane {
    pub slots: Strip<U256>,
    pub accounts: Strip<AccountValue>,
    pub desk: Desk,
    pub filler: Option<Filler>,
}

impl Lane {
    pub fn new() -> Lane {
        Lane { slots: Strip::new(), accounts: Strip::new(), desk: Desk::new(), filler: None }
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

impl Kept {
    pub fn fan_key(&self, owner: &[u8; 32], depth: usize, cell: usize) -> Option<CellKey> {
        match self {
            Kept::Never => None,
            Kept::Whole => Some(*owner),
            Kept::Cells { trie, generation } => Some(cell_key(*trie, *generation, depth, cell)),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Site {
    pub span: Span,
    pub depth: usize,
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
    pub spans: &'a [Span],
    pub ready: &'a [Write],
    pub keeps_olds: bool,
}

impl<V: Kind> Part<'_, V> {
    pub fn fan_key(&self, cell: usize) -> Option<CellKey> {
        self.kept.fan_key(&self.owner, self.depth, cell)
    }

    fn sites(&self, held: bool, span: &Span) -> Vec<Site> {
        if let Kept::Never = self.kept {
            return vec![Site { span: *span, depth: self.depth }];
        }
        let depth = self.depth + 1;
        if !held {
            return vec![Site { span: Span { from: span.from * 16, to: span.to * 16, ..*span }, depth }];
        }
        let mut sites: Vec<Site> = Vec::new();
        for (at, change) in self.changes.iter().enumerate().take(span.high).skip(span.low) {
            let from = prefix_of(change.key(), depth);
            match sites.last_mut() {
                Some(site) if site.span.from == from => site.span.high = at + 1,
                _ => sites.push(Site { span: Span { from, to: from + 1, low: at, high: at + 1 }, depth }),
            }
        }
        sites
    }

    pub fn reads(&self, fans: &Fans, span: &Span) -> Vec<Site> {
        self.sites(self.fan_key(span.from).is_some_and(|key| fans.holds(&key)), span)
    }

    fn approach(&self, fans: &Fans) {
        self.spans.iter().filter_map(|span| self.fan_key(span.from)).for_each(|key| fans.approach(&key));
        for level in self.top..self.from {
            let above = |span: &Span| span.from >> (4 * (self.depth - level));
            self.spans.iter().enumerate().filter(|(at, span)| at.checked_sub(1).and_then(|before| self.spans.get(before)).is_none_or(|before| above(before) != above(span))).for_each(|(_, span)| self.tops.approach(level, above(span)));
        }
    }

    fn site(&self, cell: usize, depth: usize) -> Site {
        let low = self.changes.partition_point(|change| prefix_of(change.key(), depth) < cell);
        let high = self.changes.partition_point(|change| prefix_of(change.key(), depth) <= cell);
        Site { span: Span { from: cell, to: cell + 1, low, high }, depth }
    }

    fn write(&self, writes: &[Write]) -> Vec<Old> {
        let mut olds = Vec::new();
        let Tops::Arena(cells) = &self.tops else { return olds };
        for write in writes.iter().filter(|write| self.top == 0 || write.level > self.top) {
            if self.keeps_olds && write.level < self.depth && (write.level % 2 == 1 || write.level == cells.known()) {
                let (tag, bytes) = self.tops.get(write.level, write.index);
                olds.push(Old { trie: self.owner, level: write.level as u8, prefix: write.index as u32, tag, bytes });
            }
            cells.put(write.level, write.index, write.tag, &write.bytes);
        }
        olds
    }

    pub fn weight(&self) -> usize {
        let each = if let Kept::Whole = self.kept { 48 } else { 8 };
        self.spans.iter().map(|span| each + span.high - span.low).sum()
    }
}

pub struct Folded<V: LeafValue> {
    pub writes: Vec<Write>,
    pub before: u64,
    pub after: u64,
    pub olds: Vec<(usize, Option<V>)>,
    pub replaced: Vec<Old>,
}

impl<V: LeafValue> Folded<V> {
    fn new() -> Folded<V> {
        Folded { writes: Vec::new(), before: 0, after: 0, olds: Vec::new(), replaced: Vec::new() }
    }

    pub fn absorb(&mut self, early: &Folded<V>) {
        self.before += early.before;
        self.after += early.after;
        self.olds.extend_from_slice(early.olds.as_slice());
    }
}

pub enum Outcome<V: LeafValue> {
    Folded(Folded<V>),
    Away(Site),
    Large,
    Lacks(usize),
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

enum Goal {
    Cells,
    Fan(usize),
}

struct Laid {
    part: usize,
    range: usize,
    site: Site,
    goal: Goal,
}

struct Plan {
    part: usize,
    cell: usize,
    key: Option<CellKey>,
    held: Option<Fan>,
    sites: Vec<Site>,
}

struct Open {
    part: usize,
    cell: usize,
    key: CellKey,
    before: u64,
}

struct Ask {
    part: usize,
    to: usize,
    at: usize,
    site: Site,
    base: usize,
}

enum Stop {
    Away(Site),
    Large,
    Failed(Error),
}

impl From<Error> for Stop {
    fn from(error: Error) -> Stop {
        Stop::Failed(error)
    }
}

struct Work<V: LeafValue> {
    outcome: Outcome<V>,
    fresh: Vec<(CellKey, Fan)>,
    tally: Tally,
}

struct Bench<'a, 'b, 'c, 'd, V: Kind> {
    lane: &'a mut Lane,
    reads: Reads<'d, 'b>,
    fans: &'a Fans,
    parts: &'a [Part<'c, V>],
    homes: Vec<Option<Home>>,
    works: Vec<Work<V>>,
    laid: Vec<Laid>,
    opens: Vec<Open>,
    open_fans: Vec<Fan>,
}

type Found<V> = Vec<(usize, Option<V>)>;

impl<V: Kind> Bench<'_, '_, '_, '_, V> {
    fn lay(&mut self, part: usize, site: &Site, base: usize, olds: &mut Found<V>) -> Result<(usize, u64, u64), Stop> {
        let job = self.parts.get(part).ok_or(Error::Corrupt)?;
        let strip = V::strip(self.lane);
        let range = strip.ranges();
        let Site { span, depth } = site;
        let mut merge = Merge::new(strip, job.changes, span, *depth, base, olds);
        let mut room = if let Kept::Whole = job.kept { LARGE } else { u64::MAX };
        let end = span.to.checked_sub(1).and_then(|last| prefix_end(last, *depth));
        let scanned = V::scan(&mut self.reads, &job.owner, self.homes.get(part).copied().flatten(), &prefix_start(span.from, *depth), end.as_ref(), |key, value| {
            merge.leaf(Leaf { key: *key, value });
            room -= 1;
            room > 0
        });
        let stop = match scanned {
            Ok(()) if room > 0 => {
                let (before, after) = merge.finish();
                return Ok((range, before, after));
            }
            Ok(()) => Stop::Large,
            Err(Halt::Away) => Stop::Away(*site),
            Err(Halt::Failed(error)) => Stop::Failed(error),
        };
        merge.abandon();
        Err(stop)
    }

    fn plan(&self) -> Vec<Plan> {
        let mut plans: Vec<Plan> = Vec::new();
        for (part, job) in self.parts.iter().enumerate() {
            for span in job.spans.iter() {
                let key = job.fan_key(span.from);
                let held = key.as_ref().and_then(|key| self.fans.get(key));
                plans.push(Plan { part, cell: span.from, key, held, sites: job.sites(held.is_some(), span) });
            }
        }
        if let Reads::View(view) = &self.reads {
            let stored = plans.iter().filter_map(|plan| match self.homes.get(plan.part).copied().flatten() {
                Some(Home::Stored(storage)) => Some((storage, plan)),
                _ => None,
            });
            let start = |site: &Site| (site.span.from as u64).checked_shl(64 - 4 * site.depth as u32).unwrap_or(0);
            view.approach(stored.flat_map(|(storage, plan)| plan.sites.iter().map(move |site| (storage, start(site)))));
        }
        plans
    }

    fn lay_plan(&mut self, plan: Plan) -> Result<(), Error> {
        let Plan { part, cell, key, held, sites } = plan;
        let Outcome::Folded(folded) = &mut self.works.get_mut(part).ok_or(Error::Corrupt)?.outcome else { return Ok(()) };
        let mut olds = std::mem::take(&mut folded.olds);
        let open = self.opens.len();
        if let Some(key) = key {
            self.opens.push(Open { part, cell, key, before: 0 });
            self.open_fans.push(held.unwrap_or_else(Fan::blank));
        }
        let (mut before, mut after) = (0u64, 0u64);
        for site in sites {
            match self.lay(part, &site, site.depth, &mut olds) {
                Ok((range, some_before, some_after)) => {
                    self.laid.push(Laid { part, range, site, goal: if key.is_some() { Goal::Fan(open) } else { Goal::Cells } });
                    before += some_before;
                    after += some_after;
                }
                Err(stop) => return self.stop(part, stop),
            }
        }
        let work = self.works.get_mut(part).ok_or(Error::Corrupt)?;
        work.tally.absorb(&Tally { cells: 1, hits: held.is_some() as u64, scanned: before, ..Tally::default() });
        if let Outcome::Folded(folded) = &mut work.outcome {
            folded.olds = olds;
            match self.opens.get_mut(open) {
                Some(open) => open.before = held.map_or(before, |fan| fan.leaves()),
                None => {
                    folded.before += before;
                    folded.after += after;
                }
            }
        }
        Ok(())
    }

    fn stop(&mut self, part: usize, stop: Stop) -> Result<(), Error> {
        self.works.get_mut(part).ok_or(Error::Corrupt)?.outcome = match stop {
            Stop::Away(site) => Outcome::Away(site),
            Stop::Large => Outcome::Large,
            Stop::Failed(error) => return Err(error),
        };
        Ok(())
    }

    fn lay_parts(&mut self) -> Result<(), Error> {
        self.parts.iter().for_each(|part| part.approach(self.fans));
        for plan in self.plan() {
            self.lay_plan(plan)?;
            if V::strip(self.lane).open() >= WINDOW {
                self.hash()?;
            }
        }
        self.hash()
    }

    fn hash(&mut self) -> Result<(), Error> {
        let strip = V::strip(self.lane);
        if !strip.hash() {
            return Err(Error::Corrupt);
        }
        for Laid { part, range, site, goal } in std::mem::take(&mut self.laid) {
            let Outcome::Folded(folded) = &mut self.works.get_mut(part).ok_or(Error::Corrupt)?.outcome else { continue };
            for (at, index) in (site.span.from..site.span.to).enumerate() {
                let write = Write::of(site.depth, index, &strip.root(range + at).ok_or(Error::Corrupt)?);
                match goal {
                    Goal::Cells => folded.writes.push(write),
                    Goal::Fan(fan) => {
                        let count = strip.leaves(range + at).and_then(|count| u32::try_from(count).ok()).ok_or(Error::Corrupt)?;
                        self.open_fans.get_mut(fan).ok_or(Error::Corrupt)?.set(index & 15, count, write.tag, &write.bytes);
                    }
                }
            }
        }
        strip.clear();
        self.crown()
    }

    fn crown(&mut self) -> Result<(), Error> {
        let fans = std::mem::take(&mut self.open_fans);
        let crowns = self.lane.desk.crown(fans.as_slice()).ok_or(Error::Corrupt)?;
        let mut asks: Vec<Ask> = Vec::new();
        for ((Open { part, cell, key, before }, fan), crown) in std::mem::take(&mut self.opens).into_iter().zip(fans).zip(crowns) {
            let job = self.parts.get(part).ok_or(Error::Corrupt)?;
            let work = self.works.get_mut(part).ok_or(Error::Corrupt)?;
            let Outcome::Folded(folded) = &mut work.outcome else { continue };
            let (tag, bytes) = match crown {
                Crown::Node(tag, bytes) => (tag, bytes),
                Crown::Lone(child) => {
                    asks.push(Ask { part, to: part, at: folded.writes.len(), site: job.site(cell * 16 + child, job.depth + 1), base: job.depth });
                    (TAG_EMPTY, [0u8; 32])
                }
            };
            folded.before += before;
            folded.after += fan.leaves();
            folded.writes.push(Write { level: job.depth, index: cell, tag, bytes });
            work.fresh.push((key, fan));
        }
        for (ask, node) in self.ask(asks)? {
            if let Outcome::Folded(folded) = &mut self.works.get_mut(ask.to).ok_or(Error::Corrupt)?.outcome {
                let write = folded.writes.get_mut(ask.at).ok_or(Error::Corrupt)?;
                (write.tag, write.bytes) = ref_entry(&node, false);
            }
        }
        Ok(())
    }

    fn ask(&mut self, asks: Vec<Ask>) -> Result<Vec<(Ask, NodeRef)>, Error> {
        let mut laid = Vec::with_capacity(asks.len());
        for ask in asks {
            match self.lay(ask.part, &ask.site, ask.base, &mut Vec::new()) {
                Ok((range, scanned, _)) => {
                    self.works.get_mut(ask.part).ok_or(Error::Corrupt)?.tally.absorb(&Tally { scanned, rehung: 1, ..Tally::default() });
                    laid.push((ask, range));
                }
                Err(stop) => self.stop(ask.part, stop)?,
            }
        }
        if laid.is_empty() {
            return Ok(Vec::new());
        }
        let strip = V::strip(self.lane);
        if !strip.hash() {
            return Err(Error::Corrupt);
        }
        let node = |range: usize| strip.root(range).map(|cell| cell.node).filter(|node| !node.is_empty());
        let nodes = laid.into_iter().map(|(ask, range)| Some((ask, node(range)?))).collect::<Option<Vec<_>>>().ok_or(Error::Corrupt)?;
        strip.clear();
        Ok(nodes)
    }

    fn climb(&mut self) -> Result<(), Error> {
        let mut climbs: Vec<Climb<Tops>> = Vec::new();
        let mut owners: Vec<usize> = Vec::new();
        for (at, (part, work)) in self.parts.iter().zip(self.works.iter_mut()).enumerate() {
            let Outcome::Folded(folded) = &mut work.outcome else { continue };
            if !part.ready.is_empty() {
                folded.writes.extend_from_slice(part.ready);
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
            let (work, part) = self.works.get_mut(owner).zip(self.parts.get(owner)).ok_or(Error::Corrupt)?;
            if let Some((level, index)) = climb.lacks {
                work.outcome = Outcome::Lacks(part.tops.chunk_missing(level, index).ok_or(Error::Corrupt)?);
            } else if let Outcome::Folded(folded) = &mut work.outcome {
                let (writes, top_at) = climb.into_writes();
                folded.replaced = part.write(&writes);
                folded.writes = writes.into_iter().skip(top_at).collect();
            }
        }
        Ok(())
    }

    fn rehang(&mut self, climbs: &mut [Climb<Tops>], owners: &[usize]) -> Result<(), Error> {
        let mut asks: Vec<Ask> = Vec::new();
        for (to, (climb, part)) in climbs.iter_mut().zip(owners).enumerate() {
            let job = self.parts.get(*part).ok_or(Error::Corrupt)?;
            asks.extend(std::mem::take(&mut climb.hangs).into_iter().map(|hang| Ask { part: *part, to, at: hang.at, site: job.site(hang.cell, job.depth), base: hang.base }));
        }
        if asks.is_empty() {
            return Ok(());
        }
        for (ask, node) in self.ask(asks)? {
            if !climbs.get_mut(ask.to).is_some_and(|climb| climb.place(ask.at, &node)) {
                return Err(Error::Corrupt);
            }
        }
        for (climb, part) in climbs.iter_mut().zip(owners) {
            if !matches!(self.works.get(*part), Some(Work { outcome: Outcome::Folded(_), .. })) {
                climb.stop();
            }
        }
        Ok(())
    }
}

pub fn run_parts<V: Kind>(lane: &mut Lane, reads: Reads, fans: &Fans, parts: &[Part<V>], tally: &mut Tally) -> Result<Vec<(usize, Outcome<V>)>, Error> {
    let (leaves, nodes) = lane.hashed();
    V::strip(lane).clear();
    let homes = if let Reads::View(view) = &reads { V::homes(view, parts) } else { vec![None; parts.len()] };
    let works = parts.iter().map(|_| Work { outcome: Outcome::Folded(Folded::new()), fresh: Vec::new(), tally: Tally::default() }).collect();
    let mut bench = Bench { lane, reads, fans, parts, homes, works, laid: Vec::new(), opens: Vec::new(), open_fans: Vec::new() };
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
            work.fresh.into_iter().for_each(|(key, fan)| fans.put(key, fan));
        }
        out.push((part.slot, work.outcome));
    }
    Ok(out)
}

pub struct Batch<'a> {
    pub storage: Vec<Part<'a, U256>>,
    pub packs: Vec<(usize, usize)>,
    pub accounts: Vec<Part<'a, AccountValue>>,
    pub fans: &'a Fans,
}

impl Batch<'_> {
    pub fn len(&self) -> usize {
        self.packs.len() + self.accounts.len()
    }

    fn run(&self, lane: &mut Lane, reads: &StoreRead, at: usize, done: &mut Done) -> Result<(), Error> {
        if let Some(&(low, high)) = self.packs.get(at) {
            let parts = self.storage.get(low..high).ok_or(Error::Corrupt)?;
            done.storage.extend(run_parts(lane, Reads::View(reads), self.fans, parts, &mut done.tally)?);
        } else {
            let part = at.checked_sub(self.packs.len()).and_then(|at| self.accounts.get(at)).ok_or(Error::Corrupt)?;
            done.accounts.extend(run_parts(lane, Reads::View(reads), self.fans, std::slice::from_ref(part), &mut done.tally)?);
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
