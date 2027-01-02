use crate::fans::Fans;
use crate::workers::{Fit, Workers, Found, Need, settle};
use crate::lanes::{AccountEntry, Change, Folded, Kept, Kind, Part, Reads, Site, Span, Tally, Tops, Wanted, Write};
use crate::state::{Config, Error, RootState, StorageBuild};
use crate::strip::CellRef;
use crate::subtrie::{depth_for, next_depth, prefix_of, root_of_ref, MAX_DEPTH, TAG_EMPTY};
use crate::table::TrieState;
use crate::tops::Arena;
use coil::changes::{AccountChange, SlotChange};
use coil::view::Reach;
use coil::{AccountValue, ChangeSet, Leaves, Store, EMPTY_STORAGE_ROOT};
use roots::state::{successor, Growth};
use trie::{NodeRef, EMPTY_ROOT};
use u256::U256;

const TOP: usize = 1;
const PARTS_PER_LANE: usize = 2;
const SPLIT_CELLS: usize = 32;
const CHUNK_LEAVES: u64 = 1 << 15;
const SAMPLE: u64 = 1 << 16;
const ACCOUNT_BATCH: usize = 1 << 16;
const GROW_CELLS: u64 = 1024;
const GROW_AHEAD: usize = 128;
const COPY_SLICE: usize = 8192;
const UNLIMITED: u64 = u64::MAX;
const ZERO_KEY: [u8; 32] = [0u8; 32];

pub trait Tracked: Kind {
    fn leaves(config: &Config) -> u64;
    fn state_of(roots: &RootState, owner: &[u8; 32]) -> TrieState;
    fn track(roots: &mut RootState, owner: &[u8; 32], state: TrieState) -> Result<(), Error>;
    fn run(workers: &mut Workers, store: &mut dyn Leaves, parts: Vec<Part<Self>>) -> Result<(Vec<Fit<Self>>, Found), Error>;
}

impl Tracked for AccountValue {
    fn leaves(config: &Config) -> u64 {
        config.account_leaves
    }

    fn state_of(roots: &RootState, _owner: &[u8; 32]) -> TrieState {
        roots.accounts
    }

    fn track(roots: &mut RootState, _owner: &[u8; 32], state: TrieState) -> Result<(), Error> {
        roots.track_accounts(state);
        Ok(())
    }

    fn run(workers: &mut Workers, store: &mut dyn Leaves, parts: Vec<Part<Self>>) -> Result<(Vec<Fit<Self>>, Found), Error> {
        let mut found = workers.run(store, Vec::new(), parts, &|_| Vec::new())?;
        Ok((std::mem::take(&mut found.accounts), found))
    }
}

impl Tracked for U256 {
    fn leaves(config: &Config) -> u64 {
        config.storage_leaves
    }

    fn state_of(roots: &RootState, owner: &[u8; 32]) -> TrieState {
        roots.storage.get(owner).unwrap_or(TrieState::untracked())
    }

    fn track(roots: &mut RootState, owner: &[u8; 32], state: TrieState) -> Result<(), Error> {
        if state.depth == 0 {
            roots.storage.remove(owner);
        } else if !roots.storage.put(owner, state, roots.arena.frontier.place(state.id)) {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    fn run(workers: &mut Workers, store: &mut dyn Leaves, parts: Vec<Part<Self>>) -> Result<(Vec<Fit<Self>>, Found), Error> {
        let mut found = workers.run(store, parts, Vec::new(), &|_| Vec::new())?;
        Ok((std::mem::take(&mut found.storage), found))
    }
}

fn spans_of<V: Kind>(changes: &[V::Change], depth: usize) -> Vec<Span> {
    if depth == 0 {
        return vec![Span { from: 0, to: 1, low: 0, high: changes.len() }];
    }
    let mut spans: Vec<Span> = Vec::new();
    for (at, change) in changes.iter().enumerate() {
        let cell = prefix_of(change.key(), depth);
        match spans.last_mut() {
            Some(span) if span.from == cell => span.high = at + 1,
            _ => spans.push(Span { from: cell, to: cell + 1, low: at, high: at + 1 }),
        }
    }
    spans
}

fn split(spans: Vec<Span>, depth: usize, lanes: usize) -> Vec<Vec<Span>> {
    if lanes < 2 || depth <= TOP || spans.len() < SPLIT_CELLS {
        return vec![spans];
    }
    let shift = 4 * (depth - TOP) as u32;
    let target = spans.len().div_ceil(lanes * PARTS_PER_LANE);
    let mut parts: Vec<Vec<Span>> = Vec::new();
    for span in spans {
        match parts.last_mut() {
            Some(part) if part.len() < target || part.last().is_some_and(|last| last.from >> shift == span.from >> shift) => part.push(span),
            _ => parts.push(vec![span]),
        }
    }
    parts
}

fn estimate<V: Kind>(store: &mut dyn Leaves, owner: &[u8; 32]) -> Result<u64, Error> {
    let mut seen = 0u64;
    let mut last = ZERO_KEY;
    let scanned = V::scan(&mut Reads::Store(store), owner, None, &ZERO_KEY, None, |key, _| {
        seen += 1;
        last = *key;
        seen < SAMPLE
    });
    scanned.map_err(|_| Error::Corrupt)?;
    if seen < SAMPLE {
        return Ok(seen);
    }
    let reached = u64::from_be_bytes(*last.first_chunk::<8>().ok_or(Error::Corrupt)?) as u128 + 1;
    Ok((((seen as u128) << 64) / reached).min(UNLIMITED as u128) as u64)
}

fn entries_of(changes: &ChangeSet) -> Vec<AccountEntry> {
    let mut entries: Vec<AccountEntry> = Vec::with_capacity(changes.accounts.len());
    let mut accounts = changes.accounts.iter().enumerate().peekable();
    let mut at = 0usize;
    loop {
        let slot_key = changes.slots.get(at).map(|slot| slot.account_key);
        let key = match (accounts.peek(), slot_key) {
            (Some((_, account)), Some(slot_key)) => account.key.min(slot_key),
            (Some((_, account)), None) => account.key,
            (None, Some(slot_key)) => slot_key,
            (None, None) => return entries,
        };
        let wanted = match accounts.next_if(|(_, account)| account.key == key) {
            Some((change, AccountChange { value: Some(value), .. })) => Wanted::Set { value: *value, change },
            Some((_, AccountChange { value: None, .. })) => Wanted::Delete,
            None => Wanted::Keep,
        };
        let slot_start = at;
        while changes.slots.get(at).is_some_and(|slot| slot.account_key == key) {
            at += 1;
        }
        entries.push(AccountEntry { key, wanted, root: None, slot_start, slot_end: at });
    }
}

type Olds<V> = Vec<(usize, Option<V>)>;

#[derive(Clone, Copy)]
enum Place {
    Nowhere,
    Arena(u32),
}

struct Trie<'a, V: Kind> {
    owner: [u8; 32],
    depth: usize,
    place: Place,
    count: u64,
    changes: &'a [V::Change],
}

impl<'a, V: Kind> Trie<'a, V> {
    fn of(owner: [u8; 32], state: TrieState, changes: &'a [V::Change]) -> Trie<'a, V> {
        let place = if state.depth == 0 { Place::Nowhere } else { Place::Arena(state.id) };
        Trie { owner, depth: state.depth, place, count: state.count, changes }
    }

    fn state(&self) -> TrieState {
        match self.place {
            Place::Nowhere => TrieState { depth: 0, id: 0, count: self.count },
            Place::Arena(id) => TrieState { depth: self.depth, id, count: self.count },
        }
    }

    fn part<'b>(&self, arena: &'b Arena, spans: Vec<Span>) -> Part<'b, V>
    where
        'a: 'b,
    {
        let (kept, tops) = match self.place {
            Place::Nowhere => (Kept::Whole, Tops::Blank),
            Place::Arena(id) => (arena.kept(id), arena.tops(id)),
        };
        Part { slot: 0, owner: self.owner, kept, tops, depth: self.depth, from: self.depth, top: 0, changes: self.changes, spans, ready: Vec::new() }
    }

    fn parts<'b>(&self, arena: &'b Arena, groups: Vec<Vec<Span>>) -> Vec<Part<'b, V>>
    where
        'a: 'b,
    {
        let top = if groups.len() > 1 { TOP } else { 0 };
        groups.into_iter().map(|spans| Part { top, ..self.part(arena, spans) }).collect()
    }

    fn below(&self, cell: usize) -> usize {
        self.changes.partition_point(|change| prefix_of(change.key(), self.depth) < cell)
    }
}

#[derive(Clone, Copy)]
enum Source {
    Leaves,
    Planted,
}

pub struct Planting {
    id: u32,
    depth: usize,
    next: usize,
    leaves: u64,
}

fn root_of_top<V: Kind>(folded: &Folded<V>) -> Result<[u8; 32], Error> {
    folded.tops()?.first().map(|top| root_of_ref(top.tag, &top.bytes)).ok_or(Error::Corrupt)
}

impl RootState {
    fn join<V: Kind>(&mut self, store: &mut dyn Leaves, trie: &Trie<V>, from: usize, ready: Vec<Write>) -> Result<Folded<V>, Error> {
        let part = Part { from, ready, ..trie.part(&self.arena, Vec::new()) };
        let mut tally = Tally::default();
        let folded = self.workers.run_here(store, part, &mut tally)?;
        self.stats.count(&tally);
        Ok(folded)
    }

    fn fill<V: Tracked>(&mut self, store: &mut dyn Leaves, trie: &Trie<V>, source: Source) -> Result<Folded<V>, Error> {
        let level = (0..trie.depth).find(|level| trie.count >> (4 * level) as u32 <= CHUNK_LEAVES).unwrap_or(trie.depth);
        let width = 4 * (trie.depth - level) as u32;
        let chunks = 1usize << (4 * level) as u32;
        let mut ready: Vec<Write> = Vec::with_capacity(chunks);
        let (mut before, mut after, mut olds) = (0u64, 0u64, Vec::new());
        let mut low = 0usize;
        while low < chunks {
            let high = chunks.min(low + self.workers.lanes() * PARTS_PER_LANE);
            let mut parts = Vec::with_capacity(high - low);
            for chunk in low..high {
                let (from, to) = (chunk << width, (chunk + 1) << width);
                let mut part = Part { kept: Kept::Never, top: level, ..trie.part(&self.arena, Vec::new()) };
                match (source, trie.place) {
                    (Source::Leaves, _) => part.spans.push(Span { from, to, low: trie.below(from), high: trie.below(to) }),
                    (Source::Planted, Place::Arena(id)) => part.ready.extend((from..to).map(|cell| self.arena.read(id, trie.depth, cell))),
                    (Source::Planted, Place::Nowhere) => return Err(Error::Corrupt),
                }
                parts.push(part);
            }
            if chunks > 1 {
                settle(store, parts.iter().flat_map(|part| part.spans.iter()).map(|span| Need::of::<V>(&trie.owner, Site { span: *span, depth: trie.depth })).collect())?;
            }
            let (fits, found) = V::run(&mut self.workers, store, parts)?;
            self.stats.count(&found.tally);
            for fit in fits {
                let folded = fit.ok_or(Error::Corrupt)?;
                ready.extend_from_slice(folded.tops()?);
                before += folded.before;
                after += folded.after;
                olds.extend(folded.olds);
                if let Place::Arena(id) = trie.place {
                    folded.writes.iter().for_each(|write| self.arena.put(id, write));
                }
            }
            low = high;
        }
        let top = self.join(store, trie, level, ready)?;
        if let Place::Arena(id) = trie.place {
            top.writes.iter().for_each(|write| self.arena.put(id, write));
        }
        self.stats.fills += 1;
        Ok(Folded { before, after, olds, ..top })
    }

    fn raise<V: Tracked>(&mut self, store: &mut dyn Leaves, owner: &[u8; 32], changes: &[V::Change]) -> Result<([u8; 32], Olds<V>), Error> {
        let leaves = V::leaves(&self.config);
        let count = estimate::<V>(store, owner)?.saturating_add(changes.len() as u64);
        let wanted = depth_for(count, leaves);
        let depth = self.arena.reach(wanted, 0);
        self.stats.refused += (depth < wanted) as u64;
        let mut trie = Trie { owner: *owner, depth: depth_for(count, 1).max(1), place: Place::Nowhere, count, changes };
        if depth > 0 {
            trie.depth = depth;
            trie.place = Place::Arena(self.arena.alloc(depth)?);
        }
        let filled = self.fill(store, &trie, Source::Leaves)?;
        trie.count = filled.after;
        self.resize(store, trie)?;
        Ok((root_of_top(&filled)?, filled.olds))
    }

    fn close<V: Tracked>(&mut self, store: &mut dyn Leaves, mut trie: Trie<V>, fits: Vec<Fit<V>>) -> Result<([u8; 32], Olds<V>), Error> {
        let mut ready: Vec<Write> = Vec::new();
        let mut olds = Vec::new();
        let split = fits.len() > 1;
        let mut root = EMPTY_ROOT;
        for fit in fits {
            let Some(folded) = fit else { return self.raise(store, &trie.owner, trie.changes) };
            match trie.place {
                Place::Nowhere => trie.count = folded.after,
                Place::Arena(_) => {
                    trie.count = (trie.count + folded.after).checked_sub(folded.before).ok_or(Error::Corrupt)?;
                    self.arena.put_all(&trie.owner, trie.state(), folded.writes.as_slice());
                }
            }
            if split {
                ready.extend_from_slice(folded.tops()?);
            } else if let Place::Nowhere = trie.place {
                root = root_of_top(&folded)?;
            }
            olds.extend(folded.olds);
        }
        if split {
            let top = self.join(store, &trie, TOP, ready)?;
            self.arena.put_all(&trie.owner, trie.state(), top.writes.as_slice());
        }
        if let Place::Arena(id) = trie.place {
            root = self.arena.root_at(id);
        }
        self.resize(store, trie)?;
        Ok((root, olds))
    }

    fn resize<V: Tracked>(&mut self, store: &mut dyn Leaves, trie: Trie<V>) -> Result<(), Error> {
        let state = trie.state();
        let wanted = next_depth(state.depth, trie.count, V::leaves(&self.config));
        let target = if wanted > state.depth { self.arena.reach(wanted, state.depth) } else { wanted };
        let growing = state.depth > 0 && self.arena.growing(state.id).is_some();
        if wanted == state.depth || (wanted > state.depth && growing) {
            return V::track(self, &trie.owner, state);
        }
        if target == state.depth || !self.arena.fits(target) {
            self.stats.refused += 1;
            return V::track(self, &trie.owner, state);
        }
        if target > state.depth && state.depth > 0 && self.config.grow_beside {
            self.arena.begin_growth(V::account(&trie.owner).copied(), state)?;
            return V::track(self, &trie.owner, state);
        }
        let mut fresh = TrieState { depth: target, id: 0, count: trie.count };
        if target > state.depth {
            self.workers.fans.remove(&trie.owner);
            fresh.id = self.arena.alloc(target)?;
            let filled = self.fill(store, &Trie::<V>::of(trie.owner, fresh, trie.changes), Source::Leaves)?;
            if filled.after != trie.count {
                return Err(Error::Corrupt);
            }
            self.stats.refused += (target < wanted) as u64;
        } else {
            self.stats.collapses += 1;
            if target > 0 {
                fresh.id = self.arena.alloc(target)?;
                self.arena.copy_levels(state.id, fresh.id, target);
            }
        }
        self.arena.release(state);
        V::track(self, &trie.owner, fresh)
    }

    pub(crate) fn root_of_trie<V: Tracked>(&mut self, store: &mut dyn Leaves, owner: &[u8; 32]) -> Result<[u8; 32], Error> {
        let state = V::state_of(self, owner);
        if state.depth > 0 {
            return Ok(self.arena.root_at(state.id));
        }
        let trie = Trie::<V>::of(*owner, state, &[]);
        let parts = trie.parts(&self.arena, vec![vec![Span { from: 0, to: 1, low: 0, high: 0 }]]);
        let (fits, found) = V::run(&mut self.workers, store, parts)?;
        self.stats.count(&found.tally);
        Ok(self.close(store, trie, fits)?.0)
    }

    pub fn build_storage(&mut self, store: &mut dyn Leaves) -> Result<StorageBuild, Error> {
        self.check_fault()?;
        self.poisoned = true;
        let mut out = StorageBuild { tries: 0, tracked: 0 };
        let mut cursor = Some(ZERO_KEY);
        while let Some(start) = cursor.take() {
            let mut owners: Vec<([u8; 32], [u8; 32])> = Vec::new();
            let mut seen = 0usize;
            let scanned = store.scan_accounts(&start, None, &mut |key, value| {
                if value.storage_root != EMPTY_STORAGE_ROOT {
                    owners.push((*key, value.storage_root));
                }
                seen += 1;
                if seen == ACCOUNT_BATCH {
                    cursor = successor(key);
                }
                seen < ACCOUNT_BATCH
            });
            scanned.map_err(Error::Store)?;
            let whole = |owner: [u8; 32]| Trie::<U256>::of(owner, TrieState::untracked(), &[]);
            let parts = owners.iter().map(|(owner, _)| whole(*owner).part(&self.arena, vec![Span { from: 0, to: 1, low: 0, high: 0 }])).collect();
            let (fits, found) = U256::run(&mut self.workers, store, parts)?;
            self.stats.count(&found.tally);
            for ((owner, expected), fit) in owners.iter().zip(fits) {
                if self.close(store, whole(*owner), vec![fit])?.0 != *expected {
                    return Err(Error::RootMismatch);
                }
                out.tries += 1;
                out.tracked += self.storage.get(owner).is_some() as u64;
            }
        }
        self.check_fault()?;
        self.poisoned = false;
        Ok(out)
    }

    pub fn build_accounts(&mut self, store: &mut dyn Leaves, block: u64) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        self.poisoned = true;
        self.arena.release(self.accounts);
        self.track_accounts(TrieState::untracked());
        let root = self.root_of_trie::<AccountValue>(store, &ZERO_KEY)?;
        self.check_fault()?;
        self.arrive(root, block);
        Ok(root)
    }

    pub fn plant(&mut self, depth: usize) -> Result<Option<Planting>, Error> {
        self.check_fault()?;
        if depth == 0 || depth > MAX_DEPTH || !self.arena.fits(depth) {
            return Ok(None);
        }
        Ok(Some(Planting { id: self.arena.alloc(depth)?, depth, next: 0, leaves: 0 }))
    }

    fn plant_empty(&mut self, planting: &mut Planting, until: usize) {
        while planting.next < until {
            self.arena.put(planting.id, &Write { level: planting.depth, index: planting.next, tag: TAG_EMPTY, bytes: ZERO_KEY });
            planting.next += 1;
        }
    }

    pub fn plant_cell(&mut self, planting: &mut Planting, prefix: usize, node: &NodeRef, branch: bool, leaves: u64) -> bool {
        if prefix < planting.next || prefix >> (4 * planting.depth) as u32 != 0 || node.is_empty() {
            return false;
        }
        self.plant_empty(planting, prefix);
        self.arena.put(planting.id, &Write::of(planting.depth, prefix, &CellRef { node: *node, branch }));
        planting.next = prefix + 1;
        planting.leaves += leaves;
        true
    }

    fn plant_close<V: Tracked>(&mut self, store: &mut dyn Leaves, owner: &[u8; 32], mut planting: Planting) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        self.poisoned = true;
        let cells = 1usize << (4 * planting.depth) as u32;
        self.plant_empty(&mut planting, cells);
        let state = TrieState { depth: planting.depth, id: planting.id, count: planting.leaves };
        let filled = self.fill(store, &Trie::<V>::of(*owner, state, &[]), Source::Planted)?;
        self.arena.release(V::state_of(self, owner));
        self.workers.fans.remove(owner);
        V::track(self, owner, state)?;
        self.check_fault()?;
        self.poisoned = false;
        root_of_top(&filled)
    }

    pub fn plant_accounts(&mut self, store: &mut dyn Leaves, planting: Planting, block: u64) -> Result<[u8; 32], Error> {
        let root = self.plant_close::<AccountValue>(store, &ZERO_KEY, planting)?;
        self.arrive(root, block);
        Ok(root)
    }

    pub fn plant_storage(&mut self, store: &mut dyn Leaves, account_key: &[u8; 32], planting: Planting) -> Result<[u8; 32], Error> {
        self.plant_close::<U256>(store, account_key, planting)
    }

    pub fn plant_drop(&mut self, planting: Planting) {
        self.arena.release(TrieState { depth: planting.depth, id: planting.id, count: 0 });
    }

    fn foresee_cell<V: Tracked>(&self, store: &mut dyn Leaves, owner: &[u8; 32], key: &[u8; 32]) -> Result<Reach, Error> {
        let trie = Trie::<V>::of(*owner, V::state_of(self, owner), &[]);
        let held = trie.part(&self.arena, Vec::new()).fan_key(prefix_of(key, trie.depth)).is_some_and(|key| self.workers.fans.holds(&key));
        let depth = trie.depth + held as usize;
        let from = prefix_of(key, depth);
        Need::of::<V>(owner, Site { span: Span { from, to: from + 1, low: 0, high: 0 }, depth }).reach(store)
    }

    pub fn foresee(&self, store: &mut dyn Leaves, account_key: &[u8; 32], slot_key: Option<&[u8; 32]>) -> Result<Reach, Error> {
        match slot_key {
            Some(slot_key) => self.foresee_cell::<U256>(store, account_key, slot_key),
            None => self.foresee_cell::<AccountValue>(store, &ZERO_KEY, account_key),
        }
    }

    pub(crate) fn apply_sealed(&mut self, store: &mut dyn Leaves, changes: &mut ChangeSet) -> Result<[u8; 32], Error> {
        let mut entries = entries_of(changes);
        let (root, olds) = self.fold(store, changes.slots.as_slice(), entries.as_mut_slice())?;
        let known = changes.accounts.len();
        for (at, old) in olds {
            let entry = entries.get(at).ok_or(Error::Corrupt)?;
            if entry.is_orphan(old.as_ref()) {
                return Err(Error::OrphanStorage);
            }
            let value = entry.after(old.as_ref());
            match entry.wanted {
                Wanted::Delete => {}
                Wanted::Set { change, .. } => changes.accounts.get_mut(change).ok_or(Error::Corrupt)?.value = value,
                Wanted::Keep if value == old => {}
                Wanted::Keep => {
                    let first = changes.slots.get(entry.slot_start).ok_or(Error::Corrupt)?;
                    changes.accounts.push(AccountChange { key: entry.key, address: first.address, plain: first.plain, value });
                }
            }
        }
        if changes.accounts.len() > known {
            changes.accounts.sort_by(|left, right| left.key.cmp(&right.key));
        }
        Ok(root)
    }

    fn forget_deleted(&mut self, slots: &[SlotChange], entries: &[AccountEntry]) -> Result<(), Error> {
        for entry in entries.iter().filter(|entry| matches!(entry.wanted, Wanted::Delete)) {
            let written = slots.get(entry.slot_start..entry.slot_end).ok_or(Error::Corrupt)?;
            if written.iter().any(|slot| !slot.value.is_zero()) {
                return Err(Error::InvalidChange);
            }
            if let Some(state) = self.storage.remove(&entry.key) {
                self.arena.release(state);
            }
            self.workers.fans.remove(&entry.key);
        }
        Ok(())
    }

    fn fold(&mut self, store: &mut dyn Leaves, slots: &[SlotChange], entries: &mut [AccountEntry]) -> Result<([u8; 32], Olds<AccountValue>), Error> {
        let began = sys::time::monotonic_nanos();
        self.ready();
        self.forget_deleted(slots, entries)?;
        let lanes = self.workers.lanes();
        let mut tries: Vec<(usize, Trie<U256>, usize)> = Vec::new();
        let mut storage: Vec<Part<U256>> = Vec::new();
        for (at, entry) in entries.iter().enumerate().filter(|(_, entry)| entry.writes_storage()) {
            let written = slots.get(entry.slot_start..entry.slot_end).ok_or(Error::Corrupt)?;
            let trie = Trie::<U256>::of(entry.key, U256::state_of(self, &entry.key), written);
            let parts = trie.parts(&self.arena, split(spans_of::<U256>(written, trie.depth), trie.depth, lanes));
            self.stats.storage_lanes += (parts.len() > 1) as u64;
            tries.push((at, trie, parts.len()));
            storage.extend(parts);
        }
        let depth = self.accounts.depth;
        let groups = split(spans_of::<AccountValue>(entries, depth), depth, lanes);
        self.stats.account_lanes += (groups.len() > 1) as u64;
        let waits = |span: &Span| storage.is_empty() || entries.get(span.low..span.high).is_some_and(|some| some.iter().any(|entry| entry.writes_storage()));
        let (late, early): (Vec<Vec<Span>>, Vec<Vec<Span>>) = groups.into_iter().map(|group| group.into_iter().partition(|span| waits(span))).unzip();
        let accounts = Trie::<AccountValue>::of(ZERO_KEY, self.accounts, entries);
        let first: Vec<Part<AccountValue>> = early.into_iter().map(|spans| Part { top: depth, ..accounts.part(&self.arena, spans) }).collect();
        let whole = accounts.part(&self.arena, Vec::new());
        let ahead = |fans: &Fans| late.iter().flatten().flat_map(|span| whole.reads(fans, span)).map(|site| Need::of::<AccountValue>(&ZERO_KEY, site)).collect();
        let found = self.workers.run(store, storage, first, &ahead)?;
        self.stats.count(&found.tally);
        #[cfg(test)]
        {
            self.batch_misses.storage += found.missed.0;
            self.batch_misses.early += found.missed.1;
        }
        self.stats.settle_nanos += found.waited;
        let mut fits = found.storage.into_iter();
        for (at, trie, parts) in tries {
            let (root, _) = self.close(store, trie, fits.by_ref().take(parts).collect())?;
            self.stats.storage_tries += 1;
            entries.get_mut(at).ok_or(Error::Corrupt)?.root = Some(root);
        }
        let hashed_at = sys::time::monotonic_nanos();
        self.stats.storage_nanos += hashed_at - began;
        let accounts = Trie::<AccountValue>::of(ZERO_KEY, self.accounts, entries);
        let early: Vec<Folded<AccountValue>> = found.accounts.into_iter().collect::<Option<_>>().ok_or(Error::Corrupt)?;
        let parts = accounts.parts(&self.arena, late).into_iter().zip(early.iter()).map(|(part, early)| Part { ready: early.writes.clone(), ..part }).collect();
        let (mut fits, found) = AccountValue::run(&mut self.workers, store, parts)?;
        self.stats.count(&found.tally);
        #[cfg(test)]
        {
            self.batch_misses.accounts += found.missed.1;
        }
        self.stats.settle_nanos += found.waited;
        for (fit, early) in fits.iter_mut().zip(early.iter()) {
            if let Some(folded) = fit {
                folded.absorb(early);
            }
        }
        let closed = self.close(store, accounts, fits)?;
        self.stats.account_nanos += sys::time::monotonic_nanos() - hashed_at;
        Ok(closed)
    }

    fn grow<V: Tracked>(&mut self, store: &mut dyn Leaves, growth: &mut Growth, owner: &[u8; 32], until: u64) -> Result<bool, Error> {
        let depth = growth.depth;
        let state = TrieState { depth: depth + 1, id: growth.to, count: V::state_of(self, owner).count };
        let each = (state.count / growth.cells().max(1) as u64).max(1);
        let per = (self.config.grow_leaves / each).clamp(1, GROW_CELLS) as usize;
        let trie = Trie::<V>::of(*owner, state, &[]);
        let need = |(low, high): (usize, usize)| Need::of::<V>(owner, Site { span: Span { from: low, to: high, low: 0, high: 0 }, depth });
        loop {
            self.arena.copy_slice(growth, COPY_SLICE);
            let mut chunks: Vec<(usize, usize)> = Vec::new();
            while chunks.len() < self.workers.lanes() {
                let Some(chunk) = growth.next(per, chunks.is_empty()) else { break };
                chunks.push(chunk);
            }
            let mut warm = 0usize;
            while let Some(chunk) = chunks.get(warm) {
                if !need(*chunk).is_resident(store)? {
                    break;
                }
                warm += 1;
            }
            let cold = chunks.get(warm).copied();
            if until == UNLIMITED {
                settle(store, chunks.iter().skip(warm).map(|chunk| need(*chunk)).collect())?;
            } else if let Some((first, _)) = cold {
                growth.cursor = first;
                chunks.truncate(warm);
            }
            let spans = chunks.iter().map(|(low, high)| vec![Span { from: low * 16, to: high * 16, low: 0, high: 0 }]);
            let parts = spans.map(|spans| Part { kept: Kept::Never, top: depth, ..trie.part(&self.arena, spans) }).collect();
            let (fits, found) = V::run(&mut self.workers, store, parts)?;
            self.stats.count(&found.tally);
            self.stats.settle_nanos += found.waited;
            #[cfg(test)]
            {
                self.batch_misses.split += found.missed.0 + found.missed.1;
            }
            for (chunk, fit) in chunks.iter().zip(fits) {
                for write in fit.ok_or(Error::Corrupt)?.writes.iter() {
                    if write.level > depth {
                        self.arena.put(growth.to, write);
                    } else if self.arena.read(growth.from, write.level, write.index) != *write {
                        return Err(Error::RootMismatch);
                    }
                }
                if !growth.mark_range(chunk.0, chunk.1) {
                    return Err(Error::Corrupt);
                }
            }
            if growth.left == 0 && growth.copied() {
                return Ok(true);
            }
            if until != UNLIMITED && (cold.is_some() || sys::time::monotonic_nanos() >= until) {
                break;
            }
        }
        let mut from = growth.cursor;
        for _ in 0..GROW_AHEAD {
            let Some(chunk) = growth.peek(from, per) else { break };
            need(chunk).reach(store)?;
            from = chunk.1;
        }
        Ok(false)
    }

    fn finish_growth<V: Tracked>(&mut self, growth: &Growth, owner: &[u8; 32]) -> Result<(), Error> {
        let state = V::state_of(self, owner);
        if state.depth != growth.depth || state.id != growth.from {
            return Err(Error::Corrupt);
        }
        self.arena.frontier.watch(growth.from, false);
        V::track(self, owner, TrieState { depth: growth.depth + 1, id: growth.to, count: state.count })?;
        self.arena.release(state);
        self.stats.grows += 1;
        Ok(())
    }

    fn advance_all(&mut self, store: &mut dyn Leaves, until: u64) -> Result<(), Error> {
        store.prefetch_poll(false).map_err(Error::Store)?;
        let mut waiting = std::mem::take(&mut self.arena.growths).into_iter();
        for mut growth in waiting.by_ref() {
            let whole = match growth.owner {
                Some(owner) => self.grow::<U256>(store, &mut growth, &owner, until)?,
                None => self.grow::<AccountValue>(store, &mut growth, &ZERO_KEY, until)?,
            };
            match (whole, growth.owner) {
                (false, _) => self.arena.growths.push(growth),
                (true, Some(owner)) => self.finish_growth::<U256>(&growth, &owner)?,
                (true, None) => self.finish_growth::<AccountValue>(&growth, &ZERO_KEY)?,
            }
            if until != UNLIMITED && sys::time::monotonic_nanos() >= until {
                break;
            }
        }
        let served = std::mem::replace(&mut self.arena.growths, waiting.collect());
        self.arena.growths.extend(served);
        Ok(())
    }

    pub fn advance(&mut self, store: &mut Store, budget_nanos: u64) -> Result<usize, Error> {
        if store.head().number != self.block {
            return Ok(self.growing());
        }
        self.advance_leaves(store, budget_nanos)
    }

    pub(crate) fn advance_leaves(&mut self, store: &mut dyn Leaves, budget_nanos: u64) -> Result<usize, Error> {
        self.begin()?;
        if self.growing() == 0 {
            return Ok(0);
        }
        let began = sys::time::monotonic_nanos();
        self.turn_version();
        self.poisoned = true;
        self.advance_all(store, began.saturating_add(budget_nanos))?;
        let took = sys::time::monotonic_nanos() - began;
        self.stats.grow_nanos += took;
        self.stats.grow_longest_nanos = self.stats.grow_longest_nanos.max(took);
        self.check_fault()?;
        self.poisoned = false;
        Ok(self.growing())
    }
}
