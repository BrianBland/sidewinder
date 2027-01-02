use crate::fill::{Gap, Owner, Storages};
use crate::foresight::Cells;
use crate::image::LEAST_SAVED;
use crate::lanes::{AccountEntry, Change, Folded, Kept, Kind, Outcome, Part, Site, Span, Tally, Tops, Wanted, Write};
use crate::state::{Error, RootState};
use crate::strip::CellRef;
use crate::subtrie::{next_depth, prefix_of, root_of_ref, MAX_DEPTH, TAG_EMPTY, TAG_HASH};
use crate::table::TrieState;
use crate::tops::{Arena, Old};
use crate::workers::{Need, Outcomes};
use coil::changes::{AccountChange, SlotChange};
use coil::{AccountValue, ChangeSet, Leaves, Store};
use sys::time::monotonic_nanos;
use trie::{NodeRef, EMPTY_ROOT};
use u256::U256;

const TOP: usize = 1;
const PARTS_PER_LANE: usize = 2;
const SPLIT_CELLS: usize = 32;
const PLANTED_TOGETHER: usize = 4;
const ZERO_KEY: [u8; 32] = [0u8; 32];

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
    Refused,
    Arena(u32),
}

struct Trie<'a, V: Kind> {
    owner: [u8; 32],
    depth: usize,
    place: Place,
    count: u64,
    changes: &'a [V::Change],
}

impl<V: Kind> Clone for Trie<'_, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<V: Kind> Copy for Trie<'_, V> {}

impl<'a, V: Kind> Trie<'a, V> {
    fn of(owner: [u8; 32], state: TrieState, changes: &'a [V::Change]) -> Trie<'a, V> {
        let place = if state.depth == 0 { Place::Nowhere } else { Place::Arena(state.id) };
        Trie { owner, depth: state.depth, place, count: state.count, changes }
    }

    fn owner(&self) -> Owner {
        V::account(&self.owner).copied()
    }

    fn state(&self) -> TrieState {
        match self.place {
            Place::Nowhere | Place::Refused => TrieState { depth: 0, id: 0, count: self.count },
            Place::Arena(id) => TrieState { depth: self.depth, id, count: self.count },
        }
    }

    fn part<'b>(&self, arena: &'b Arena, spans: &'b [Span], ready: &'b [Write]) -> Part<'b, V>
    where
        'a: 'b,
    {
        let (kept, tops) = match self.place {
            Place::Nowhere => (Kept::Whole, Tops::Blank),
            Place::Refused => (Kept::Never, Tops::Blank),
            Place::Arena(id) => (arena.kept(id), arena.tops(id)),
        };
        Part { slot: 0, owner: self.owner, kept, tops, depth: self.depth, from: self.depth, top: 0, changes: self.changes, spans, ready, keeps_olds: arena.olds.is_some() }
    }

    fn jobs(self, groups: Vec<Vec<Span>>) -> impl Iterator<Item = Job<'a, V>> {
        let top = if groups.len() > 1 { TOP } else { 0 };
        groups.into_iter().map(move |spans| Job { trie: self, top, spans, ready: Vec::new() })
    }
}

struct Job<'a, V: Kind> {
    trie: Trie<'a, V>,
    top: usize,
    spans: Vec<Span>,
    ready: Vec<Write>,
}

impl<'a, V: Kind> Job<'a, V> {
    fn part<'b>(&'b self, arena: &'b Arena, slot: usize) -> Part<'b, V> {
        Part { slot, top: self.top, ..self.trie.part(arena, &self.spans, &self.ready) }
    }

    fn renew(&mut self, roots: &RootState) {
        if let Place::Nowhere = self.trie.place {
            let mut trie = Trie::of(self.trie.owner, roots.state_of(&self.trie.owner()), self.trie.changes);
            if trie.depth == 0 {
                trie.place = Place::Refused;
            }
            *self = Job { trie, top: 0, spans: spans_of::<V>(trie.changes, trie.depth), ready: Vec::new() };
        }
    }
}

fn parts<'b, V: Kind>(jobs: &'b [Job<V>], folded: &[Option<Folded<V>>], arena: &'b Arena) -> Vec<Part<'b, V>> {
    jobs.iter().zip(folded).enumerate().filter(|(_, (_, folded))| folded.is_none()).map(|(slot, (job, _))| job.part(arena, slot)).collect()
}

fn place<V: Kind>(jobs: &[Job<V>], folded: &mut [Option<Folded<V>>], outcomes: Outcomes<V>, gaps: &mut Vec<Gap>) -> Result<(), Error> {
    for (slot, outcome) in outcomes {
        let (job, folded) = jobs.get(slot).zip(folded.get_mut(slot)).ok_or(Error::Corrupt)?;
        match outcome {
            Outcome::Folded(done) => *folded = Some(done),
            Outcome::Large => gaps.push(Gap::Trie(job.trie.owner())),
            Outcome::Lacks(chunk) => gaps.push(Gap::Chunk(job.trie.owner(), chunk)),
            Outcome::Away(_) => return Err(Error::Corrupt),
        }
    }
    Ok(())
}

pub struct Planting {
    id: u32,
    depth: usize,
    next: usize,
    leaves: u64,
}

fn root_of_top<V: Kind>(folded: &Folded<V>) -> Result<[u8; 32], Error> {
    folded.writes.first().map(|top| root_of_ref(top.tag, &top.bytes)).ok_or(Error::Corrupt)
}

impl RootState {
    fn join<V: Kind>(&mut self, store: &mut dyn Leaves, trie: &Trie<V>, (from, top): (usize, usize), ready: &[Write]) -> Result<Folded<V>, Error> {
        let part = Part { from, top, ..trie.part(&self.arena, &[], ready) };
        let mut tally = Tally::default();
        let folded = self.workers.run_here(store, part, &mut tally)?;
        self.stats.count(&tally);
        Ok(folded)
    }

    fn run(&mut self, store: &mut dyn Leaves, storage: &mut [Job<U256>], accounts: &mut [Job<AccountValue>], ahead: &[Job<AccountValue>]) -> Result<(Vec<Folded<U256>>, Vec<Folded<AccountValue>>), Error> {
        let (mut slots, mut tops) = (Vec::new(), Vec::new());
        slots.resize_with(storage.len(), || None);
        tops.resize_with(accounts.len(), || None);
        loop {
            let arena = &self.arena;
            let ahead: Vec<Part<AccountValue>> = ahead.iter().map(|job| job.part(arena, 0)).collect();
            let found = self.workers.run(store, parts(storage, &slots, arena), parts(accounts, &tops, arena), &ahead)?;
            self.stats.count(&found.tally);
            self.stats.settle_nanos += found.waited;
            #[cfg(test)]
            {
                self.batch_misses.storage += found.missed.0;
                self.batch_misses.accounts += found.missed.1;
            }
            let mut gaps = Vec::new();
            place(storage, &mut slots, found.storage, &mut gaps)?;
            place(accounts, &mut tops, found.accounts, &mut gaps)?;
            if gaps.is_empty() {
                let (slots, tops) = (slots.into_iter().collect::<Option<_>>(), tops.into_iter().collect::<Option<_>>());
                return slots.zip(tops).ok_or(Error::Corrupt);
            }
            self.fill(store, gaps)?;
            storage.iter_mut().zip(&slots).filter(|(_, folded)| folded.is_none()).for_each(|(job, _)| job.renew(self));
            accounts.iter_mut().zip(&tops).filter(|(_, folded)| folded.is_none()).for_each(|(job, _)| job.renew(self));
        }
    }

    fn close<V: Kind>(&mut self, store: &mut dyn Leaves, mut trie: Trie<V>, folds: Vec<Folded<V>>) -> Result<([u8; 32], Olds<V>), Error> {
        let mut ready: Vec<Write> = Vec::new();
        let mut olds = Vec::new();
        let split = folds.len() > 1;
        let mut root = EMPTY_ROOT;
        for folded in folds {
            match trie.place {
                Place::Nowhere | Place::Refused => (trie.count, root) = (folded.after, root_of_top(&folded)?),
                Place::Arena(_) => trie.count = (trie.count + folded.after).checked_sub(folded.before).ok_or(Error::Corrupt)?,
            }
            self.keep_olds_of(folded.replaced);
            if split {
                ready.extend(folded.writes);
            }
            olds.extend(folded.olds);
        }
        if split {
            let top = self.join(store, &trie, (TOP, 0), &ready)?;
            self.keep_olds_of(top.replaced);
        }
        if let Place::Arena(id) = trie.place {
            root = self.arena.root_at(id);
        }
        self.keep_track(&trie.owner(), trie.state())?;
        Ok((root, olds))
    }

    fn keep_olds_of(&mut self, replaced: Vec<Old>) {
        if let Some(olds) = self.arena.olds.as_mut() {
            olds.extend(replaced);
        }
    }

    pub(crate) fn state_of(&self, owner: &Owner) -> TrieState {
        match owner {
            None => self.accounts,
            Some(key) => self.storage.get(key).unwrap_or(TrieState::untracked()),
        }
    }

    fn track(&mut self, owner: &Owner, state: TrieState) -> Result<(), Error> {
        match owner {
            None => self.track_accounts(state),
            Some(key) if state.depth == 0 => drop(self.storage.remove(key)),
            Some(key) => {
                if !self.storage.put(key, state, self.arena.frontier.place(state.id)) {
                    return Err(Error::Corrupt);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn keep_track(&mut self, owner: &Owner, state: TrieState) -> Result<(), Error> {
        self.track(owner, state)?;
        if next_depth(state.depth, state.count, self.config.leaves_of(owner)) != state.depth {
            self.uneven.insert(*owner, state.count);
        } else if !self.uneven.is_empty() {
            self.uneven.remove(owner);
        }
        Ok(())
    }

    pub(crate) fn note_shape(&mut self, owner: &Owner) {
        let state = self.state_of(owner);
        if let Some(key) = owner {
            if state.depth >= LEAST_SAVED {
                self.deep.insert(*key);
            } else {
                self.deep.remove(key);
            }
        }
        if state.depth > 0 && self.arena.frontier.missing(state.id) > 0 {
            self.hollow.insert(*owner);
        } else {
            self.hollow.remove(owner);
        }
    }

    fn is_hollow(&self) -> bool {
        !self.hollow.is_empty() || !self.waiting.is_empty()
    }

    fn reshape_all(&mut self, store: &mut dyn Leaves) -> Result<(), Error> {
        for (owner, count) in std::mem::take(&mut self.uneven) {
            let state = TrieState { count, ..self.state_of(&owner) };
            let wanted = next_depth(state.depth, count, self.config.leaves_of(&owner));
            let least = wanted.min(state.depth);
            let depth = self.arena.reach(wanted, least);
            self.stats.refused += (depth < wanted) as u64;
            if depth != state.depth && (depth == 0 || depth > least || self.arena.fits(depth)) {
                self.reshape(store, &owner, state, depth)?;
            }
        }
        Ok(())
    }

    fn reshape(&mut self, store: &mut dyn Leaves, owner: &Owner, state: TrieState, depth: usize) -> Result<(), Error> {
        let id = if depth == 0 {
            0
        } else if state.depth == 0 {
            let root = match owner {
                None => self.root,
                Some(key) => store.account_hashed(key)?.ok_or(Error::Corrupt)?.storage_root,
            };
            let id = self.arena.alloc(depth, 0)?;
            self.arena.put(id, &Write { level: 0, index: 0, tag: TAG_HASH, bytes: root });
            id
        } else {
            self.arena.reshaped(state, depth)?
        };
        self.stats.grows += (depth > state.depth) as u64;
        self.stats.collapses += (depth < state.depth) as u64;
        self.workers.fans.remove(&owner.unwrap_or(ZERO_KEY));
        self.arena.release(state);
        self.track(owner, TrieState { depth, id, count: state.count })?;
        self.note_shape(owner);
        Ok(())
    }

    pub(crate) fn root_of_storage(&mut self, store: &mut dyn Leaves, owner: &[u8; 32]) -> Result<[u8; 32], Error> {
        let state = self.state_of(&Some(*owner));
        if state.depth > 0 {
            return Ok(self.arena.root_at(state.id));
        }
        let mut jobs: Vec<Job<U256>> = Trie::of(*owner, state, &[]).jobs(vec![vec![Span { from: 0, to: 1, low: 0, high: 0 }]]).collect();
        let (folds, _) = self.run(store, &mut jobs, &mut [], &[])?;
        Ok(self.close(store, jobs.pop().ok_or(Error::Corrupt)?.trie, folds)?.0)
    }

    pub fn build_accounts(&mut self, store: &mut dyn Leaves, block: u64) -> Result<[u8; 32], Error> {
        self.rebuild(store, Storages::Kept, block)
    }

    pub fn plant(&mut self, depth: usize) -> Result<Option<Planting>, Error> {
        self.check_fault()?;
        self.storages = Storages::Kept;
        if depth == 0 || depth > MAX_DEPTH || !self.arena.fits(depth) {
            return Ok(None);
        }
        Ok(Some(Planting { id: self.arena.alloc(depth, depth)?, depth, next: 0, leaves: 0 }))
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

    fn plant_close<V: Kind>(&mut self, store: &mut dyn Leaves, owner: &[u8; 32], mut planting: Planting) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        self.poisoned = true;
        let Planting { id, depth, leaves, .. } = planting;
        self.plant_empty(&mut planting, 1usize << (4 * depth) as u32);
        let trie = Trie::<V>::of(*owner, TrieState { depth, id, count: leaves }, &[]);
        let level = depth.saturating_sub(PLANTED_TOGETHER);
        let width = 4 * (depth - level) as u32;
        let mut tops: Vec<Write> = Vec::new();
        for piece in 0..1usize << (4 * level) as u32 {
            let cells: Vec<Write> = (piece << width..(piece + 1) << width).map(|cell| self.arena.read(id, depth, cell)).collect();
            let folded = self.join(store, &trie, (depth, level), &cells)?;
            tops.extend(folded.writes);
        }
        let folded = self.join(store, &trie, (level, 0), &tops)?;
        self.arena.release(self.state_of(&trie.owner()));
        self.workers.fans.remove(owner);
        self.keep_track(&trie.owner(), trie.state())?;
        self.note_shape(&trie.owner());
        self.check_fault()?;
        self.poisoned = false;
        root_of_top(&folded)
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

    pub(crate) fn cells<V: Kind>(&self, owner: &[u8; 32]) -> Cells {
        let trie = Trie::<V>::of(*owner, self.state_of(&V::account(owner).copied()), &[]);
        let id = match trie.place {
            Place::Nowhere | Place::Refused => None,
            Place::Arena(id) => Some(id),
        };
        Cells { kept: trie.part(&self.arena, &[], &[]).kept, depth: trie.depth, trie: id }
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
            self.uneven.remove(&Some(entry.key));
            self.hollow.remove(&Some(entry.key));
            self.deep.remove(&entry.key);
            self.workers.fans.remove(&entry.key);
        }
        Ok(())
    }

    fn gaps_under<V: Kind>(&self, jobs: &[Job<V>], gaps: &mut Vec<Gap>) {
        for job in jobs {
            let Place::Arena(id) = job.trie.place else { continue };
            if self.arena.frontier.missing(id) > 0 {
                let chunks = job.spans.iter().filter_map(|span| self.arena.tops(id).chunk_missing(job.trie.depth, span.from));
                gaps.extend(chunks.map(|chunk| Gap::Chunk(job.trie.owner(), chunk)));
            }
        }
    }

    fn fill_under(&mut self, store: &mut dyn Leaves, storage: &[Job<U256>], accounts: [&[Job<AccountValue>]; 2]) -> Result<(), Error> {
        let mut gaps = Vec::new();
        self.gaps_under(storage, &mut gaps);
        accounts.iter().for_each(|jobs| self.gaps_under(jobs, &mut gaps));
        if gaps.is_empty() {
            return Ok(());
        }
        ask_for(store, storage)?;
        accounts.iter().try_for_each(|jobs| ask_for(store, jobs))?;
        self.fill(store, gaps)
    }

    fn fold(&mut self, store: &mut dyn Leaves, slots: &[SlotChange], entries: &mut [AccountEntry]) -> Result<([u8; 32], Olds<AccountValue>), Error> {
        let began = monotonic_nanos();
        self.ready();
        self.forget_deleted(slots, entries)?;
        let lanes = self.workers.lanes();
        let (mut tries, mut storage): (Vec<(usize, usize)>, Vec<Job<U256>>) = (Vec::new(), Vec::new());
        for (at, entry) in entries.iter().enumerate().filter(|(_, entry)| entry.writes_storage()) {
            let written = slots.get(entry.slot_start..entry.slot_end).ok_or(Error::Corrupt)?;
            let trie = Trie::<U256>::of(entry.key, self.state_of(&Some(entry.key)), written);
            let groups = split(spans_of::<U256>(written, trie.depth), trie.depth, lanes);
            self.stats.storage_lanes += (groups.len() > 1) as u64;
            tries.push((at, groups.len()));
            storage.extend(trie.jobs(groups));
        }
        let accounts = Trie::<AccountValue>::of(ZERO_KEY, self.accounts, entries);
        let groups = split(spans_of::<AccountValue>(entries, accounts.depth), accounts.depth, lanes);
        self.stats.account_lanes += (groups.len() > 1) as u64;
        let waits = |span: &Span| storage.is_empty() || accounts.depth == 0 || entries.get(span.low..span.high).is_some_and(|some| some.iter().any(|entry| entry.writes_storage()));
        let (late, early): (Vec<Vec<Span>>, Vec<Vec<Span>>) = groups.into_iter().map(|group| group.into_iter().partition(|span| waits(span))).unzip();
        let mut early: Vec<Job<AccountValue>> = accounts.jobs(early).map(|job| Job { top: accounts.depth, ..job }).collect();
        let late: Vec<Job<AccountValue>> = accounts.jobs(late).collect();
        self.fill_under(store, &storage, [&early, &late])?;
        let (folds, early) = self.run(store, &mut storage, &mut early, &late)?;
        let late: Vec<Vec<Span>> = late.into_iter().map(|job| job.spans).collect();
        let (mut folds, mut jobs) = (folds.into_iter(), storage.into_iter());
        for (at, parts) in tries {
            let trie = jobs.by_ref().take(parts).last().ok_or(Error::Corrupt)?.trie;
            let (root, _) = self.close(store, trie, folds.by_ref().take(parts).collect())?;
            self.stats.storage_tries += 1;
            entries.get_mut(at).ok_or(Error::Corrupt)?.root = Some(root);
        }
        let hashed_at = monotonic_nanos();
        self.stats.storage_nanos += hashed_at - began;
        let accounts = Trie::<AccountValue>::of(ZERO_KEY, self.accounts, entries);
        let mut jobs: Vec<Job<AccountValue>> = accounts.jobs(late).zip(&early).map(|(job, early)| Job { ready: early.writes.clone(), ..job }).collect();
        let (_, mut folds) = self.run(store, &mut [], &mut jobs, &[])?;
        folds.iter_mut().zip(&early).for_each(|(folded, early)| folded.absorb(early));
        let closed = self.close(store, jobs.pop().ok_or(Error::Corrupt)?.trie, folds)?;
        self.stats.account_nanos += monotonic_nanos() - hashed_at;
        Ok(closed)
    }

    pub fn advance(&mut self, store: &mut Store, budget: u64) -> Result<bool, Error> {
        if store.head().number != self.block {
            return Ok(self.is_hollow());
        }
        self.begin()?;
        self.poisoned = true;
        self.reshape_all(store)?;
        let (began, mut spent) = (monotonic_nanos(), 0);
        while self.is_hollow() && spent < budget {
            self.fill_some(store, budget)?;
            spent = monotonic_nanos() - began;
        }
        self.check_fault()?;
        self.poisoned = false;
        Ok(self.is_hollow())
    }
}

fn ask_for<V: Kind>(store: &mut dyn Leaves, jobs: &[Job<V>]) -> Result<(), Error> {
    for Job { trie, spans, .. } in jobs {
        for span in spans {
            let _ = Need::of::<V>(&trie.owner, Site { span: *span, depth: trie.depth }).reach(store)?;
        }
    }
    Ok(())
}
