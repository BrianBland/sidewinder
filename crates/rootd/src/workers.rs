use crate::lanes::{Batch, Done, Folded, Kind, Lane, Outcome, Part, Reads, Shelves, Tally, drain, run_parts};
use crate::pool::Pool;
use crate::state::Error;
use crate::subtrie::{prefix_end, prefix_start};
use coil::view::Reach;
use coil::{AccountValue, Leaves};
use roots::lanes::Span;
use std::sync::atomic::AtomicUsize;
use u256::U256;

const TRIES: usize = 3;
const REACH_PAGES: u64 = 4096;
const SETTLE_WIDTH: usize = 512;
const FRUITLESS: u32 = 3;
const PACKS_PER_LANE: usize = 4;
const PACK_TRIES: usize = 64;

#[derive(Clone, Copy)]
pub struct Need {
    account: Option<[u8; 32]>,
    start: [u8; 32],
    end: Option<[u8; 32]>,
}

impl Need {
    pub fn of<V: Kind>(owner: &[u8; 32], span: &Span, depth: usize) -> Need {
        let end = span.to.checked_sub(1).and_then(|last| prefix_end(last, depth));
        Need { account: V::account(owner).copied(), start: prefix_start(span.from, depth), end }
    }

    pub fn reach(&self, store: &mut dyn Leaves) -> Result<Reach, Error> {
        store.reach_range(self.account.as_ref(), &self.start, self.end.as_ref(), REACH_PAGES).map_err(Error::Store)
    }

    pub fn is_resident(&self, store: &mut dyn Leaves) -> Result<bool, Error> {
        store.range_resident(self.account.as_ref(), &self.start, self.end.as_ref(), REACH_PAGES).map_err(Error::Store)
    }
}

struct Awaited {
    need: Need,
    page: u64,
    landed: bool,
    had: Vec<u64>,
}

pub fn settle(store: &mut dyn Leaves, needs: Vec<Need>) -> Result<(), Error> {
    let mut rest = needs.into_iter();
    let mut open: Vec<Awaited> = Vec::with_capacity(SETTLE_WIDTH);
    let mut fruitless = 0u32;
    while fruitless < FRUITLESS {
        while open.len() < SETTLE_WIDTH {
            let Some(need) = rest.next() else { break };
            if let Some(page) = need.reach(store)?.waits_for() {
                open.push(Awaited { need, page, landed: false, had: Vec::new() });
            }
        }
        if open.is_empty() {
            break;
        }
        let left = store.prefetch_poll(true).map_err(Error::Store)?;
        store.read(&mut |reads| open.iter_mut().for_each(|one| one.landed = reads.holds(one.page))).map_err(Error::Store)?;
        let mut moved = false;
        let mut kept: Vec<Awaited> = Vec::with_capacity(SETTLE_WIDTH);
        for mut one in open {
            moved |= one.landed;
            if one.landed {
                one.had.push(one.page);
            }
            if one.landed || (fruitless > 0 && left == 0) {
                match one.need.reach(store)?.waits_for() {
                    Some(page) if !one.had.contains(&page) => one.page = page,
                    Some(_) | None => continue,
                }
            }
            kept.push(one);
        }
        open = kept;
        fruitless = if moved { 0 } else { fruitless + (left == 0) as u32 };
    }
    Ok(())
}

pub type Fit<V> = Option<Folded<V>>;

pub struct Found {
    pub storage: Vec<Fit<U256>>,
    pub accounts: Vec<Fit<AccountValue>>,
    pub tally: Tally,
    pub missed: (u64, u64),
    pub waited: u64,
}

struct Turn<'a, V: Kind> {
    parts: Vec<Part<'a, V>>,
    found: Vec<Fit<V>>,
}

impl<'a, V: Kind> Turn<'a, V> {
    fn new(mut parts: Vec<Part<'a, V>>) -> Turn<'a, V> {
        for (slot, part) in parts.iter_mut().enumerate() {
            part.slot = slot;
        }
        let found = parts.iter().map(|_| None).collect();
        Turn { parts, found }
    }

    fn take(&mut self, shelves: &Shelves, parts: Vec<Part<'a, V>>, outcomes: Vec<(usize, Outcome<V>)>, needs: &mut Vec<Need>) -> Result<u64, Error> {
        if outcomes.len() != parts.len() {
            return Err(Error::Corrupt);
        }
        let mut away: Vec<Option<usize>> = self.found.iter().map(|_| None).collect();
        for (slot, outcome) in outcomes {
            match outcome {
                Outcome::Folded(folded) => *self.found.get_mut(slot).ok_or(Error::Corrupt)? = Some(folded),
                Outcome::Away(cell) => *away.get_mut(slot).ok_or(Error::Corrupt)? = Some(cell),
                Outcome::Large => {}
            }
        }
        for part in parts {
            let Some(cell) = *away.get(part.slot).ok_or(Error::Corrupt)? else { continue };
            needs.push(Need::of::<V>(&part.owner, &part.cell(cell), part.depth));
            let unheld = part.spans.iter().filter(|span| !part.memo_key(span).is_some_and(|key| V::shelf(shelves).holds(&key)));
            needs.extend(unheld.map(|span| Need::of::<V>(&part.owner, span, part.depth)));
            self.parts.push(part);
        }
        Ok(self.parts.len() as u64)
    }

    fn finish(&mut self, lane: &mut Lane, shelves: &Shelves, store: &mut dyn Leaves, tally: &mut Tally) -> Result<(), Error> {
        for part in std::mem::take(&mut self.parts) {
            match run_parts(lane, Reads::Store(store), shelves, std::slice::from_ref(&part), tally)?.pop() {
                Some((slot, Outcome::Folded(folded))) => *self.found.get_mut(slot).ok_or(Error::Corrupt)? = Some(folded),
                Some((_, Outcome::Large)) => {}
                Some((_, Outcome::Away(_))) | None => return Err(Error::Corrupt),
            }
        }
        Ok(())
    }
}

fn pack(parts: &mut [Part<U256>], lanes: usize) -> Vec<(usize, usize)> {
    parts.sort_by_cached_key(|part| std::cmp::Reverse(part.weight()));
    let total: usize = parts.iter().map(|part| part.weight()).sum();
    let target = (total / (lanes * PACKS_PER_LANE)).max(1);
    let mut packs = Vec::new();
    let (mut low, mut weight) = (0usize, 0usize);
    for (at, part) in parts.iter().enumerate() {
        weight += part.weight();
        if weight >= target || at + 1 - low >= PACK_TRIES || at + 1 == parts.len() {
            packs.push((low, at + 1));
            (low, weight) = (at + 1, 0);
        }
    }
    packs
}

struct Crew {
    lane: Lane,
    pool: Option<Pool>,
    lanes: usize,
}

impl Crew {
    fn drain(&mut self, store: &dyn Leaves, batch: &Batch) -> Result<Done, Error> {
        if self.lanes > 1 && batch.len() > 1 && self.pool.is_none() {
            self.pool = Some(Pool::new(self.lanes - 1));
        }
        let mut done = Err(Error::Corrupt);
        let (pool, lane) = (&mut self.pool, &mut self.lane);
        let read = store.read(&mut |reads| {
            done = match pool {
                Some(pool) if batch.len() > 1 => pool.run(lane, reads, batch),
                _ => drain(lane, reads, batch, &AtomicUsize::new(0)),
            }
        });
        read.map_err(Error::Store)?;
        done
    }
}

pub struct Workers {
    crew: Crew,
    pub shelves: Shelves,
}

impl Workers {
    pub fn new(lanes: usize, memo_bytes: usize) -> Workers {
        Workers { crew: Crew { lane: Lane::new(), pool: None, lanes: lanes.max(1) }, shelves: Shelves::new(memo_bytes) }
    }

    pub fn lanes(&self) -> usize {
        self.crew.lanes
    }

    pub fn is_broken(&self) -> bool {
        self.crew.lane.is_broken()
    }

    pub fn ready(&self) {
        if let Some(pool) = &self.crew.pool {
            pool.prime();
        }
    }

    pub fn run<'a>(&mut self, store: &mut dyn Leaves, storage: Vec<Part<'a, U256>>, accounts: Vec<Part<'a, AccountValue>>, ahead: &[Need]) -> Result<Found, Error> {
        let mut found = Found { storage: Vec::new(), accounts: Vec::new(), tally: Tally::default(), missed: (0, 0), waited: 0 };
        let mut slots = Turn::new(storage);
        let mut tops = Turn::new(accounts);
        for turn in 0..TRIES {
            if slots.parts.is_empty() && tops.parts.is_empty() {
                break;
            }
            let mut storage = std::mem::take(&mut slots.parts);
            let packs = pack(storage.as_mut_slice(), self.crew.lanes);
            let batch = Batch { storage, packs, accounts: std::mem::take(&mut tops.parts), shelves: &self.shelves };
            let done = self.crew.drain(store, &batch)?;
            let Batch { storage, accounts, .. } = batch;
            let mut needs: Vec<Need> = Vec::new();
            found.tally.absorb(&done.tally);
            found.missed.0 += slots.take(&self.shelves, storage, done.storage, &mut needs)?;
            found.missed.1 += tops.take(&self.shelves, accounts, done.accounts, &mut needs)?;
            if turn == 0 && !needs.is_empty() {
                needs.extend_from_slice(ahead);
            }
            let began = sys::time::monotonic_nanos();
            settle(store, needs)?;
            found.waited += sys::time::monotonic_nanos() - began;
        }
        slots.finish(&mut self.crew.lane, &self.shelves, store, &mut found.tally)?;
        tops.finish(&mut self.crew.lane, &self.shelves, store, &mut found.tally)?;
        found.storage = slots.found;
        found.accounts = tops.found;
        Ok(found)
    }

    pub fn run_here<V: Kind>(&mut self, store: &mut dyn Leaves, part: Part<V>, tally: &mut Tally) -> Result<Folded<V>, Error> {
        match run_parts(&mut self.crew.lane, Reads::Store(store), &self.shelves, std::slice::from_ref(&part), tally)?.pop() {
            Some((_, Outcome::Folded(folded))) => Ok(folded),
            _ => Err(Error::Corrupt),
        }
    }
}
