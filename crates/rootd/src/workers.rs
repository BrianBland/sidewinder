use crate::fans::Fans;
use crate::lanes::{Batch, Done, Folded, Kind, Lane, Outcome, Part, Reads, Site, Tally, drain, run_parts};
use crate::pool::{Job, Pool};
use crate::state::Error;
use crate::subtrie::{prefix_end, prefix_start};
use coil::{AccountValue, Leaves};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;
use u256::U256;

const TRIES: usize = 3;
pub const REACH_PAGES: u64 = 4096;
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
    pub fn of<V: Kind>(owner: &[u8; 32], site: Site) -> Need {
        let Site { span, depth } = site;
        let end = span.to.checked_sub(1).and_then(|last| prefix_end(last, depth));
        Need { account: V::account(owner).copied(), start: prefix_start(span.from, depth), end }
    }

    pub fn reach(&self, store: &mut dyn Leaves) -> Result<Option<u64>, Error> {
        store.reach_range(self.account.as_ref(), &self.start, self.end.as_ref(), REACH_PAGES).map_err(Error::Store)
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
            if let Some(page) = need.reach(store)? {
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
                match one.need.reach(store)? {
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

pub type Outcomes<V> = Vec<(usize, Outcome<V>)>;

#[derive(Default)]
pub struct Found {
    pub storage: Outcomes<U256>,
    pub accounts: Outcomes<AccountValue>,
    pub tally: Tally,
    pub missed: (u64, u64),
    pub waited: u64,
}

fn take<'a, V: Kind>(fans: &Fans, parts: Vec<Part<'a, V>>, outcomes: Outcomes<V>, found: &mut Outcomes<V>, needs: &mut Vec<Need>) -> Result<Vec<Part<'a, V>>, Error> {
    if outcomes.len() != parts.len() {
        return Err(Error::Corrupt);
    }
    let mut away: BTreeMap<usize, Site> = BTreeMap::new();
    for (slot, outcome) in outcomes {
        match outcome {
            Outcome::Away(site) => drop(away.insert(slot, site)),
            Outcome::Folded(_) | Outcome::Large | Outcome::Lacks(_) => found.push((slot, outcome)),
        }
    }
    let mut left = Vec::new();
    for part in parts {
        let Some(site) = away.get(&part.slot) else { continue };
        needs.push(Need::of::<V>(&part.owner, *site));
        needs.extend(part.spans.iter().flat_map(|span| part.reads(fans, span)).map(|site| Need::of::<V>(&part.owner, site)));
        left.push(part);
    }
    Ok(left)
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

pub struct Crew {
    lane: Lane,
    pool: Option<Pool>,
    lanes: usize,
}

impl Crew {
    pub fn run(&mut self, parts: usize, job: &Job) -> Result<Done, Error> {
        if self.lanes < 2 || parts < 2 {
            return job(&mut self.lane);
        }
        self.pool.get_or_insert_with(|| Pool::new(self.lanes - 1)).run(&mut self.lane, job)
    }

    fn drain(&mut self, store: &dyn Leaves, batch: &Batch) -> Result<Done, Error> {
        let mut done = Err(Error::Corrupt);
        let read = store.read(&mut |reads| {
            let next = AtomicUsize::new(0);
            done = self.run(batch.len(), &|lane: &mut Lane| drain(lane, reads, batch, &next));
        });
        read.map_err(Error::Store)?;
        done
    }

    fn finish<V: Kind>(&mut self, store: &mut dyn Leaves, fans: &Fans, parts: Vec<Part<V>>, found: &mut Outcomes<V>, tally: &mut Tally) -> Result<(), Error> {
        for part in parts {
            found.extend(run_parts(&mut self.lane, Reads::Store(store), fans, std::slice::from_ref(&part), tally)?);
        }
        Ok(())
    }
}

pub struct Workers {
    crew: Option<Crew>,
    lanes: usize,
    pub fans: Fans,
}

impl Workers {
    pub fn new(lanes: usize, memo_bytes: usize) -> Workers {
        let lanes = lanes.max(1);
        Workers { crew: Some(Crew { lane: Lane::new(), pool: None, lanes }), lanes, fans: Fans::new(memo_bytes) }
    }

    pub fn lanes(&self) -> usize {
        self.lanes
    }

    pub fn is_broken(&self) -> bool {
        self.crew.as_ref().is_none_or(|crew| crew.lane.is_broken())
    }

    pub fn ready(&self) {
        if let Some(pool) = self.crew.as_ref().and_then(|crew| crew.pool.as_ref()) {
            pool.prime();
        }
    }

    pub fn lend_crew(&mut self) -> Result<Crew, Error> {
        self.crew.take().ok_or(Error::Poisoned)
    }

    pub fn give_back(&mut self, crew: Crew) {
        self.crew = Some(crew);
    }

    pub fn run<'a>(&'a mut self, store: &mut dyn Leaves, mut storage: Vec<Part<'a, U256>>, mut accounts: Vec<Part<'a, AccountValue>>, ahead: &[Part<'a, AccountValue>]) -> Result<Found, Error> {
        let Workers { crew, fans, lanes } = self;
        let crew = crew.as_mut().ok_or(Error::Poisoned)?;
        let mut found = Found::default();
        for turn in 0..TRIES {
            if storage.is_empty() && accounts.is_empty() {
                break;
            }
            let packs = pack(storage.as_mut_slice(), *lanes);
            let batch = Batch { storage, packs, accounts, fans };
            let done = crew.drain(store, &batch)?;
            let mut needs: Vec<Need> = Vec::new();
            found.tally.absorb(&done.tally);
            storage = take(fans, batch.storage, done.storage, &mut found.storage, &mut needs)?;
            accounts = take(fans, batch.accounts, done.accounts, &mut found.accounts, &mut needs)?;
            found.missed.0 += storage.len() as u64;
            found.missed.1 += accounts.len() as u64;
            if turn == 0 && !needs.is_empty() {
                let sites = ahead.iter().flat_map(|part| part.spans.iter().flat_map(|span| part.reads(fans, span)).map(|site| (part.owner, site)));
                needs.extend(sites.map(|(owner, site)| Need::of::<AccountValue>(&owner, site)));
            }
            let began = sys::time::monotonic_nanos();
            settle(store, needs)?;
            found.waited += sys::time::monotonic_nanos() - began;
        }
        crew.finish(store, fans, storage, &mut found.storage, &mut found.tally)?;
        crew.finish(store, fans, accounts, &mut found.accounts, &mut found.tally)?;
        Ok(found)
    }

    pub fn run_here<V: Kind>(&mut self, store: &mut dyn Leaves, part: Part<V>, tally: &mut Tally) -> Result<Folded<V>, Error> {
        let lane = &mut self.crew.as_mut().ok_or(Error::Poisoned)?.lane;
        match run_parts(lane, Reads::Store(store), &self.fans, std::slice::from_ref(&part), tally)?.pop() {
            Some((_, Outcome::Folded(folded))) => Ok(folded),
            Some((_, Outcome::Away(_) | Outcome::Large | Outcome::Lacks(_))) | None => Err(Error::Corrupt),
        }
    }
}
