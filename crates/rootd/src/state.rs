use crate::workers::Workers;
use crate::lanes::Tally;
use crate::lookout::Lookout;
use crate::fill::{Owner, Storages};
use crate::table::{Signs, Table, TrieState};
use crate::tops::{Arena, Olds};
use coil::{ChangeSet, Frontier, Leaves};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use sysraw::PageBacking;
use trie::EMPTY_ROOT;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Store(coil::Error),
    InvalidChange,
    OrphanStorage,
    RootMismatch,
    Corrupt,
    Poisoned,
}

impl From<coil::Error> for Error {
    fn from(error: coil::Error) -> Error {
        Error::Store(error)
    }
}

#[derive(Clone, Copy)]
pub struct Config {
    pub account_leaves: u64,
    pub storage_leaves: u64,
    pub arena_bytes: usize,
    pub backing: PageBacking,
    pub memo_bytes: usize,
    pub root_lanes: usize,
}

impl Config {
    pub fn new() -> Config {
        Config {
            account_leaves: 16,
            storage_leaves: 8,
            arena_bytes: 1 << 30,
            backing: PageBacking::Transparent,
            memo_bytes: 768 << 20,
            root_lanes: 4,
        }
    }

    pub(crate) fn leaves_of(&self, owner: &Owner) -> u64 {
        if owner.is_some() { self.storage_leaves } else { self.account_leaves }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Stats {
    pub slots_refreshed: u64,
    pub leaves_scanned: u64,
    pub leaves_hashed: u64,
    pub nodes_hashed: u64,
    pub chain_recomputes: u64,
    pub fills: u64,
    pub collapses: u64,
    pub storage_tries: u64,
    pub memo_hits: u64,
    pub memo_misses: u64,
    pub storage_nanos: u64,
    pub account_nanos: u64,
    pub settle_nanos: u64,
    pub account_lanes: u64,
    pub storage_lanes: u64,
    pub refused: u64,
    pub grows: u64,
}

impl Stats {
    pub(crate) fn count(&mut self, tally: &Tally) {
        self.slots_refreshed += tally.cells;
        self.leaves_scanned += tally.scanned;
        self.leaves_hashed += tally.leaves_hashed;
        self.nodes_hashed += tally.nodes_hashed;
        self.chain_recomputes += tally.rehung;
        self.memo_hits += tally.hits;
        self.memo_misses += tally.cells - tally.hits;
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub(crate) struct BatchMisses {
    pub storage: u64,
    pub accounts: u64,
}

pub struct RootState {
    pub(crate) config: Config,
    pub(crate) arena: Arena,
    pub(crate) workers: Workers,
    pub(crate) stats: Stats,
    #[cfg(test)]
    pub(crate) batch_misses: BatchMisses,
    pub(crate) accounts: TrieState,
    accounts_sign: Arc<AtomicU64>,
    version: Arc<AtomicU64>,
    pub(crate) storage: Table,
    pub(crate) root: [u8; 32],
    pub(crate) block: u64,
    pub(crate) poisoned: bool,
    pub(crate) storages: Storages,
    pub(crate) uneven: BTreeMap<Owner, u64>,
    pub(crate) hollow: BTreeSet<Owner>,
    pub(crate) waiting: Vec<[u8; 32]>,
    pub(crate) deep: BTreeSet<[u8; 32]>,
}

impl RootState {
    pub fn empty(config: Config) -> Result<RootState, Error> {
        Ok(RootState {
            config,
            arena: Arena::new(Frontier::new(config.arena_bytes, config.backing)?),
            workers: Workers::new(config.root_lanes, config.memo_bytes),
            stats: Stats::default(),
            #[cfg(test)]
            batch_misses: BatchMisses::default(),
            accounts: TrieState::untracked(),
            accounts_sign: Arc::new(AtomicU64::new(0)),
            version: Arc::new(AtomicU64::new(0)),
            storage: Table::new(),
            root: EMPTY_ROOT,
            block: 0,
            poisoned: false,
            storages: Storages::Built,
            uneven: BTreeMap::new(),
            hollow: BTreeSet::new(),
            waiting: Vec::new(),
            deep: BTreeSet::new(),
        })
    }

    pub fn build(store: &mut dyn Leaves, config: Config, block: u64) -> Result<RootState, Error> {
        let mut state = RootState::empty(config)?;
        state.rebuild(store, Storages::Built, block)?;
        Ok(state)
    }

    pub(crate) fn check_fault(&self) -> Result<(), Error> {
        if self.arena.frontier.is_faulted() || self.storage.is_broken() || self.workers.is_broken() {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    pub(crate) fn track_accounts(&mut self, state: TrieState) {
        self.accounts = state;
        let packed = if state.depth > 0 { self.arena.frontier.place(state.id).pack() } else { 0 };
        self.accounts_sign.store(packed, std::sync::atomic::Ordering::Release);
    }

    pub fn lookout(&self) -> Lookout {
        Lookout::new(self.arena.frontier.window(), Signs::of(self.storage.rows()), Arc::clone(&self.accounts_sign), Arc::clone(&self.version))
    }

    pub fn keep_olds(&mut self) {
        self.arena.olds.get_or_insert_default();
    }

    pub fn take_olds(&mut self) -> Olds {
        let list = self.arena.olds.as_mut().map_or(Vec::new(), std::mem::take);
        Olds { version: self.version.load(std::sync::atomic::Ordering::Relaxed), list }
    }

    pub(crate) fn turn_version(&self) {
        if self.arena.olds.is_some() {
            self.version.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn block(&self) -> u64 {
        self.block
    }

    pub fn account_trie(&self) -> TrieState {
        self.accounts
    }

    pub fn storage_trie(&self, account_key: &[u8; 32]) -> Option<TrieState> {
        self.storage.get(account_key)
    }

    pub fn tracked_storage_tries(&self) -> usize {
        self.storage.len()
    }

    pub fn arena_used(&self) -> usize {
        self.arena.frontier.used()
    }

    pub fn arena_limit(&self) -> usize {
        self.arena.frontier.capacity()
    }

    pub fn merge_pages(&mut self, breath: std::time::Duration) {
        self.arena.frontier.merge_pages(breath);
    }

    pub fn merged_pages(&self) -> (usize, usize) {
        self.arena.frontier.merged_pages()
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    #[cfg(test)]
    pub(crate) fn entries(&self, state: TrieState) -> Vec<(u8, [u8; 32])> {
        let mut out = Vec::new();
        let mut level = 0usize;
        while level <= state.depth && state.depth > 0 {
            let mut index = 0usize;
            while index < 1usize << (4 * level) as u32 {
                let (tag, bytes) = self.arena.frontier.cells(state.id).get(level, index);
                let mut reference = [0u8; 32];
                reference.copy_from_slice(bytes);
                out.push((tag, reference));
                index += 1;
            }
            level += 1;
        }
        out
    }

    pub fn reset_stats(&mut self) {
        self.stats = Stats::default();
    }

    pub fn warm_storage(&mut self, store: &mut dyn Leaves, account_key: &[u8; 32]) -> Result<[u8; 32], Error> {
        self.check_fault()?;
        let root = self.root_of_storage(store, account_key)?;
        self.check_fault()?;
        Ok(root)
    }

    pub(crate) fn begin(&self) -> Result<(), Error> {
        self.check_fault()?;
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        Ok(())
    }

    pub fn apply(&mut self, store: &mut dyn Leaves, changes: &mut ChangeSet, block: u64) -> Result<[u8; 32], Error> {
        self.begin()?;
        self.turn_version();
        self.poisoned = true;
        store.spell_out_renewed(changes).map_err(Error::Store)?;
        changes.seal().ok_or(Error::InvalidChange)?;
        let root = self.apply_sealed(store, changes)?;
        self.check_fault()?;
        self.arrive(root, block);
        Ok(root)
    }

    pub(crate) fn arrive(&mut self, root: [u8; 32], block: u64) {
        if let Some(olds) = self.arena.olds.as_mut().filter(|_| block < self.block) {
            olds.clear();
        }
        self.root = root;
        self.block = block;
        self.poisoned = false;
    }

    pub fn ready(&self) {
        self.workers.ready();
    }
}
