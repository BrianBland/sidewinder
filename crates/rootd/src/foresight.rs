use crate::lanes::Kept;
use crate::state::RootState;
use crate::subtrie::{prefix_end, prefix_of, prefix_start};
use crate::workers::REACH_PAGES;
use coil::codec::Home;
use coil::roster::ACCOUNTS;
use coil::io::CORRUPT_SEGMENT;
use coil::view::{Miss, StoreRead};
use coil::{AccountValue, Error, Leaves};
use keccak::keccak256_many;
use keyed::HashMap;
use u256::U256;

type Address = [u8; 20];

const ZERO_KEY: [u8; 32] = [0u8; 32];

#[derive(Clone, Copy)]
pub struct Cells {
    pub kept: Kept,
    pub depth: usize,
    pub trie: Option<u32>,
}

struct Owner {
    key: [u8; 32],
    cells: Cells,
    home: Option<Home>,
    waiting: Vec<[u8; 32]>,
}

#[derive(Default)]
pub struct Foresight {
    owners: HashMap<Address, Owner>,
    shut: Vec<Address>,
}

impl Cells {
    fn level_to_read(&self, roots: &RootState, owner: &[u8; 32], key: &[u8; 32]) -> usize {
        let cell = prefix_of(key, self.depth);
        match self.trie {
            Some(id) if roots.arena.tops(id).chunk_missing(self.depth, cell).is_some() => roots.arena.frontier.known(id),
            Some(_) | None => self.depth + self.kept.fan_key(owner, self.depth, cell).is_some_and(|fan| roots.workers.fans.holds(&fan)) as usize,
        }
    }

    fn gaps(&self, roots: &RootState, reads: &StoreRead, owner: &[u8; 32], storage: u32, key: &[u8; 32], pages: &mut Vec<u64>) -> Result<(), Miss> {
        let depth = self.level_to_read(roots, owner, key);
        let cell = prefix_of(key, depth);
        reads.storage_gaps(storage, &prefix_start(cell, depth), prefix_end(cell, depth).as_ref(), REACH_PAGES, pages)
    }
}

impl Owner {
    fn gaps(&mut self, roots: &RootState, reads: &StoreRead, pages: &mut Vec<u64>) -> Result<(), Miss> {
        self.home = Some(match self.home {
            Some(home) => home,
            None => reads.home(&self.key)?,
        });
        let Some(Home::Stored(storage)) = self.home else { return Ok(()) };
        self.waiting.iter().try_for_each(|slot| self.cells.gaps(roots, reads, &self.key, storage, slot, pages))
    }
}

impl Foresight {
    pub fn is_shut(&self) -> bool {
        !self.shut.is_empty()
    }

    pub fn written(&mut self, roots: &RootState, store: &mut dyn Leaves, places: &[(Address, Option<[u64; 4]>)]) -> Result<(), Error> {
        let mut strangers: Vec<Address> = places.iter().map(|(address, _)| *address).filter(|address| !self.owners.contains_key(address)).collect();
        strangers.sort_unstable();
        strangers.dedup();
        let slots: Vec<(Address, [u8; 32])> = places.iter().filter_map(|(address, slot)| Some((*address, U256((*slot)?).to_be_bytes()))).collect();
        let plain: Vec<&[u8]> = strangers.iter().map(|address| address.as_slice()).chain(slots.iter().map(|(_, slot)| slot.as_slice())).collect();
        let mut accounts = vec![[0u8; 32]; plain.len()];
        keccak256_many(plain.as_slice(), accounts.as_mut_slice());
        let keys = accounts.split_off(strangers.len());
        for (address, key) in strangers.into_iter().zip(&accounts) {
            self.owners.insert(address, Owner { key: *key, cells: roots.cells::<U256>(key), home: None, waiting: Vec::new() });
        }
        let mut due: Vec<Address> = Vec::new();
        for ((address, _), key) in slots.into_iter().zip(keys) {
            let Some(owner) = self.owners.get_mut(&address) else { continue };
            if owner.waiting.is_empty() {
                due.push(address);
            }
            owner.waiting.push(key);
        }
        self.look(roots, store, accounts.as_slice(), due)
    }

    pub fn go_on(&mut self, roots: &RootState, store: &mut dyn Leaves) -> Result<(), Error> {
        let shut = std::mem::take(&mut self.shut);
        self.look(roots, store, &[], shut)
    }

    fn look(&mut self, roots: &RootState, store: &mut dyn Leaves, accounts: &[[u8; 32]], due: Vec<Address>) -> Result<(), Error> {
        let cells = roots.cells::<AccountValue>(&ZERO_KEY);
        let (mut pages, mut shut, mut looked) = (Vec::new(), Vec::new(), Ok(()));
        store.read(&mut |reads| {
            pages.clear();
            shut.clear();
            looked = accounts.iter().try_for_each(|key| cells.gaps(roots, reads, &ZERO_KEY, ACCOUNTS, key, &mut pages));
            for address in &due {
                let Some(owner) = self.owners.get_mut(address) else { continue };
                match owner.gaps(roots, reads, &mut pages).map_err(Miss::pages) {
                    Ok(()) => {}
                    Err(Some(away)) => {
                        pages.push(away.page);
                        shut.push(*address);
                    }
                    Err(None) => looked = Err(Miss::Corrupt),
                }
            }
        })?;
        looked.map_err(|_| Error::Corrupt(CORRUPT_SEGMENT))?;
        for address in due.iter().filter(|address| !shut.contains(address)) {
            if let Some(owner) = self.owners.get_mut(address) {
                owner.waiting.clear();
            }
        }
        self.shut.extend(shut);
        store.ask(pages.as_slice())
    }
}
