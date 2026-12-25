use evm::AccountInfo;
use evm::Address;
use evm::StateDiff;
use evm::B256;
use keccak::keccak256_20;
use keccak::keccak256_32;
use keyed::HashMap;
use trie::Error;
use trie::SparseTrie;
use trie::EMPTY_ROOT;
use u256::U256;

use crate::ground::Climbed;
use crate::ground::Ground;
use crate::ground::Lost;

const MOST_SIBLINGS: usize = 64;

struct Slot {
    key: B256,
    base: U256,
    laid: U256,
    round: u32,
}

struct Place {
    key: B256,
    base: Option<AccountInfo>,
    base_root: B256,
    leaf: Option<(AccountInfo, B256)>,
    storage: SparseTrie,
    slots: HashMap<[u64; 4], Slot>,
    changed: bool,
    wiped: bool,
    round: u32,
}

pub struct Trunk {
    root: B256,
    accounts: SparseTrie,
    places: HashMap<Address, Place>,
    changed: Vec<Address>,
    round: u32,
}

fn broken(error: Error) -> Lost {
    match error {
        Error::ProofIncomplete => Lost::Moved,
        _ => Lost::Damaged,
    }
}

fn leaf_of(info: &AccountInfo, storage_root: &B256) -> Vec<u8> {
    let balance = info.balance.to_be_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(112);
    let whole = rlp::begin_list(&mut out);
    rlp::encode_u64(&mut out, info.nonce);
    rlp::encode_be_trimmed(&mut out, balance.as_slice());
    rlp::encode_bytes(&mut out, storage_root.as_slice());
    rlp::encode_bytes(&mut out, info.code_hash.as_slice());
    rlp::end_list(&mut out, whole);
    out
}

fn slot_leaf(value: U256) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(33);
    if !value.is_zero() {
        rlp::encode_be_trimmed(&mut out, bytes.as_slice());
    }
    out
}

fn reveal(trie: &mut SparseTrie, key: &B256, nodes: &[Vec<u8>]) -> Result<(), Lost> {
    let views: Vec<&[u8]> = nodes.iter().map(|node| node.as_slice()).collect();
    trie.reveal(key.as_slice(), views.as_slice()).map_err(broken)
}

fn lay(trie: &mut SparseTrie, key: &B256, value: &[u8], mut climb: impl FnMut(&B256) -> Result<Vec<Vec<u8>>, Lost>) -> Result<(), Lost> {
    for _ in 0..MOST_SIBLINGS {
        match trie.insert(key.as_slice(), value) {
            Ok(()) => return Ok(()),
            Err(Error::Blinded) => {
                let veiled = *trie.veiled();
                reveal(trie, &veiled, climb(&veiled)?.as_slice())?;
            }
            Err(error) => return Err(broken(error)),
        }
    }
    Err(Lost::Damaged)
}

impl Place {
    fn set_slot<G: Ground>(&mut self, ground: &G, slot: &[u64; 4], value: U256, round: u32) -> Result<(), Lost> {
        let Some(held) = self.slots.get_mut(slot) else { return Err(Lost::Damaged) };
        held.round = round;
        if held.laid == value {
            return Ok(());
        }
        let key = self.key;
        lay(&mut self.storage, &held.key, slot_leaf(value).as_slice(), |veiled| Ok(ground.climb(&key, &[*veiled])?.slots.pop().unwrap_or_default()))?;
        held.laid = value;
        Ok(())
    }

    fn restore<G: Ground>(&mut self, ground: &G, round: u32) -> Result<(), Lost> {
        if self.wiped {
            self.wiped = false;
            self.storage = SparseTrie::from_root(&self.base_root);
            for slot in self.slots.values_mut() {
                slot.laid = slot.base;
            }
            return Ok(());
        }
        let stale: Vec<([u64; 4], U256)> = self.slots.iter().filter(|(_, slot)| slot.round != round && slot.laid != slot.base).map(|(key, slot)| (*key, slot.base)).collect();
        for (key, value) in stale {
            self.set_slot(ground, &key, value, round)?;
        }
        Ok(())
    }
}

impl Trunk {
    pub fn new(root: B256) -> Trunk {
        Trunk { root, accounts: SparseTrie::from_root(&root), places: HashMap::default(), changed: Vec::new(), round: 0 }
    }

    pub fn base(&self) -> &B256 {
        &self.root
    }

    pub fn knows(&self, address: &Address, slot: Option<&U256>) -> bool {
        self.places.get(address).is_some_and(|place| slot.is_none_or(|slot| place.slots.contains_key(&slot.0)))
    }

    pub fn accept<G: Ground>(&mut self, ground: &G, address: &Address, slots: &[U256], climbed: &Climbed) -> Result<(), Lost> {
        if !self.places.contains_key(address) {
            let key = keccak256_20(address);
            reveal(&mut self.accounts, &key, climbed.nodes.as_slice())?;
            let base = ground.account(address).ok_or(Lost::Moved)?;
            let leaf = base.map(|info| (info, climbed.storage_root));
            let place = Place {
                key,
                base,
                base_root: climbed.storage_root,
                leaf,
                storage: SparseTrie::from_root(&climbed.storage_root),
                slots: HashMap::default(),
                changed: false,
                wiped: false,
                round: 0,
            };
            self.places.insert(*address, place);
        }
        let Some(place) = self.places.get_mut(address) else { return Err(Lost::Damaged) };
        if place.base_root != climbed.storage_root || climbed.slots.len() != slots.len() {
            return Err(Lost::Moved);
        }
        for (slot, nodes) in slots.iter().zip(climbed.slots.iter()) {
            if place.slots.contains_key(&slot.0) {
                continue;
            }
            let key = keccak256_32(&slot.to_be_bytes());
            let base = ground.storage(address, slot).ok_or(Lost::Moved)?;
            if place.wiped {
                place.slots.insert(slot.0, Slot { key, base, laid: U256::ZERO, round: 0 });
                continue;
            }
            reveal(&mut place.storage, &key, nodes.as_slice())?;
            place.slots.insert(slot.0, Slot { key, base, laid: base, round: 0 });
        }
        Ok(())
    }

    fn need<G: Ground>(&mut self, ground: &G, address: &Address, slots: impl Iterator<Item = U256>) -> Result<(), Lost> {
        let known = self.places.get(address);
        let missing: Vec<U256> = slots.filter(|slot| known.is_none_or(|place| !place.slots.contains_key(&slot.0))).collect();
        if known.is_some() && missing.is_empty() {
            return Ok(());
        }
        let keys: Vec<B256> = missing.iter().map(|slot| keccak256_32(&slot.to_be_bytes())).collect();
        let climbed = ground.climb(&keccak256_20(address), keys.as_slice())?;
        self.accept(ground, address, missing.as_slice(), &climbed)
    }

    fn mark(&mut self, address: &Address) {
        if let Some(place) = self.places.get_mut(address).filter(|place| !place.changed) {
            place.changed = true;
            self.changed.push(*address);
        }
    }

    fn settle<G: Ground>(&mut self, ground: &G, address: &Address, info: Option<AccountInfo>) -> Result<(), Lost> {
        let Some(place) = self.places.get_mut(address) else { return Err(Lost::Damaged) };
        place.restore(ground, self.round)?;
        let leaf = info.map(|info| (info, place.storage.root()));
        if leaf == place.leaf {
            return Ok(());
        }
        let encoded = leaf.as_ref().map(|(info, root)| leaf_of(info, root)).unwrap_or_default();
        lay(&mut self.accounts, &place.key, encoded.as_slice(), |veiled| Ok(ground.climb(veiled, &[])?.nodes))?;
        place.leaf = leaf;
        Ok(())
    }

    pub fn write<G: Ground>(&mut self, ground: &G, address: &Address, slots: &[(U256, U256)]) -> Result<(), Lost> {
        self.need(ground, address, slots.iter().map(|(slot, _)| *slot))?;
        self.mark(address);
        let Some(place) = self.places.get_mut(address) else { return Err(Lost::Damaged) };
        for (slot, value) in slots.iter() {
            place.set_slot(ground, &slot.0, *value, self.round)?;
        }
        Ok(())
    }

    pub fn hash_storage(&mut self) {
        for address in self.changed.iter() {
            if let Some(place) = self.places.get_mut(address) {
                let _ = place.storage.root();
            }
        }
    }

    pub fn finish<G: Ground>(&mut self, ground: &G, state: &StateDiff) -> Result<B256, Lost> {
        self.round += 1;
        let round = self.round;
        for change in state.accounts.iter() {
            self.need(ground, &change.address, change.storage.iter().map(|(slot, _)| *slot))?;
            self.mark(&change.address);
            let Some(place) = self.places.get_mut(&change.address) else { return Err(Lost::Damaged) };
            place.round = round;
            if (change.storage_wiped && place.base_root != EMPTY_ROOT) != place.wiped {
                place.restore(ground, round)?;
                place.wiped = change.storage_wiped && place.base_root != EMPTY_ROOT;
                if place.wiped {
                    place.storage = SparseTrie::new();
                    for slot in place.slots.values_mut() {
                        slot.laid = U256::ZERO;
                    }
                }
            }
            for (slot, value) in change.storage.iter() {
                place.set_slot(ground, &slot.0, *value, round)?;
            }
            if place.wiped {
                let stale: Vec<[u64; 4]> = place.slots.iter().filter(|(_, slot)| slot.round != round && !slot.laid.is_zero()).map(|(key, _)| *key).collect();
                for key in stale {
                    place.set_slot(ground, &key, U256::ZERO, round)?;
                }
                for slot in place.slots.values_mut() {
                    slot.round = round;
                }
            }
        }
        for address in state.destroyed.iter() {
            self.need(ground, address, core::iter::empty())?;
            self.mark(address);
            if let Some(place) = self.places.get_mut(address) {
                place.round = round;
            }
        }
        for change in state.accounts.iter() {
            self.settle_changed(ground, &change.address, Some(change.info))?;
        }
        for address in state.destroyed.iter() {
            self.settle(ground, address, None)?;
        }
        let mut kept: Vec<Address> = Vec::with_capacity(self.changed.len());
        for address in core::mem::take(&mut self.changed) {
            let Some(place) = self.places.get_mut(&address) else { continue };
            if place.round == round {
                kept.push(address);
                continue;
            }
            place.changed = false;
            let base = place.base;
            self.settle(ground, &address, base)?;
        }
        self.changed = kept;
        Ok(self.accounts.root())
    }

    fn settle_changed<G: Ground>(&mut self, ground: &G, address: &Address, info: Option<AccountInfo>) -> Result<(), Lost> {
        let wiped = self.places.get(address).is_some_and(|place| place.wiped);
        if !wiped {
            return self.settle(ground, address, info);
        }
        let Some(place) = self.places.get_mut(address) else { return Err(Lost::Damaged) };
        let leaf = info.map(|info| (info, place.storage.root()));
        let encoded = leaf.as_ref().map(|(info, root)| leaf_of(info, root)).unwrap_or_default();
        lay(&mut self.accounts, &place.key, encoded.as_slice(), |veiled| Ok(ground.climb(veiled, &[])?.nodes))?;
        place.leaf = leaf;
        Ok(())
    }
}
