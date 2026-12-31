use std::collections::BTreeMap;
use std::sync::Arc;

use annals::{Chart, Step, ACCOUNTS};
use coil::codec::{decode_account, decode_word};
use coil::{record, AccountValue, CheckpointState};
use evm::{Address, B256};
use rootd::{Climb, Lookout, Old, Older};
use u256::U256;

use crate::tail::{account_twig, hangs_of, range_of, slot_proofs, AccountProof, Fault, Range, TailReader, View, MOST_UNTRACKED};

pub struct Then<'a> {
    pub number: u64,
    pub state: &'a Chart,
    pub references: &'a Chart,
    pub version: u64,
}

pub struct Route {
    accounts: Older,
    storage: Older,
}

impl Route {
    pub fn new() -> Route {
        Route { accounts: Older::new(), storage: Older::new() }
    }

    pub(crate) fn accounts_mut(&mut self) -> &mut Older {
        &mut self.accounts
    }

    pub(crate) fn storage_mut(&mut self) -> &mut Older {
        &mut self.storage
    }
}

pub fn node_path(level: usize, prefix: usize) -> B256 {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = ((level as u64) << 56 | prefix as u64).to_be_bytes();
    [b0, b1, b2, b3, b4, b5, b6, b7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

fn step_of(bytes: &[u8]) -> Option<Step> {
    if bytes.len() < record::RECORD_HEADER + record::BODY_FIXED || record::kind(bytes) != record::KIND_APPLY || record::block(bytes) == 0 {
        return None;
    }
    let hash = *record::hash(bytes).first_chunk::<32>()?;
    let parent = *record::parent(bytes).first_chunk::<32>()?;
    Some(Step::new(record::block(bytes), record::skipped(bytes) as u64, hash, parent))
}

pub fn state_step(bytes: &[u8]) -> Option<Step> {
    let mut step = step_of(bytes)?;
    record::olds(bytes, |trie, path, old| step.keep(trie, path, old))?;
    Some(step)
}

pub fn reference_step(bytes: &[u8], olds: &[Old]) -> Option<Step> {
    let mut step = step_of(bytes)?;
    let mut value = [0u8; 33];
    for old in olds.iter() {
        value[0] = old.tag;
        for (dst, &src) in value.iter_mut().skip(1).zip(old.bytes.iter()) {
            *dst = src;
        }
        let len = 1 + (old.tag as usize).min(32);
        let slice = value.get(..len)?;
        step.keep(&old.trie, &node_path(old.level as usize, old.prefix as usize), slice);
    }
    Some(step)
}

fn last_of(range: &Range) -> B256 {
    let Some(end) = range.1 else { return [0xff; 32] };
    let mut last = end;
    for byte in last.iter_mut().rev() {
        *byte = byte.wrapping_sub(1);
        if *byte != 0xff {
            break;
        }
    }
    last
}

impl Then<'_> {
    pub(crate) fn olds(&self, trie: &B256, range: &Range) -> Result<BTreeMap<B256, Vec<u8>>, Fault> {
        let found = self.state.range(trie, &range.0, &last_of(range), self.number, MOST_UNTRACKED + 1).map_err(|_| Fault::Damaged)?;
        if found.len() > MOST_UNTRACKED { Err(Fault::TooMany) } else { Ok(found.into_iter().collect()) }
    }

    pub(crate) fn references_of(&self, trie: &B256, level: usize, first: usize, count: usize) -> Result<Vec<(usize, u8, [u8; 32])>, Fault> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let last = first.checked_add(count - 1).ok_or(Fault::Damaged)?;
        let (from, to) = (node_path(level, first), node_path(level, last));
        let found = self.references.range(trie, &from, &to, self.number, count).map_err(|_| Fault::Damaged)?;
        let mut out = Vec::with_capacity(found.len());
        for (path, value) in found.iter() {
            let tail = path.get(1..8).ok_or(Fault::Damaged)?;
            let mut prefix = [0u8; 8];
            for (dst, &src) in prefix.iter_mut().skip(1).zip(tail.iter()) {
                *dst = src;
            }
            let (&tag, rest) = value.split_first().ok_or(Fault::Damaged)?;
            if rest.len() > 32 {
                return Err(Fault::Damaged);
            }
            let mut reference = [0u8; 32];
            for (dst, &src) in reference.iter_mut().zip(rest.iter()) {
                *dst = src;
            }
            out.push((u64::from_be_bytes(prefix) as usize, tag, reference));
        }
        Ok(out)
    }

    pub(crate) fn settled(&self, lookout: &Lookout) -> Result<(), Fault> {
        if lookout.version() == self.version { Ok(()) } else { Err(Fault::Moved) }
    }
}

impl TailReader {
    pub fn prove_older<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, then: &Then, route: &mut Route, state_root: &B256, address: &Address, slots: &[B256], latest: &L, rest: &R) -> Result<AccountProof, Fault> {
        let key = keccak::keccak256_20(address);
        let (trunk, fits) = lookout.climb_older(lookout.accounts(), state_root, &key, &mut route.accounts, |level, first, count| {
            rest();
            then.references_of(&ACCOUNTS, level, first, count)
        })?;
        if !fits {
            then.settled(lookout)?;
        }
        let mut nodes = trunk.nodes;
        let Some(hang) = trunk.hang else { return Ok(AccountProof::absent(nodes, slots.len())) };
        let range = range_of(&hang);
        let mut known: BTreeMap<B256, Option<AccountValue>> = BTreeMap::new();
        for (other, old) in then.olds(&ACCOUNTS, &range)? {
            let value = if old.is_empty() { None } else { Some(decode_account(&old).ok_or(Fault::Damaged)?.0) };
            known.insert(other, value);
        }
        let accounts = self.accounts_under(view, lookout, &range, &known, latest, rest)?;
        let Some(twig) = account_twig(&accounts, &hang) else {
            then.settled(lookout)?;
            return Err(Fault::Failed);
        };
        twig.collect(&key, &mut nodes);
        let Some(account) = accounts.get(&key).copied() else { return Ok(AccountProof::absent(nodes, slots.len())) };

        let slot_keys: Vec<B256> = slots.iter().map(keccak::keccak256_32).collect();
        let place = lookout.storage(&key);
        let mut climbs: Vec<Climb> = Vec::with_capacity(slots.len());
        for slot in slot_keys.iter() {
            let (climb, fits) = lookout.climb_older(place, &account.storage_root, slot, &mut route.storage, |level, first, count| {
                rest();
                then.references_of(&key, level, first, count)
            })?;
            if !fits {
                then.settled(lookout)?;
            }
            climbs.push(climb);
        }
        let hangs = hangs_of(climbs.as_slice());
        let mut found = self.slots_under(view, &key, &hangs, latest, rest)?;
        if hangs.len() != found.len() {
            return Err(Fault::Damaged);
        }
        for (hang, slots) in hangs.values().zip(found.iter_mut()) {
            rest();
            let olds = then.olds(&key, &range_of(hang))?;
            if olds.is_empty() {
                continue;
            }
            let mut merged: BTreeMap<B256, U256> = std::mem::take(slots).into_iter().collect();
            for (slot, old) in olds {
                let value = decode_word(&old).ok_or(Fault::Damaged)?;
                if value.is_zero() {
                    merged.remove(&slot);
                } else {
                    merged.insert(slot, value);
                }
            }
            *slots = merged.into_iter().collect();
        }
        let slots = slot_proofs(climbs, slot_keys.as_slice(), &hangs, found, rest)?;
        Ok(AccountProof { account: Some(account), nodes, slots })
    }
}
