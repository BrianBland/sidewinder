use std::collections::BTreeMap;
use std::sync::Arc;

use annals::ACCOUNTS;
use coil::codec::{decode_account, decode_word};
use coil::{AccountValue, CheckpointState};
use evm::B256;
use rootd::{Hang, Lookout, Trodden, Twig};
use u256::U256;

use crate::older::{Route, Then};
use crate::tail::{account_twig, range_of, slot_leaves, Fault, TailReader, View};

pub type Span = (B256, Option<B256>);

pub(crate) const TWIGS_KEPT: usize = 4;

pub struct Twigs {
    kept: Vec<(B256, usize, usize, Twig)>,
    pub built: u64,
    pub found: u64,
}

impl Twigs {
    pub fn new() -> Twigs {
        Twigs { kept: Vec::new(), built: 0, found: 0 }
    }

    pub(crate) fn kept(&self) -> usize {
        self.kept.len()
    }

    pub(crate) fn find(&mut self, trie: &B256, hang: &Hang) -> Option<usize> {
        let at = self.kept.iter().position(|(other, depth, prefix, twig)| other == trie && *depth == hang.depth && *prefix == hang.prefix && hang.holds(twig))?;
        self.found += 1;
        Some(at)
    }

    pub(crate) fn keep(&mut self, trie: &B256, hang: &Hang, twig: Twig) -> usize {
        self.built += 1;
        self.kept.retain(|(other, depth, prefix, _)| !(other == trie && *depth == hang.depth && *prefix == hang.prefix));
        if self.kept.len() >= TWIGS_KEPT {
            self.kept.remove(0);
        }
        self.kept.push((*trie, hang.depth, hang.prefix, twig));
        self.kept.len() - 1
    }
}

impl TailReader {
    pub fn accounts_spanning<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, then: Option<&Then>, span: &Span, latest: &L, rest: &R) -> Result<BTreeMap<B256, AccountValue>, Fault> {
        let mut known: BTreeMap<B256, Option<AccountValue>> = BTreeMap::new();
        if let Some(then) = then {
            for (key, old) in then.olds(&ACCOUNTS, span)? {
                let value = if old.is_empty() { None } else { Some(decode_account(&old).ok_or(Fault::Damaged)?.0) };
                known.insert(key, value);
            }
        }
        self.accounts_under(view, lookout, span, &known, latest, rest)
    }

    pub fn account_edge<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, then: Option<&Then>, route: &mut Route, twigs: &mut Twigs, state_root: &B256, key: &B256, latest: &L, rest: &R) -> Result<Vec<Vec<u8>>, Fault> {
        let trunk = match then {
            Some(then) => {
                let (trunk, fits) = lookout.climb_older(lookout.accounts(), state_root, key, route.accounts_mut(), |level, first, count| {
                    rest();
                    then.references_of(&ACCOUNTS, level, first, count)
                })?;
                if !fits {
                    then.settled(lookout)?;
                }
                trunk
            }
            None => lookout.climb(lookout.accounts(), state_root, key, &mut Trodden::new()).ok_or(Fault::Moved)?,
        };
        let mut nodes = trunk.nodes;
        let Some(hang) = trunk.hang else { return Ok(nodes) };
        let at = match twigs.find(&ACCOUNTS, &hang) {
            Some(at) => at,
            None => {
                let accounts = self.accounts_spanning(view, lookout, then, &range_of(&hang), latest, rest)?;
                let Some(twig) = account_twig(&accounts, &hang) else {
                    if let Some(then) = then {
                        then.settled(lookout)?;
                    }
                    return Err(Fault::Moved);
                };
                twigs.keep(&ACCOUNTS, &hang, twig)
            }
        };
        twigs.kept[at].3.collect(key, &mut nodes);
        Ok(nodes)
    }

    pub fn slots_spanning<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, then: Option<&Then>, account_key: &B256, span: &Span, latest: &L, rest: &R) -> Result<Vec<(B256, U256)>, Fault> {
        let over = view.rewritten(account_key);
        let found = self.slot_ranges(view, account_key, over.as_ref(), std::slice::from_ref(span), latest, rest)?.pop().unwrap_or_default();
        let Some(then) = then else { return Ok(found) };
        let olds = then.olds(account_key, span)?;
        if olds.is_empty() {
            return Ok(found);
        }
        let mut merged: BTreeMap<B256, U256> = found.into_iter().collect();
        for (slot, old) in olds {
            let value = decode_word(&old).ok_or(Fault::Damaged)?;
            if value.is_zero() {
                merged.remove(&slot);
            } else {
                merged.insert(slot, value);
            }
        }
        Ok(merged.into_iter().collect())
    }

    pub fn slot_edge<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, then: Option<&Then>, route: &mut Route, twigs: &mut Twigs, account_key: &B256, storage_root: &B256, key: &B256, latest: &L, rest: &R) -> Result<Vec<Vec<u8>>, Fault> {
        let place = lookout.storage(account_key);
        let climb = match then {
            Some(then) => {
                let (climb, fits) = lookout.climb_older(place, storage_root, key, route.storage_mut(), |level, first, count| {
                    rest();
                    then.references_of(account_key, level, first, count)
                })?;
                if !fits {
                    then.settled(lookout)?;
                }
                climb
            }
            None => {
                if place.as_ref().is_some_and(|place| lookout.root(place) != *storage_root) {
                    return Err(Fault::Moved);
                }
                lookout.climb(place, storage_root, key, &mut Trodden::new()).ok_or(Fault::Moved)?
            }
        };
        let mut nodes = climb.nodes;
        let Some(hang) = climb.hang else { return Ok(nodes) };
        let at = match twigs.find(account_key, &hang) {
            Some(at) => at,
            None => {
                let slots = self.slots_spanning(view, then, account_key, &range_of(&hang), latest, rest)?;
                rest();
                let twig = Twig::grow(slot_leaves(slots), hang.from);
                if !hang.holds(&twig) {
                    if let Some(then) = then {
                        then.settled(lookout)?;
                    }
                    return Err(Fault::Moved);
                }
                twigs.keep(account_key, &hang, twig)
            }
        };
        twigs.kept[at].3.collect(key, &mut nodes);
        Ok(nodes)
    }
}
