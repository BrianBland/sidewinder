use std::collections::VecDeque;
use std::sync::Arc;

use annals::ACCOUNTS;
use coil::CheckpointState;
use evm::B256;
use rootd::{Hang, Lookout, Twig};
use u256::U256;

use crate::older::{Route, Then};
use crate::tail::{account_twig, range_of, slot_leaves, Fault, TailReader, View};

pub type Span = (B256, Option<B256>);

pub(crate) const TWIGS_KEPT: usize = 4;

pub struct Twigs {
    pub(crate) kept: VecDeque<(B256, usize, usize, Twig)>,
    pub built: u64,
    pub found: u64,
}

impl Twigs {
    pub fn new() -> Twigs {
        Twigs { kept: VecDeque::new(), built: 0, found: 0 }
    }

    pub(crate) fn find(&mut self, trie: &B256, hang: &Hang) -> Option<&Twig> {
        let found = self.kept.iter().find(|(other, depth, prefix, twig)| other == trie && *depth == hang.depth && *prefix == hang.prefix && hang.holds(twig))?;
        self.found += 1;
        Some(&found.3)
    }

    pub(crate) fn keep(&mut self, trie: &B256, hang: &Hang, twig: Twig) {
        self.built += 1;
        self.kept.retain(|(other, depth, prefix, _)| !(other == trie && *depth == hang.depth && *prefix == hang.prefix));
        if self.kept.len() >= TWIGS_KEPT {
            self.kept.pop_front();
        }
        self.kept.push_back((*trie, hang.depth, hang.prefix, twig));
    }
}

impl TailReader {
    pub fn account_edge<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, then: Option<&Then>, route: &mut Route, twigs: &mut Twigs, state_root: &B256, key: &B256, latest: &L, rest: &R) -> Result<Vec<Vec<u8>>, Fault> {
        let trunk = route.accounts.climb(lookout, then, &ACCOUNTS, state_root, key, rest)?;
        let mut nodes = trunk.nodes;
        let Some(hang) = trunk.hang else { return Ok(nodes) };
        if let Some(twig) = twigs.find(&ACCOUNTS, &hang) {
            twig.collect(key, &mut nodes);
        } else {
            let accounts = self.accounts_spanning(view, lookout, then, &range_of(&hang), latest, rest)?;
            let twig = account_twig(&accounts, &hang).ok_or(Fault::Moved)?;
            twig.collect(key, &mut nodes);
            twigs.keep(&ACCOUNTS, &hang, twig);
        }
        Ok(nodes)
    }

    pub fn slots_spanning<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, then: Option<&Then>, account_key: &B256, span: &Span, latest: &L, rest: &R) -> Result<Vec<(B256, U256)>, Fault> {
        Ok(self.slots_under(view, then, account_key, std::slice::from_ref(span), latest, rest)?.pop().unwrap_or_default())
    }

    pub fn slot_edge<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, then: Option<&Then>, route: &mut Route, twigs: &mut Twigs, account_key: &B256, storage_root: &B256, key: &B256, latest: &L, rest: &R) -> Result<Vec<Vec<u8>>, Fault> {
        let climb = route.storage.climb(lookout, then, account_key, storage_root, key, rest)?;
        let mut nodes = climb.nodes;
        let Some(hang) = climb.hang else { return Ok(nodes) };
        if let Some(twig) = twigs.find(account_key, &hang) {
            twig.collect(key, &mut nodes);
        } else {
            let slots = self.slots_spanning(view, then, account_key, &range_of(&hang), latest, rest)?;
            rest();
            let twig = Twig::grow(slot_leaves(slots), hang.from);
            if !hang.holds(&twig) {
                return Err(Fault::Moved);
            }
            twig.collect(key, &mut nodes);
            twigs.keep(account_key, &hang, twig);
        }
        Ok(nodes)
    }
}
