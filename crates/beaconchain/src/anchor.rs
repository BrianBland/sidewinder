use std::sync::Arc;

use beacon::Network;
use beaconstate::BeaconState;
use beaconstate::Config;
use beaconstate::Forms;
use beaconstate::bytes::root_at;
use beaconstate::bytes::u64_at;
use beaconstate::place::blob;
use statetransition::views::BID_BLOCK_HASH;
use statetransition::views::BID_PARENT_HASH;
use statetransition::views::PAYLOAD_BLOCK_HASH;
use statetransition::views::PAYLOAD_PARENT_HASH;

use crate::Root;

const VALIDATORS_ROOT_AT: usize = 8;
const SLOT_AT: usize = 40;
const FIXED_HEAD: usize = 48;
const HEADER_STATE_ROOT: usize = 48;

pub struct Anchor {
    pub state: BeaconState,
    pub root: Root,
    pub slot: u64,
    pub state_root: Root,
}

impl Anchor {
    pub fn hashes(&self) -> Option<(Root, Root)> {
        let forms = self.state.forms();
        let held = if forms.fork.is_gloas() { (forms.types.bids.map(|held| held.bid), blob::LATEST_BID, BID_BLOCK_HASH, BID_PARENT_HASH) } else { (forms.types.execution_header, blob::LATEST_EXECUTION, PAYLOAD_BLOCK_HASH, PAYLOAD_PARENT_HASH) };
        let bytes = self.state.blob(held.1);
        let parts = forms.types.schema.fields(held.0?, bytes)?;
        Some((root_at(parts.get(held.2)?.of(bytes), 0), root_at(parts.get(held.3)?.of(bytes), 0)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    TooShort,
    OtherNetwork,
    OldFork,
    NotAState,
    BetweenBlocks,
}

pub fn slot_in(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < FIXED_HEAD { None } else { Some(u64_at(bytes, SLOT_AT)) }
}

pub fn read(network: &Network, bytes: &[u8], threads: usize) -> Result<Anchor, Fault> {
    let slot = slot_in(bytes).ok_or(Fault::TooShort)?;
    if root_at(bytes, VALIDATORS_ROOT_AT) != network.genesis_validators_root {
        return Err(Fault::OtherNetwork);
    }
    if network.epoch_of(slot) < network.forks.fulu.epoch {
        return Err(Fault::OldFork);
    }
    let preset = Config::of(network).ok_or(Fault::OtherNetwork)?.preset;
    let forms = Arc::new(Forms::new(&preset, network.fork_of_slot(slot)));
    let mut state = BeaconState::decode(&forms, bytes, threads).ok_or(Fault::NotAState)?;
    let state_root = state.root();
    let mut header = state.blob(blob::LATEST_BLOCK_HEADER).to_vec();
    if root_at(header.as_slice(), HEADER_STATE_ROOT) != [0u8; 32] {
        return Err(Fault::BetweenBlocks);
    }
    header.get_mut(HEADER_STATE_ROOT..HEADER_STATE_ROOT + 32).ok_or(Fault::NotAState)?.copy_from_slice(&state_root);
    let root = forms.types.schema.root(forms.types.header, header.as_slice()).ok_or(Fault::NotAState)?;
    Ok(Anchor { state: state, root: root, slot: slot, state_root: state_root })
}
