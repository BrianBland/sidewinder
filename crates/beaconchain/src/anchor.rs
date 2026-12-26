use std::sync::Arc;

use beacon::Network;
use beaconstate::BeaconState;
use beaconstate::Config;
use beaconstate::Fork;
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
        let held = if forms.fork.is_gloas() { (forms.bid, blob::LATEST_BID, BID_BLOCK_HASH, BID_PARENT_HASH) } else { (forms.payload_header, blob::LATEST_EXECUTION, PAYLOAD_BLOCK_HASH, PAYLOAD_PARENT_HASH) };
        let bytes = self.state.blob(held.1);
        let parts = forms.schema.fields(held.0?, bytes)?;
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
    let slot = match slot_in(bytes) {
        Some(slot) => slot,
        None => return Err(Fault::TooShort),
    };
    if root_at(bytes, VALIDATORS_ROOT_AT) != network.genesis_validators_root {
        return Err(Fault::OtherNetwork);
    }
    let fork = match network.fork_of_slot(slot) {
        beacon::config::Fork::Fulu => Fork::Fulu,
        beacon::config::Fork::Gloas => Fork::Gloas,
        _ => return Err(Fault::OldFork),
    };
    let preset = match Config::of(network) {
        Some(config) => config.preset,
        None => return Err(Fault::OtherNetwork),
    };
    let forms = Arc::new(Forms::new(&preset, fork));
    let mut state = match BeaconState::decode(&forms, bytes, threads) {
        Some(state) => state,
        None => return Err(Fault::NotAState),
    };
    let state_root = state.root();
    let mut header = state.blob(blob::LATEST_BLOCK_HEADER).to_vec();
    if root_at(header.as_slice(), HEADER_STATE_ROOT) != [0u8; 32] {
        return Err(Fault::BetweenBlocks);
    }
    match header.get_mut(HEADER_STATE_ROOT..HEADER_STATE_ROOT + 32) {
        Some(place) => place.copy_from_slice(&state_root),
        None => return Err(Fault::NotAState),
    }
    match forms.schema.root(forms.header, header.as_slice()) {
        Some(root) => Ok(Anchor { state: state, root: root, slot: slot, state_root: state_root }),
        None => Err(Fault::NotAState),
    }
}
