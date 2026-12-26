use beaconstate::BeaconState;
use beaconstate::bytes::root_at;
use beaconstate::place::blob;
use beaconstate::place::roots;
use beaconstate::place::scalar;

use crate::access;
use crate::block;
use crate::context::Context;
use crate::epoch;
use crate::refusal::Refusal;
use crate::refusal::add;
use crate::refusal::ensure;
use crate::refusal::refuse;
use crate::signatures;
use crate::signatures::Signatures;
use crate::views;

pub struct Checks {
    pub signatures: bool,
    pub state_root: bool,
    pub execution_valid: bool,
}

pub fn process_slot(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let at = (access::slot(state) % ctx.preset().slots_per_historical_root) as usize;
    let previous = state.root();
    state.set_root(roots::STATE_ROOTS, at, previous);
    let header = state.blob(blob::LATEST_BLOCK_HEADER);
    if root_at(header, 48) == [0u8; 32] {
        let mut filled = header.to_vec();
        filled[48..80].copy_from_slice(&previous);
        state.set_blob(blob::LATEST_BLOCK_HEADER, filled.as_slice());
    }
    let block_root = state.blob_root(blob::LATEST_BLOCK_HEADER);
    state.set_root(roots::BLOCK_ROOTS, at, block_root);
    if state.fork().is_gloas() {
        crate::gloas::slot_started(ctx, state)?;
    }
    Ok(())
}

pub fn process_slots(ctx: &mut Context, state: &mut BeaconState, slot: u64) -> Result<(), Refusal> {
    ensure(access::slot(state) < slot, "the slot is not ahead of the state")?;
    ensure(state.consistent(), "the state lists differ in length")?;
    ctx.refresh(state);
    while access::slot(state) < slot {
        process_slot(ctx, state)?;
        let next = add(access::slot(state), 1)?;
        if next % ctx.preset().slots_per_epoch == 0 {
            epoch::process_epoch(ctx, state)?;
        }
        state.set_scalar(scalar::SLOT, next);
        if next % ctx.preset().slots_per_epoch == 0 && !state.fork().is_gloas() && next / ctx.preset().slots_per_epoch == ctx.config.gloas_fork_epoch {
            crate::gloas::upgrade(ctx, state)?;
        }
    }
    Ok(())
}

fn block_part(ctx: &mut Context, state: &mut BeaconState, block: &views::Block, signature: [u8; 96], checks: &Checks) -> Result<(), Refusal> {
    ctx.drop_votes();
    ensure(block.fork == state.fork(), "the block was read as one of another fork")?;
    let mut sets = Signatures::new(checks.signatures && ctx.verify);
    if sets.wanted {
        ensure(block.proposer_index < state.validator_count() as u64, "no such validator")?;
        let epoch = access::current_epoch(ctx.preset(), state);
        let domain = access::domain(state, &access::DOMAIN_BEACON_PROPOSER, epoch);
        sets.validator(block.proposer_index as usize, access::signing_root(&block.root, &domain), signature);
    }
    block::process_block(ctx, state, block, &mut sets, checks.execution_valid)?;
    if checks.state_root {
        ensure(block.state_root == state.root(), "the block has the wrong state root")?;
    }
    ensure(signatures::verify(ctx, state, &sets), "a signature does not hold")
}

fn transition(ctx: &mut Context, state: &mut BeaconState, signed: &[u8], checks: &Checks, slots: bool) -> Result<(), Refusal> {
    if slots {
        let slot = match slot_of(state, signed) {
            Some(slot) => slot,
            None => return refuse("the signed block is not well formed"),
        };
        process_slots(ctx, state, slot)?;
    } else {
        ctx.refresh(state);
    }
    let forms = state.forms().clone();
    let (block, signature) = views::parse_signed(forms.as_ref(), signed)?;
    block_part(ctx, state, &block, signature, checks)
}

fn parsed(ctx: &mut Context, state: &mut BeaconState, block: &views::Block, signature: &[u8; 96], checks: &Checks) -> Result<(), Refusal> {
    if access::slot(state) < block.slot {
        process_slots(ctx, state, block.slot)?;
    } else {
        ctx.refresh(state);
    }
    block_part(ctx, state, block, *signature, checks)
}

fn settled(ctx: &mut Context, state: &mut BeaconState, mark: usize, outcome: Result<(), Refusal>) -> Result<(), Refusal> {
    if outcome.is_err() {
        state.undo_to(mark);
        ctx.refresh(state);
        ctx.drop_votes();
    }
    outcome
}

pub fn state_transition(ctx: &mut Context, state: &mut BeaconState, signed: &[u8], checks: &Checks) -> Result<(), Refusal> {
    let mark = state.mark();
    let outcome = transition(ctx, state, signed, checks, true);
    settled(ctx, state, mark, outcome)
}

pub fn block_transition(ctx: &mut Context, state: &mut BeaconState, signed: &[u8], checks: &Checks) -> Result<(), Refusal> {
    let mark = state.mark();
    let outcome = transition(ctx, state, signed, checks, false);
    settled(ctx, state, mark, outcome)
}

pub fn parsed_transition(ctx: &mut Context, state: &mut BeaconState, block: &views::Block, signature: &[u8; 96], checks: &Checks) -> Result<(), Refusal> {
    let mark = state.mark();
    let outcome = parsed(ctx, state, block, signature, checks);
    settled(ctx, state, mark, outcome)
}

pub fn slot_of(state: &BeaconState, signed: &[u8]) -> Option<u64> {
    let parts = state.forms().schema.fields(state.forms().signed_block, signed)?;
    let message = parts[0].of(signed);
    if message.len() < 8 { None } else { Some(beaconstate::bytes::u64_at(message, 0)) }
}
