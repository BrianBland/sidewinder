use std::sync::Arc;

use beacon::hash::hash_bytes;
use beacon::signature;
use beaconstate::BeaconState;
use beaconstate::bytes::address_at;
use beaconstate::bytes::key_at;
use beaconstate::bytes::number_chunk;
use beaconstate::bytes::root_at;
use beaconstate::bytes::signature_at;
use beaconstate::bytes::u64_at;
use beaconstate::place::blob;
use beaconstate::place::numbers;
use beaconstate::place::records;
use beaconstate::place::roots;
use beaconstate::place::scalar;
use beaconstate::validators::EXIT;
use beaconstate::validators::FAR;
use beaconstate::validators::WITHDRAWABLE;
use bls12_381::g1::G1_INFINITY;
use bls12_381::g1::g1_add_affine;
use bls12_381::g1::g1_affine_neg;
use bls12_381::g1::g1_from_affine;
use bls12_381::g1::g1_to_affine;

use crate::access;
use crate::context::Context;
use crate::context::SyncMembers;
use crate::operations;
use crate::refusal::Refusal;
use crate::refusal::add;
use crate::refusal::ensure;
use crate::refusal::mul;
use crate::refusal::refuse;
use crate::refusal::sub;
use crate::registry;
use crate::signatures::Keys;
use crate::signatures::Signatures;
use crate::views;
use crate::views::Block;
use crate::views::Body;

pub struct Withdrawal {
    pub index: u64,
    pub validator_index: u64,
    pub address: [u8; 20],
    pub amount: u64,
}

pub struct Expected {
    pub withdrawals: Vec<Withdrawal>,
    pub builders: usize,
    pub partials: usize,
    pub swept_builders: usize,
    pub swept: usize,
}

pub fn withdrawal_bytes(withdrawals: &[Withdrawal]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(withdrawals.len() * 44);
    let mut at: usize = 0;
    while at < withdrawals.len() {
        out.extend_from_slice(&withdrawals[at].index.to_le_bytes());
        out.extend_from_slice(&withdrawals[at].validator_index.to_le_bytes());
        out.extend_from_slice(&withdrawals[at].address);
        out.extend_from_slice(&withdrawals[at].amount.to_le_bytes());
        at += 1;
    }
    out
}

pub fn block_header(ctx: &Context, state: &mut BeaconState, block: &Block) -> Result<(), Refusal> {
    ensure(block.slot == access::slot(state), "the block is not of this slot")?;
    ensure(block.slot > u64_at(state.blob(blob::LATEST_BLOCK_HEADER), 0), "the block is not newer than its parent")?;
    let proposer = ctx.proposer_index(state)?;
    ensure(block.proposer_index == proposer as u64, "the block has the wrong proposer")?;
    ensure(block.parent_root == state.blob_root(blob::LATEST_BLOCK_HEADER), "the block has the wrong parent")?;
    let mut header = [0u8; 112];
    header[..8].copy_from_slice(&block.slot.to_le_bytes());
    header[8..16].copy_from_slice(&block.proposer_index.to_le_bytes());
    header[16..48].copy_from_slice(&block.parent_root);
    header[80..].copy_from_slice(&block.body.root);
    state.set_blob(blob::LATEST_BLOCK_HEADER, header.as_slice());
    ensure(state.slashed()[proposer] == 0, "the proposer is slashed")
}

pub fn randao(ctx: &Context, state: &mut BeaconState, reveal: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let epoch = access::current_epoch(preset, state);
    let proposer = ctx.proposer_index(state)?;
    let message = access::signing_root(&number_chunk(epoch), &access::domain(state, &access::DOMAIN_RANDAO, epoch));
    sets.validator(proposer, message, signature_at(reveal, 0));
    let mut mix = access::randao_mix(preset, state, epoch);
    let digest = hash_bytes(reveal);
    let mut at: usize = 0;
    while at < 32 {
        mix[at] ^= digest[at];
        at += 1;
    }
    state.set_root(roots::RANDAO_MIXES, (epoch % preset.epochs_per_historical_vector) as usize, mix);
    Ok(())
}

pub fn eth1_data(ctx: &Context, state: &mut BeaconState, vote: &[u8]) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let limit = preset.epochs_per_eth1_voting_period * preset.slots_per_epoch;
    ensure((state.record_count(records::ETH1_DATA_VOTES) as u64) < limit, "the eth1 votes are full")?;
    ensure(state.push_record(records::ETH1_DATA_VOTES, vote), "the eth1 vote is not well formed")?;
    let held = state.record_bytes(records::ETH1_DATA_VOTES);
    let mut same: u64 = 0;
    let mut at: usize = 0;
    while at + 72 <= held.len() {
        if &held[at..at + 72] == vote {
            same += 1;
        }
        at += 72;
    }
    if same * 2 > limit {
        state.set_blob(blob::ETH1_DATA, vote);
    }
    Ok(())
}

pub fn time_at_slot(ctx: &Context, state: &BeaconState) -> Result<u64, Refusal> {
    let start = mul(state.scalar(scalar::GENESIS_TIME), 1000)?;
    Ok(add(start, mul(access::slot(state), ctx.config.slot_duration_ms)?)? / 1000)
}

pub fn execution_payload(ctx: &Context, state: &mut BeaconState, body: &Body, execution_valid: bool) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let schema = &forms.schema;
    let preset = ctx.preset();
    let payload = body.parts[views::FULU_BODY_PAYLOAD].of(body.bytes);
    let parts = views::parts(schema, forms.payload, payload)?;
    let header_form = match forms.payload_header {
        Some(form) => form,
        None => return refuse("no payload header in this fork"),
    };
    let held = views::parts(schema, header_form, state.blob(blob::LATEST_EXECUTION))?;
    ensure(parts[views::PAYLOAD_PARENT_HASH] == held[views::PAYLOAD_BLOCK_HASH], "the payload does not build on the latest one")?;
    let epoch = access::current_epoch(preset, state);
    ensure(root_at(parts[views::PAYLOAD_PREV_RANDAO], 0) == access::randao_mix(preset, state, epoch), "the payload has the wrong randao")?;
    ensure(u64_at(parts[views::PAYLOAD_TIMESTAMP], 0) == time_at_slot(ctx, state)?, "the payload has the wrong time")?;
    let commitments = body.parts[views::FULU_BODY_COMMITMENTS].len() as u64 / 48;
    ensure(commitments <= ctx.config.max_blobs_per_block(epoch), "too many blobs")?;
    ensure(execution_valid, "the execution payload is not valid")?;
    ensure(body.payload_roots.len() == parts.len(), "the execution payload is not well formed")?;
    let mut fixed: usize = 0;
    let mut at: usize = 0;
    while at < parts.len() {
        fixed += if at == views::PAYLOAD_EXTRA_DATA { 4 } else if at == views::PAYLOAD_TRANSACTIONS || at == views::PAYLOAD_WITHDRAWALS { 32 } else { parts[at].len() };
        at += 1;
    }
    let mut header: Vec<u8> = Vec::with_capacity(fixed + parts[views::PAYLOAD_EXTRA_DATA].len());
    at = 0;
    while at < parts.len() {
        if at == views::PAYLOAD_EXTRA_DATA {
            header.extend_from_slice(&(fixed as u32).to_le_bytes());
        } else if at == views::PAYLOAD_TRANSACTIONS || at == views::PAYLOAD_WITHDRAWALS {
            header.extend_from_slice(&body.payload_roots[at]);
        } else {
            header.extend_from_slice(parts[at]);
        }
        at += 1;
    }
    header.extend_from_slice(parts[views::PAYLOAD_EXTRA_DATA]);
    state.set_blob(blob::LATEST_EXECUTION, header.as_slice());
    Ok(())
}

fn balance_after(state: &BeaconState, index: usize, taken: &[Withdrawal]) -> Result<u64, Refusal> {
    let mut withdrawn: u64 = 0;
    let mut at: usize = 0;
    while at < taken.len() {
        if taken[at].validator_index == index as u64 {
            withdrawn = add(withdrawn, taken[at].amount)?;
        }
        at += 1;
    }
    sub(state.numbers(numbers::BALANCES)[index], withdrawn)
}

pub fn pending_partial_withdrawals(ctx: &Context, state: &BeaconState, expected: &mut Expected, next_index: &mut u64) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let epoch = access::current_epoch(preset, state);
    let prior = expected.withdrawals.len() as u64;
    let wide = add(prior, preset.max_pending_partials_per_withdrawals_sweep)?;
    let narrow = preset.max_withdrawals_per_payload - 1;
    let limit = if wide < narrow { wide } else { narrow };
    ensure(prior <= limit, "too many withdrawals before the partial ones")?;
    let held = state.record_bytes(records::PENDING_PARTIAL_WITHDRAWALS);
    let mut at: usize = 0;
    while at + 24 <= held.len() {
        if u64_at(held, at + 16) > epoch || expected.withdrawals.len() as u64 >= limit {
            break;
        }
        let index = u64_at(held, at);
        ensure(index < state.validator_count() as u64, "no such validator")?;
        let index = index as usize;
        let balance = balance_after(state, index, expected.withdrawals.as_slice())?;
        let least = preset.min_activation_balance;
        if state.epoch_of(EXIT, index) == FAR && state.effective_balances()[index] >= least && balance > least {
            let wanted = u64_at(held, at + 8);
            let amount = if balance - least < wanted { balance - least } else { wanted };
            expected.withdrawals.push(Withdrawal {
                index: *next_index,
                validator_index: index as u64,
                address: address_at(&state.credentials()[index], 12),
                amount: amount,
            });
            *next_index = add(*next_index, 1)?;
        }
        expected.partials += 1;
        at += 24;
    }
    Ok(())
}

pub fn validators_sweep(ctx: &Context, state: &BeaconState, expected: &mut Expected, next_index: &mut u64) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let epoch = access::current_epoch(preset, state);
    let count = state.validator_count() as u64;
    let bound = if count < preset.max_validators_per_withdrawals_sweep { count } else { preset.max_validators_per_withdrawals_sweep };
    let limit = preset.max_withdrawals_per_payload;
    ensure((expected.withdrawals.len() as u64) < limit, "too many withdrawals before the sweep")?;
    let mut index = state.scalar(scalar::NEXT_WITHDRAWAL_VALIDATOR_INDEX);
    let mut seen: u64 = 0;
    while seen < bound {
        if expected.withdrawals.len() as u64 >= limit {
            break;
        }
        ensure(index < count, "no such validator")?;
        let at = index as usize;
        let credentials = &state.credentials()[at];
        let balance = balance_after(state, at, expected.withdrawals.as_slice())?;
        let ceiling = access::max_effective_balance(preset, credentials);
        let execution = access::has_execution_credential(credentials);
        if execution && state.epoch_of(WITHDRAWABLE, at) <= epoch && balance > 0 {
            expected.withdrawals.push(Withdrawal { index: *next_index, validator_index: index, address: address_at(credentials, 12), amount: balance });
            *next_index = add(*next_index, 1)?;
        } else if execution && state.effective_balances()[at] == ceiling && balance > ceiling {
            expected.withdrawals.push(Withdrawal {
                index: *next_index,
                validator_index: index,
                address: address_at(credentials, 12),
                amount: balance - ceiling,
            });
            *next_index = add(*next_index, 1)?;
        }
        index = (index + 1) % count;
        seen += 1;
    }
    expected.swept = seen as usize;
    Ok(())
}

pub fn expected_withdrawals(ctx: &Context, state: &BeaconState) -> Result<Expected, Refusal> {
    let mut expected = Expected { withdrawals: Vec::new(), builders: 0, partials: 0, swept_builders: 0, swept: 0 };
    let mut next_index = state.scalar(scalar::NEXT_WITHDRAWAL_INDEX);
    let gloas = state.fork().is_gloas();
    if gloas {
        crate::gloas::builder_withdrawals(ctx, state, &mut expected, &mut next_index)?;
    }
    pending_partial_withdrawals(ctx, state, &mut expected, &mut next_index)?;
    if gloas {
        crate::gloas::builders_sweep(ctx, state, &mut expected, &mut next_index)?;
    }
    validators_sweep(ctx, state, &mut expected, &mut next_index)?;
    Ok(expected)
}

pub fn apply_withdrawals(ctx: &Context, state: &mut BeaconState, expected: &Expected) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let count = state.validator_count() as u64;
    let gloas = state.fork().is_gloas();
    let mut at: usize = 0;
    while at < expected.withdrawals.len() {
        let taken = &expected.withdrawals[at];
        if gloas && crate::gloas::is_builder_index(taken.validator_index) {
            crate::gloas::charge_builder(state, taken.validator_index & !crate::gloas::BUILDER_INDEX_FLAG, taken.amount)?;
        } else {
            ensure(taken.validator_index < count, "no such validator")?;
            access::decrease_balance(state, taken.validator_index as usize, taken.amount)?;
        }
        at += 1;
    }
    if gloas {
        crate::gloas::withdrawals_applied(state, expected)?;
    }
    if let Some(last) = expected.withdrawals.last() {
        state.set_scalar(scalar::NEXT_WITHDRAWAL_INDEX, add(last.index, 1)?);
    }
    ensure(state.drop_front_records(records::PENDING_PARTIAL_WITHDRAWALS, expected.partials, &[]), "the pending withdrawals do not fit")?;
    ensure(count > 0, "no validators")?;
    let next = match expected.withdrawals.last() {
        Some(last) if expected.withdrawals.len() as u64 == preset.max_withdrawals_per_payload => add(last.validator_index, 1)? % count,
        _ => add(state.scalar(scalar::NEXT_WITHDRAWAL_VALIDATOR_INDEX), preset.max_validators_per_withdrawals_sweep)? % count,
    };
    state.set_scalar(scalar::NEXT_WITHDRAWAL_VALIDATOR_INDEX, next);
    Ok(())
}

pub fn withdrawals(ctx: &Context, state: &mut BeaconState, given: &[u8]) -> Result<(), Refusal> {
    let expected = expected_withdrawals(ctx, state)?;
    ensure(withdrawal_bytes(expected.withdrawals.as_slice()).as_slice() == given, "the payload has the wrong withdrawals")?;
    apply_withdrawals(ctx, state, &expected)
}

pub fn sync_members(ctx: &mut Context, state: &mut BeaconState) -> Result<Arc<SyncMembers>, Refusal> {
    ctx.refresh(state);
    let root = state.blob_root(blob::CURRENT_SYNC_COMMITTEE);
    if let Some(held) = ctx.sync.as_ref() {
        if held.root == root {
            return Ok(held.clone());
        }
    }
    let bytes = state.blob(blob::CURRENT_SYNC_COMMITTEE).to_vec();
    let size = ctx.preset().sync_committee_size as usize;
    ensure(bytes.len() == size * 48 + 48, "the sync committee is not well formed")?;
    let mut indices: Vec<u32> = Vec::with_capacity(size);
    let mut at: usize = 0;
    while at < size {
        match state.find_validator(&key_at(bytes.as_slice(), at * 48)) {
            Some(index) => indices.push(index as u32),
            None => return refuse("a sync committee member is not a validator"),
        }
        at += 1;
    }
    let made = Arc::new(SyncMembers { root: root, indices: indices, aggregate: signature::public_key(&bytes[size * 48..]) });
    ctx.sync = Some(made.clone());
    Ok(made)
}

pub fn sync_aggregate(ctx: &mut Context, state: &mut BeaconState, aggregate: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    let size = preset.sync_committee_size as usize;
    let bits_len = size.div_ceil(8);
    ensure(aggregate.len() == bits_len + 96, "the sync aggregate is not well formed")?;
    let members = sync_members(ctx, state)?;
    let signed = signature_at(aggregate, bits_len);
    let mut set: usize = 0;
    let mut at: usize = 0;
    while at < size {
        if views::bit(aggregate, at) {
            set += 1;
        }
        at += 1;
    }
    if sets.wanted {
        let previous_slot = if access::slot(state) > 0 { access::slot(state) - 1 } else { 0 };
        let domain = access::domain(state, &access::DOMAIN_SYNC_COMMITTEE, access::epoch_at(&preset, previous_slot));
        let message = access::signing_root(&access::block_root_at_slot(&preset, state, previous_slot)?, &domain);
        if set == 0 {
            ensure(signed == registry::infinity_signature(), "the empty sync aggregate is signed")?;
        } else if set == size {
            match members.aggregate {
                Some(point) => sets.push(Keys::Point(point), message, signed),
                None => return refuse("the sync committee key is not a valid key"),
            }
        } else {
            let most = set > size / 2;
            let mut total = G1_INFINITY;
            at = 0;
            while at < size {
                if views::bit(aggregate, at) != most {
                    match state.point(members.indices[at] as usize) {
                        Some(point) => total = g1_add_affine(&total, &point),
                        None => return refuse("a sync committee key is not a valid key"),
                    }
                }
                at += 1;
            }
            let point = if most {
                match members.aggregate {
                    Some(whole) => g1_to_affine(&g1_add_affine(&g1_from_affine(&whole), &g1_affine_neg(&g1_to_affine(&total)))),
                    None => return refuse("the sync committee key is not a valid key"),
                }
            } else {
                g1_to_affine(&total)
            };
            ensure(!point.infinity, "the sync aggregate has no key")?;
            sets.push(Keys::Point(point), message, signed);
        }
    }
    let increments = ctx.total_active_balance(state)? / preset.effective_balance_increment;
    let total_base = mul(ctx.base_reward_per_increment(state)?, increments)?;
    let most = mul(total_base, access::SYNC_REWARD_WEIGHT)? / access::WEIGHT_DENOMINATOR / preset.slots_per_epoch;
    let participant_reward = most / preset.sync_committee_size;
    let proposer_reward = participant_reward * access::PROPOSER_WEIGHT / (access::WEIGHT_DENOMINATOR - access::PROPOSER_WEIGHT);
    let proposer = ctx.proposer_index(state)?;
    at = 0;
    while at < size {
        let member = members.indices[at] as usize;
        if views::bit(aggregate, at) {
            access::increase_balance(state, member, participant_reward)?;
            access::increase_balance(state, proposer, proposer_reward)?;
        } else {
            access::decrease_balance(state, member, participant_reward)?;
        }
        at += 1;
    }
    Ok(())
}

pub fn process_block(ctx: &mut Context, state: &mut BeaconState, block: &Block, sets: &mut Signatures, execution_valid: bool) -> Result<(), Refusal> {
    ensure(state.consistent(), "the state lists differ in length")?;
    if state.fork().is_gloas() {
        return crate::gloas::process_block(ctx, state, block, sets);
    }
    let forms = state.forms().clone();
    let body = &block.body;
    block_header(ctx, state, block)?;
    let payload = views::parts(&forms.schema, forms.payload, body.parts[views::FULU_BODY_PAYLOAD].of(body.bytes))?;
    withdrawals(ctx, state, payload[views::PAYLOAD_WITHDRAWALS])?;
    execution_payload(ctx, state, body, execution_valid)?;
    randao(ctx, state, body.parts[views::BODY_RANDAO].of(body.bytes), sets)?;
    eth1_data(ctx, state, body.parts[views::BODY_ETH1].of(body.bytes))?;
    operations::process_operations(ctx, state, body, 0, sets)?;
    sync_aggregate(ctx, state, body.parts[views::BODY_SYNC_AGGREGATE].of(body.bytes), sets)
}
