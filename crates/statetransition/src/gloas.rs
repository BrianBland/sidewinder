use std::sync::Arc;

use beacon::schema::Schema;
use beacon::schema::TypeId;
use beaconstate::BeaconState;
use beaconstate::Fork;
use beaconstate::Forms;
use beaconstate::bytes::address_at;
use beaconstate::bytes::key_at;
use beaconstate::bytes::root_at;
use beaconstate::bytes::signature_at;
use beaconstate::bytes::u64_at;
use beaconstate::config::FAR_FUTURE_EPOCH;
use beaconstate::forms::BUILDER_BYTES;
use beaconstate::forms::BUILDER_PENDING_PAYMENT_BYTES;
use beaconstate::forms::BUILDER_PENDING_WITHDRAWAL_BYTES;
use beaconstate::forms::PENDING_DEPOSIT_BYTES;
use beaconstate::place::blob;
use beaconstate::place::flags;
use beaconstate::place::records;
use beaconstate::place::scalar;

use crate::access;
use crate::block;
use crate::block::Expected;
use crate::block::Withdrawal;
use crate::context;
use crate::context::Context;
use crate::context::Dice;
use crate::operations;
use crate::operations::AttestationData;
use crate::parts;
use crate::refusal::Refusal;
use crate::refusal::add;
use crate::refusal::ensure;
use crate::refusal::mul;
use crate::refusal::refuse;
use crate::registry;
use crate::signatures::Keys;
use crate::signatures::Signatures;
use crate::views;
use crate::views::Block;
use crate::views::Body;

pub const BUILDER_INDEX_FLAG: u64 = 1 << 40;
pub const SELF_BUILD: u64 = u64::MAX;
pub const BUILDER_VERSION: u8 = 0;
pub const QUORUM_NUMERATOR: u64 = 6;
pub const QUORUM_DENOMINATOR: u64 = 10;

const BUILDER_VERSION_AT: usize = 48;
const BUILDER_ADDRESS_AT: usize = 49;
const BUILDER_BALANCE_AT: usize = 69;
const BUILDER_DEPOSIT_EPOCH_AT: usize = 77;
const BUILDER_WITHDRAWABLE_AT: usize = 85;

const PAYMENT_WITHDRAWAL_AT: usize = 8;
const PAYMENT_AMOUNT_AT: usize = 28;
const PAYMENT_BUILDER_AT: usize = 36;
const PAYMENT_PROPOSER_AT: usize = 44;

const OWED_AMOUNT_AT: usize = 20;
const OWED_BUILDER_AT: usize = 28;

const BID_BLOCK_HASH_AT: usize = 64;
const PAYLOAD_ATTESTATION_DATA_BYTES: usize = 42;
const BUILDER_DEPOSIT_REQUEST_BYTES: usize = 184;
const BUILDER_EXIT_REQUEST_BYTES: usize = 68;

pub fn is_builder_index(index: u64) -> bool {
    index & BUILDER_INDEX_FLAG != 0
}

fn builder(state: &BeaconState, index: u64) -> Result<[u8; BUILDER_BYTES], Refusal> {
    ensure(index < state.record_count(records::BUILDERS) as u64, "no such builder")?;
    let mut out = [0u8; BUILDER_BYTES];
    out.copy_from_slice(state.record(records::BUILDERS, index as usize));
    Ok(out)
}

pub fn find_builder(state: &BeaconState, key: &[u8; 48]) -> Option<usize> {
    let held = state.record_bytes(records::BUILDERS);
    let mut index: usize = 0;
    let mut at: usize = 0;
    while at + BUILDER_BYTES <= held.len() {
        if held[at..at + 48] == key[..] {
            return Some(index);
        }
        at += BUILDER_BYTES;
        index += 1;
    }
    None
}

fn is_active_builder(state: &BeaconState, builder: &[u8; BUILDER_BYTES]) -> bool {
    u64_at(builder, BUILDER_DEPOSIT_EPOCH_AT) < access::finalized_epoch(state) && u64_at(builder, BUILDER_WITHDRAWABLE_AT) == FAR_FUTURE_EPOCH
}

pub fn pending_balance_of_builder(state: &BeaconState, index: u64) -> Result<u64, Refusal> {
    let mut sum: u64 = 0;
    let owed = state.record_bytes(records::BUILDER_PENDING_WITHDRAWALS);
    let mut at: usize = 0;
    while at + BUILDER_PENDING_WITHDRAWAL_BYTES <= owed.len() {
        if u64_at(owed, at + OWED_BUILDER_AT) == index {
            sum = add(sum, u64_at(owed, at + OWED_AMOUNT_AT))?;
        }
        at += BUILDER_PENDING_WITHDRAWAL_BYTES;
    }
    let payments = state.record_bytes(records::BUILDER_PENDING_PAYMENTS);
    at = 0;
    while at + BUILDER_PENDING_PAYMENT_BYTES <= payments.len() {
        if u64_at(payments, at + PAYMENT_BUILDER_AT) == index {
            sum = add(sum, u64_at(payments, at + PAYMENT_AMOUNT_AT))?;
        }
        at += BUILDER_PENDING_PAYMENT_BYTES;
    }
    Ok(sum)
}

fn can_cover(ctx: &Context, state: &BeaconState, index: u64, builder: &[u8; BUILDER_BYTES], amount: u64) -> Result<bool, Refusal> {
    let least = add(ctx.preset().min_deposit_amount, pending_balance_of_builder(state, index)?)?;
    let balance = u64_at(builder, BUILDER_BALANCE_AT);
    Ok(balance >= least && balance - least >= amount)
}

fn bid_forms(forms: &Forms) -> Result<(TypeId, TypeId), Refusal> {
    match (forms.bid, forms.signed_bid) {
        (Some(bid), Some(signed)) => Ok((bid, signed)),
        _ => refuse("no bids in this fork"),
    }
}

pub fn execution_payload_bid(ctx: &mut Context, state: &mut BeaconState, signed: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let schema = &forms.schema;
    let (bid_form, signed_form) = bid_forms(forms.as_ref())?;
    let preset = *ctx.preset();
    let outer = views::parts(schema, signed_form, signed)?;
    let bid = views::parts(schema, bid_form, outer[0])?;
    let index = u64_at(bid[views::BID_BUILDER_INDEX], 0);
    let amount = u64_at(bid[views::BID_VALUE], 0);
    let signature = signature_at(outer[1], 0);
    let epoch = access::current_epoch(&preset, state);
    if index == SELF_BUILD {
        ensure(amount == 0, "a bid of the proposer has a value")?;
        ensure(signature == registry::infinity_signature(), "a bid of the proposer is signed")?;
    } else {
        let builder = builder(state, index)?;
        ensure(is_active_builder(state, &builder), "the builder is not active")?;
        ensure(builder[BUILDER_VERSION_AT] == BUILDER_VERSION, "the builder is of another version")?;
        ensure(can_cover(ctx, state, index, &builder, amount)?, "the builder cannot cover the bid")?;
        if sets.wanted {
            let domain = access::domain(state, &access::DOMAIN_BEACON_BUILDER, epoch);
            let root = views::checked(schema, bid_form, outer[0])?;
            sets.push(Keys::Raw(key_at(&builder, 0)), access::signing_root(&root, &domain), signature);
        }
    }
    ensure(bid[views::BID_COMMITMENTS].len() as u64 / 48 <= ctx.config.max_blobs_per_block(epoch), "too many blobs")?;
    let slot = access::slot(state);
    ensure(u64_at(bid[views::BID_SLOT], 0) == slot, "the bid is of another slot")?;
    ensure(slot > 0, "no bid in the first slot")?;
    ensure(bid[views::BID_PARENT_HASH] == state.blob(blob::LATEST_EXECUTION), "the bid does not build on the latest payload")?;
    ensure(bid[views::BID_BLOCK_HASH] != bid[views::BID_PARENT_HASH], "the bid builds on itself")?;
    ensure(root_at(bid[views::BID_PARENT_ROOT], 0) == access::block_root_at_slot(&preset, state, slot - 1)?, "the bid has the wrong parent block")?;
    ensure(root_at(bid[views::BID_PREV_RANDAO], 0) == access::randao_mix(&preset, state, epoch), "the bid has the wrong randao")?;
    if amount > 0 {
        let proposer = ctx.proposer_index(state)? as u64;
        let mut payment = [0u8; BUILDER_PENDING_PAYMENT_BYTES];
        payment[PAYMENT_WITHDRAWAL_AT..PAYMENT_AMOUNT_AT].copy_from_slice(&address_at(bid[views::BID_FEE_RECIPIENT], 0));
        payment[PAYMENT_AMOUNT_AT..PAYMENT_BUILDER_AT].copy_from_slice(&amount.to_le_bytes());
        payment[PAYMENT_BUILDER_AT..PAYMENT_PROPOSER_AT].copy_from_slice(&index.to_le_bytes());
        payment[PAYMENT_PROPOSER_AT..].copy_from_slice(&proposer.to_le_bytes());
        let at = (preset.slots_per_epoch + slot % preset.slots_per_epoch) as usize;
        ensure(at < state.record_count(records::BUILDER_PENDING_PAYMENTS), "no such payment")?;
        state.set_record(records::BUILDER_PENDING_PAYMENTS, at, payment.as_slice());
    }
    state.set_blob(blob::LATEST_BID, outer[0]);
    Ok(())
}

fn settle_builder_payment(state: &mut BeaconState, at: usize) -> Result<(), Refusal> {
    ensure(at < state.record_count(records::BUILDER_PENDING_PAYMENTS), "no such payment")?;
    let mut payment = [0u8; BUILDER_PENDING_PAYMENT_BYTES];
    payment.copy_from_slice(state.record(records::BUILDER_PENDING_PAYMENTS, at));
    if u64_at(payment.as_slice(), PAYMENT_AMOUNT_AT) > 0 {
        ensure(state.push_record(records::BUILDER_PENDING_WITHDRAWALS, &payment[PAYMENT_WITHDRAWAL_AT..PAYMENT_PROPOSER_AT]), "the builder withdrawals are full")?;
    }
    state.set_record(records::BUILDER_PENDING_PAYMENTS, at, [0u8; BUILDER_PENDING_PAYMENT_BYTES].as_slice());
    Ok(())
}

fn set_availability(state: &mut BeaconState, at: usize, on: bool) -> Result<(), Refusal> {
    let held = state.flags(flags::PAYLOAD_AVAILABILITY);
    ensure(at / 8 < held.len(), "no such payload availability bit")?;
    let byte = held[at / 8];
    let fresh = if on { byte | (1 << (at % 8)) } else { byte & !(1 << (at % 8)) };
    if fresh != byte {
        state.set_flag(flags::PAYLOAD_AVAILABILITY, at / 8, fresh);
    }
    Ok(())
}

pub fn slot_started(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let next = add(access::slot(state), 1)? % ctx.preset().slots_per_historical_root;
    set_availability(state, next as usize, false)
}

fn apply_parent_execution_payload(ctx: &mut Context, state: &mut BeaconState, parent: &[&[u8]], requests: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    let per_epoch = preset.slots_per_epoch;
    let parent_slot = u64_at(state.blob(blob::LATEST_BLOCK_HEADER), 0);
    let parent_epoch = access::epoch_at(&preset, parent_slot);
    let value = u64_at(parent[views::BID_VALUE], 0);
    if parent_epoch == access::current_epoch(&preset, state) {
        settle_builder_payment(state, (per_epoch + parent_slot % per_epoch) as usize)?;
    } else if parent_epoch == access::previous_epoch(&preset, state) {
        settle_builder_payment(state, (parent_slot % per_epoch) as usize)?;
    } else if value > 0 {
        let mut owed = [0u8; BUILDER_PENDING_WITHDRAWAL_BYTES];
        owed[..OWED_AMOUNT_AT].copy_from_slice(&address_at(parent[views::BID_FEE_RECIPIENT], 0));
        owed[OWED_AMOUNT_AT..OWED_BUILDER_AT].copy_from_slice(&value.to_le_bytes());
        owed[OWED_BUILDER_AT..].copy_from_slice(&u64_at(parent[views::BID_BUILDER_INDEX], 0).to_le_bytes());
        ensure(state.push_record(records::BUILDER_PENDING_WITHDRAWALS, owed.as_slice()), "the builder withdrawals are full")?;
    }
    operations::execution_requests(ctx, state, requests, sets)?;
    set_availability(state, (parent_slot % preset.slots_per_historical_root) as usize, true)?;
    state.set_blob(blob::LATEST_EXECUTION, parent[views::BID_BLOCK_HASH]);
    Ok(())
}

pub fn parent_execution_payload(ctx: &mut Context, state: &mut BeaconState, body: &Body, sets: &mut Signatures) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let schema = &forms.schema;
    let (bid_form, signed_form) = bid_forms(forms.as_ref())?;
    ensure(body.parts.len() > views::GLOAS_BODY_REQUESTS && body.roots.len() > views::GLOAS_BODY_REQUESTS, "the block body is not of Gloas")?;
    let outer = views::parts(schema, signed_form, body.parts[views::GLOAS_BODY_BID].of(body.bytes))?;
    let bid = views::parts(schema, bid_form, outer[0])?;
    let held = state.blob(blob::LATEST_BID).to_vec();
    let parent = views::parts(schema, bid_form, held.as_slice())?;
    let requests = body.parts[views::GLOAS_BODY_REQUESTS].of(body.bytes);
    if bid[views::BID_PARENT_HASH] != parent[views::BID_BLOCK_HASH] {
        let lists = views::parts(schema, forms.requests, requests)?;
        let mut at: usize = 0;
        while at < lists.len() {
            ensure(lists[at].is_empty(), "requests of a payload that the block does not build on")?;
            at += 1;
        }
        return Ok(());
    }
    ensure(body.roots[views::GLOAS_BODY_REQUESTS] == root_at(parent[views::BID_REQUESTS_ROOT], 0), "the requests are not those of the parent bid")?;
    apply_parent_execution_payload(ctx, state, parent.as_slice(), requests, sets)
}

fn ptc_place(ctx: &Context, state: &BeaconState, slot: u64) -> Result<usize, Refusal> {
    let preset = ctx.preset();
    let per_epoch = preset.slots_per_epoch;
    let epoch = access::epoch_at(preset, slot);
    ensure(epoch >= ctx.config.gloas_fork_epoch, "no payload committee before Gloas")?;
    let now = access::current_epoch(preset, state);
    let at = if epoch < now {
        ensure(epoch + 1 == now, "the payload committee is too old")?;
        slot % per_epoch
    } else {
        ensure(epoch <= add(now, preset.min_seed_lookahead)?, "the payload committee is too far ahead")?;
        add(mul(epoch - now + 1, per_epoch)?, slot % per_epoch)?
    };
    ensure(at < state.record_count(records::PTC_WINDOW) as u64, "no such payload committee")?;
    Ok(at as usize)
}

pub fn payload_committee(ctx: &Context, state: &BeaconState, slot: u64) -> Result<Vec<u32>, Refusal> {
    let place = ptc_place(ctx, state, slot)?;
    let committee = state.record(records::PTC_WINDOW, place);
    let size = ctx.preset().ptc_size as usize;
    ensure(committee.len() == size * 8, "the payload committee is not well formed")?;
    let count = state.validator_count() as u64;
    let mut out: Vec<u32> = Vec::with_capacity(size);
    let mut at: usize = 0;
    while at < size {
        let index = u64_at(committee, at * 8);
        ensure(index < count, "no such validator")?;
        out.push(index as u32);
        at += 1;
    }
    Ok(out)
}

pub fn verify_execution_payload_envelope(ctx: &Context, state: &mut BeaconState, envelope: &views::Envelope, sets: &mut Signatures) -> Result<[u8; 32], Refusal> {
    let forms = state.forms().clone();
    let schema = &forms.schema;
    let bid_form = match forms.bid {
        Some(form) => form,
        None => return refuse("no envelopes in this fork"),
    };
    let mut header = state.blob(blob::LATEST_BLOCK_HEADER).to_vec();
    ensure(header.len() == 112, "the block header is not well formed")?;
    let own = state.root();
    header[48..80].copy_from_slice(&own);
    let block_root = views::checked(schema, forms.header, header.as_slice())?;
    let held = state.blob(blob::LATEST_BID).to_vec();
    let bid = views::parts(schema, bid_form, held.as_slice())?;
    let payload = envelope.payload;
    let part = |at: usize| envelope.payload_parts[at].of(payload);
    ensure(envelope.payload_parts.len() > views::PAYLOAD_SLOT_NUMBER, "the execution payload is not of Gloas")?;
    ensure(envelope.builder_index == u64_at(bid[views::BID_BUILDER_INDEX], 0), "the envelope is of another builder")?;
    ensure(part(views::PAYLOAD_GAS_LIMIT) == bid[views::BID_GAS_LIMIT], "the envelope has another gas limit")?;
    ensure(envelope.slot == access::slot(state), "the envelope is of another slot")?;
    ensure(envelope.beacon_block_root == block_root, "the envelope is of another block")?;
    ensure(envelope.parent_beacon_block_root == root_at(header.as_slice(), 16), "the envelope has another parent block")?;
    ensure(part(views::PAYLOAD_PREV_RANDAO) == bid[views::BID_PREV_RANDAO], "the envelope has another randao")?;
    ensure(part(views::PAYLOAD_BLOCK_HASH) == bid[views::BID_BLOCK_HASH], "the envelope has another block hash")?;
    ensure(part(views::PAYLOAD_PARENT_HASH) == state.blob(blob::LATEST_EXECUTION), "the envelope builds on another payload")?;
    ensure(envelope.requests_root == root_at(bid[views::BID_REQUESTS_ROOT], 0), "the envelope has other requests")?;
    ensure(u64_at(part(views::PAYLOAD_TIMESTAMP), 0) == block::time_at_slot(ctx, state)?, "the envelope has another timestamp")?;
    ensure(part(views::PAYLOAD_WITHDRAWALS) == state.blob(blob::EXPECTED_WITHDRAWALS), "the envelope has other withdrawals")?;
    if sets.wanted {
        let keys = if envelope.builder_index == SELF_BUILD {
            let proposer = u64_at(header.as_slice(), 8);
            ensure(proposer < state.validator_count() as u64, "no such validator")?;
            Keys::Validators(vec![proposer as u32])
        } else {
            ensure(envelope.builder_index < state.record_count(records::BUILDERS) as u64, "no such builder")?;
            Keys::Raw(key_at(state.record(records::BUILDERS, envelope.builder_index as usize), 0))
        };
        let domain = access::domain(state, &access::DOMAIN_BEACON_BUILDER, access::current_epoch(ctx.preset(), state));
        sets.push(keys, access::signing_root(&envelope.root, &domain), envelope.signature);
    }
    Ok(envelope.block_hash)
}

pub fn payload_attestation(ctx: &mut Context, state: &mut BeaconState, attestation: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    let size = preset.ptc_size as usize;
    let bits = size.div_ceil(8);
    ensure(attestation.len() == bits + PAYLOAD_ATTESTATION_DATA_BYTES + 96, "the payload attestation is not well formed")?;
    let data = &attestation[bits..bits + PAYLOAD_ATTESTATION_DATA_BYTES];
    let slot = u64_at(data, 32);
    ensure(root_at(data, 0) == root_at(state.blob(blob::LATEST_BLOCK_HEADER), 16), "the payload attestation is of another block")?;
    ensure(add(slot, 1)? == access::slot(state), "the payload attestation is not of the slot before")?;
    let place = ptc_place(ctx, state, slot)?;
    let committee = state.record(records::PTC_WINDOW, place);
    ensure(committee.len() == size * 8, "the payload committee is not well formed")?;
    let count = state.validator_count() as u64;
    let mut indices: Vec<u32> = Vec::new();
    let mut positions: Vec<u16> = Vec::new();
    let mut at: usize = 0;
    while at < size {
        if views::bit(attestation, at) {
            let index = u64_at(committee, at * 8);
            ensure(index < count, "no such validator")?;
            indices.push(index as u32);
            positions.push(at as u16);
        }
        at += 1;
    }
    ensure(!indices.is_empty(), "the payload attestation has no attesters")?;
    if ctx.collects_votes() {
        ctx.note_payload_attestation(data, positions, indices.clone());
    }
    indices.sort_unstable();
    if sets.wanted {
        let forms = state.forms().clone();
        let form = match forms.payload_attestation_data {
            Some(form) => form,
            None => return refuse("no payload attestations in this fork"),
        };
        let domain = access::domain(state, &access::DOMAIN_PTC_ATTESTER, access::epoch_at(&preset, slot));
        let root = views::checked(&forms.schema, form, data)?;
        sets.push(Keys::Validators(indices), access::signing_root(&root, &domain), signature_at(attestation, bits + PAYLOAD_ATTESTATION_DATA_BYTES));
    }
    Ok(())
}

pub fn payload_attestations(ctx: &mut Context, state: &mut BeaconState, body: &Body, sets: &mut Signatures) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let kinds = views::fields_of(&forms.schema, forms.body);
    let at = views::GLOAS_BODY_PAYLOAD_ATTESTATIONS;
    ensure(at < kinds.len() && at < body.parts.len(), "the block body is not of Gloas")?;
    for item in views::items(&forms.schema, kinds[at], body.parts[at].of(body.bytes))? {
        payload_attestation(ctx, state, item, sets)?;
    }
    Ok(())
}

fn new_builder_index(ctx: &Context, state: &BeaconState) -> usize {
    let epoch = access::current_epoch(ctx.preset(), state);
    let held = state.record_bytes(records::BUILDERS);
    let mut index: usize = 0;
    let mut at: usize = 0;
    while at + BUILDER_BYTES <= held.len() {
        if u64_at(held, at + BUILDER_WITHDRAWABLE_AT) <= epoch && u64_at(held, at + BUILDER_BALANCE_AT) == 0 {
            return index;
        }
        at += BUILDER_BYTES;
        index += 1;
    }
    index
}

fn add_builder(ctx: &Context, state: &mut BeaconState, key: &[u8; 48], address: &[u8; 20], amount: u64, slot: u64) -> Result<(), Refusal> {
    let mut record = [0u8; BUILDER_BYTES];
    record[..48].copy_from_slice(key);
    record[BUILDER_VERSION_AT] = BUILDER_VERSION;
    record[BUILDER_ADDRESS_AT..BUILDER_BALANCE_AT].copy_from_slice(address);
    record[BUILDER_BALANCE_AT..BUILDER_DEPOSIT_EPOCH_AT].copy_from_slice(&amount.to_le_bytes());
    record[BUILDER_DEPOSIT_EPOCH_AT..BUILDER_WITHDRAWABLE_AT].copy_from_slice(&access::epoch_at(ctx.preset(), slot).to_le_bytes());
    record[BUILDER_WITHDRAWABLE_AT..].copy_from_slice(&FAR_FUTURE_EPOCH.to_le_bytes());
    let index = new_builder_index(ctx, state);
    if index < state.record_count(records::BUILDERS) {
        state.set_record(records::BUILDERS, index, record.as_slice());
        return Ok(());
    }
    ensure((index as u64) < BUILDER_INDEX_FLAG, "the builders are full")?;
    ensure(state.push_record(records::BUILDERS, record.as_slice()), "the builders are full")
}

fn add_to_builder(state: &mut BeaconState, index: usize, amount: u64, restart: Option<u64>) -> Result<(), Refusal> {
    let mut record = builder(state, index as u64)?;
    let balance = u64_at(record.as_slice(), BUILDER_BALANCE_AT);
    if let Some(until) = restart {
        if u64_at(record.as_slice(), BUILDER_WITHDRAWABLE_AT) != FAR_FUTURE_EPOCH && balance == 0 {
            record[BUILDER_WITHDRAWABLE_AT..].copy_from_slice(&until.to_le_bytes());
        }
    }
    record[BUILDER_BALANCE_AT..BUILDER_DEPOSIT_EPOCH_AT].copy_from_slice(&add(balance, amount)?.to_le_bytes());
    state.set_record(records::BUILDERS, index, record.as_slice());
    Ok(())
}

pub fn builder_deposit_request(ctx: &mut Context, state: &mut BeaconState, request: &[u8]) -> Result<(), Refusal> {
    ensure(request.len() == BUILDER_DEPOSIT_REQUEST_BYTES, "the builder deposit request is not well formed")?;
    let credentials = root_at(request, 48);
    if credentials[0] != access::BUILDER_PREFIX {
        return Ok(());
    }
    let key = key_at(request, 0);
    let amount = u64_at(request, 80);
    match find_builder(state, &key) {
        Some(index) => {
            let until = add(access::current_epoch(ctx.preset(), state), ctx.config.min_builder_withdrawability_delay)?;
            add_to_builder(state, index, amount, Some(until))
        }
        None => {
            if registry::deposit_holds(ctx, state, &access::DOMAIN_BUILDER_DEPOSIT, &key, &credentials, amount, &signature_at(request, 88)) {
                add_builder(ctx, state, &key, &address_at(credentials.as_slice(), 12), amount, access::slot(state))?;
            }
            Ok(())
        }
    }
}

pub fn builder_exit_request(ctx: &mut Context, state: &mut BeaconState, request: &[u8]) -> Result<(), Refusal> {
    ensure(request.len() == BUILDER_EXIT_REQUEST_BYTES, "the builder exit request is not well formed")?;
    let index = match find_builder(state, &key_at(request, 20)) {
        Some(index) => index,
        None => return Ok(()),
    };
    let mut record = builder(state, index as u64)?;
    if !is_active_builder(state, &record) {
        return Ok(());
    }
    if record[BUILDER_ADDRESS_AT..BUILDER_BALANCE_AT] != request[..20] {
        return Ok(());
    }
    if pending_balance_of_builder(state, index as u64)? != 0 {
        return Ok(());
    }
    let until = add(access::current_epoch(ctx.preset(), state), ctx.config.min_builder_withdrawability_delay)?;
    record[BUILDER_WITHDRAWABLE_AT..].copy_from_slice(&until.to_le_bytes());
    state.set_record(records::BUILDERS, index, record.as_slice());
    Ok(())
}

pub fn builder_requests(ctx: &mut Context, state: &mut BeaconState, parts: &[&[u8]]) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let kinds = views::fields_of(&forms.schema, forms.requests);
    ensure(kinds.len() == 5 && parts.len() == 5, "the requests are not of Gloas")?;
    for request in views::items(&forms.schema, kinds[3], parts[3])? {
        builder_deposit_request(ctx, state, request)?;
    }
    for request in views::items(&forms.schema, kinds[4], parts[4])? {
        builder_exit_request(ctx, state, request)?;
    }
    Ok(())
}

pub fn builder_pending_payments(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let per_epoch = ctx.preset().slots_per_epoch as usize;
    let quorum = mul(ctx.total_active_balance(state)? / ctx.preset().slots_per_epoch, QUORUM_NUMERATOR)? / QUORUM_DENOMINATOR;
    ensure(state.record_count(records::BUILDER_PENDING_PAYMENTS) == per_epoch * 2, "the builder payments are not well formed")?;
    let empty = [0u8; BUILDER_PENDING_PAYMENT_BYTES];
    let mut at: usize = 0;
    while at < per_epoch {
        let mut payment = [0u8; BUILDER_PENDING_PAYMENT_BYTES];
        payment.copy_from_slice(state.record(records::BUILDER_PENDING_PAYMENTS, at));
        if u64_at(payment.as_slice(), 0) >= quorum {
            ensure(state.push_record(records::BUILDER_PENDING_WITHDRAWALS, &payment[PAYMENT_WITHDRAWAL_AT..PAYMENT_PROPOSER_AT]), "the builder withdrawals are full")?;
        }
        at += 1;
    }
    at = 0;
    while at < per_epoch {
        let mut later = [0u8; BUILDER_PENDING_PAYMENT_BYTES];
        later.copy_from_slice(state.record(records::BUILDER_PENDING_PAYMENTS, at + per_epoch));
        state.set_record(records::BUILDER_PENDING_PAYMENTS, at, later.as_slice());
        state.set_record(records::BUILDER_PENDING_PAYMENTS, at + per_epoch, empty.as_slice());
        at += 1;
    }
    Ok(())
}

fn ptc_of(preset: &beaconstate::Preset, state: &BeaconState, shuffling: &context::Shuffling, slot: u64) -> Result<Vec<u8>, Refusal> {
    let epoch = access::epoch_at(preset, slot);
    let seed = context::proposer_seed(&access::seed(preset, state, epoch, &access::DOMAIN_PTC_ATTESTER)?, slot);
    let members = shuffling.slot_members(preset, slot);
    ensure(!members.is_empty(), "no committee members")?;
    let total = members.len() as u64;
    let effective = state.effective_balances();
    let size = preset.ptc_size as usize;
    let mut dice = Dice::new(&seed);
    let mut out: Vec<u8> = Vec::with_capacity(size * 8);
    let mut at: u64 = 0;
    while out.len() < size * 8 {
        let candidate = members[(at % total) as usize];
        if dice.accepts(preset, effective[candidate as usize], at) {
            out.extend_from_slice(&(candidate as u64).to_le_bytes());
        }
        at = add(at, 1)?;
    }
    Ok(out)
}

pub fn compute_ptc(ctx: &mut Context, state: &BeaconState, slot: u64) -> Result<Vec<u8>, Refusal> {
    let preset = *ctx.preset();
    let shuffling = ctx.shuffling(state, access::epoch_at(&preset, slot))?;
    ptc_of(&preset, state, shuffling.as_ref(), slot)
}

pub fn ptc_window(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    let per_epoch = preset.slots_per_epoch;
    ensure(state.record_count(records::PTC_WINDOW) as u64 >= per_epoch, "the payload committees are not well formed")?;
    let epoch = add(add(access::current_epoch(&preset, state), preset.min_seed_lookahead)?, 1)?;
    let start = access::start_slot(&preset, epoch)?;
    add(start, per_epoch)?;
    let shuffling = ctx.shuffling(state, epoch)?;
    let made = {
        let state: &BeaconState = state;
        let preset = &preset;
        let shuffling = shuffling.as_ref();
        let lanes = parts::lanes(state.threads(), per_epoch as usize, 1);
        parts::in_parts(per_epoch as usize, lanes, |from: usize, to: usize| -> Result<Vec<u8>, Refusal> {
            let mut out: Vec<u8> = Vec::new();
            let mut at = from;
            while at < to {
                out.extend_from_slice(ptc_of(preset, state, shuffling, start + at as u64)?.as_slice());
                at += 1;
            }
            Ok(out)
        })
    };
    let mut fresh: Vec<u8> = Vec::with_capacity((per_epoch * preset.ptc_size * 8) as usize);
    for part in made {
        fresh.extend_from_slice(part?.as_slice());
    }
    ensure(state.drop_front_records(records::PTC_WINDOW, per_epoch as usize, fresh.as_slice()), "the payload committees are not well formed")
}

pub fn is_attestation_same_slot(ctx: &Context, state: &BeaconState, data: &AttestationData) -> Result<bool, Refusal> {
    if data.slot == 0 {
        return Ok(true);
    }
    let preset = ctx.preset();
    let here = access::block_root_at_slot(preset, state, data.slot)?;
    let before = access::block_root_at_slot(preset, state, data.slot - 1)?;
    Ok(data.beacon_block_root == here && data.beacon_block_root != before)
}

pub fn payload_matches(ctx: &Context, state: &BeaconState, data: &AttestationData, same_slot: bool, parent_slot: u64) -> Result<bool, Refusal> {
    if same_slot {
        ensure(data.index == 0, "an attestation of its own slot votes on a payload")?;
        return Ok(true);
    }
    let at = (parent_slot % ctx.preset().slots_per_historical_root) as usize;
    let available = views::bit(state.flags(flags::PAYLOAD_AVAILABILITY), at);
    Ok(data.index == available as u64)
}

pub fn payment_place(ctx: &Context, state: &BeaconState, data: &AttestationData) -> usize {
    let preset = ctx.preset();
    let within = data.slot % preset.slots_per_epoch;
    let at = if data.target_epoch == access::current_epoch(preset, state) { preset.slots_per_epoch + within } else { within };
    at as usize
}

pub fn payment_amount(state: &BeaconState, at: usize) -> Result<u64, Refusal> {
    ensure(at < state.record_count(records::BUILDER_PENDING_PAYMENTS), "no such payment")?;
    Ok(u64_at(state.record(records::BUILDER_PENDING_PAYMENTS, at), PAYMENT_AMOUNT_AT))
}

pub fn add_payment_weight(state: &mut BeaconState, at: usize, weight: u64) -> Result<(), Refusal> {
    ensure(at < state.record_count(records::BUILDER_PENDING_PAYMENTS), "no such payment")?;
    let mut payment = [0u8; BUILDER_PENDING_PAYMENT_BYTES];
    payment.copy_from_slice(state.record(records::BUILDER_PENDING_PAYMENTS, at));
    let held = u64_at(payment.as_slice(), 0);
    payment[..8].copy_from_slice(&add(held, weight)?.to_le_bytes());
    state.set_record(records::BUILDER_PENDING_PAYMENTS, at, payment.as_slice());
    Ok(())
}

pub fn forget_payments_of(state: &mut BeaconState, proposer: usize) {
    let count = state.record_count(records::BUILDER_PENDING_PAYMENTS);
    let empty = [0u8; BUILDER_PENDING_PAYMENT_BYTES];
    let mut at: usize = 0;
    while at < count {
        if u64_at(state.record(records::BUILDER_PENDING_PAYMENTS, at), PAYMENT_PROPOSER_AT) == proposer as u64 {
            state.set_record(records::BUILDER_PENDING_PAYMENTS, at, empty.as_slice());
        }
        at += 1;
    }
}

pub fn builder_withdrawals(ctx: &Context, state: &BeaconState, expected: &mut Expected, next_index: &mut u64) -> Result<(), Refusal> {
    let limit = (ctx.preset().max_withdrawals_per_payload - 1) as usize;
    ensure(expected.withdrawals.len() <= limit, "too many withdrawals before those of builders")?;
    let owed = state.record_bytes(records::BUILDER_PENDING_WITHDRAWALS);
    let mut at: usize = 0;
    while at + BUILDER_PENDING_WITHDRAWAL_BYTES <= owed.len() {
        if expected.withdrawals.len() >= limit {
            break;
        }
        expected.withdrawals.push(Withdrawal {
            index: *next_index,
            validator_index: u64_at(owed, at + OWED_BUILDER_AT) | BUILDER_INDEX_FLAG,
            address: address_at(owed, at),
            amount: u64_at(owed, at + OWED_AMOUNT_AT),
        });
        *next_index = add(*next_index, 1)?;
        expected.builders += 1;
        at += BUILDER_PENDING_WITHDRAWAL_BYTES;
    }
    Ok(())
}

fn builder_balance_after(balance: u64, index: u64, taken: &[Withdrawal]) -> Result<u64, Refusal> {
    let mut withdrawn: u64 = 0;
    let mut at: usize = 0;
    while at < taken.len() {
        if taken[at].validator_index == index | BUILDER_INDEX_FLAG {
            withdrawn = add(withdrawn, taken[at].amount)?;
        }
        at += 1;
    }
    Ok(if balance > withdrawn { balance - withdrawn } else { 0 })
}

pub fn builders_sweep(ctx: &Context, state: &BeaconState, expected: &mut Expected, next_index: &mut u64) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let epoch = access::current_epoch(preset, state);
    let count = state.record_count(records::BUILDERS) as u64;
    let bound = if count < preset.max_builders_per_withdrawals_sweep { count } else { preset.max_builders_per_withdrawals_sweep };
    let limit = (preset.max_withdrawals_per_payload - 1) as usize;
    ensure(expected.withdrawals.len() <= limit, "too many withdrawals before the sweep of builders")?;
    let mut index = state.scalar(scalar::NEXT_WITHDRAWAL_BUILDER_INDEX);
    let mut seen: u64 = 0;
    while seen < bound {
        if expected.withdrawals.len() >= limit {
            break;
        }
        let record = builder(state, index)?;
        let balance = builder_balance_after(u64_at(record.as_slice(), BUILDER_BALANCE_AT), index, expected.withdrawals.as_slice())?;
        if u64_at(record.as_slice(), BUILDER_WITHDRAWABLE_AT) <= epoch && balance > 0 {
            expected.withdrawals.push(Withdrawal {
                index: *next_index,
                validator_index: index | BUILDER_INDEX_FLAG,
                address: address_at(record.as_slice(), BUILDER_ADDRESS_AT),
                amount: balance,
            });
            *next_index = add(*next_index, 1)?;
        }
        index = (index + 1) % count;
        seen += 1;
    }
    expected.swept_builders = seen as usize;
    Ok(())
}

pub fn charge_builder(state: &mut BeaconState, index: u64, amount: u64) -> Result<(), Refusal> {
    let mut record = builder(state, index)?;
    let balance = u64_at(record.as_slice(), BUILDER_BALANCE_AT);
    let left = if balance > amount { balance - amount } else { 0 };
    record[BUILDER_BALANCE_AT..BUILDER_DEPOSIT_EPOCH_AT].copy_from_slice(&left.to_le_bytes());
    state.set_record(records::BUILDERS, index as usize, record.as_slice());
    Ok(())
}

pub fn withdrawals_applied(state: &mut BeaconState, expected: &Expected) -> Result<(), Refusal> {
    state.set_blob(blob::EXPECTED_WITHDRAWALS, block::withdrawal_bytes(expected.withdrawals.as_slice()).as_slice());
    ensure(state.drop_front_records(records::BUILDER_PENDING_WITHDRAWALS, expected.builders, &[]), "the builder withdrawals do not fit")?;
    let count = state.record_count(records::BUILDERS) as u64;
    if count > 0 {
        let next = add(state.scalar(scalar::NEXT_WITHDRAWAL_BUILDER_INDEX), expected.swept_builders as u64)? % count;
        state.set_scalar(scalar::NEXT_WITHDRAWAL_BUILDER_INDEX, next);
    }
    Ok(())
}

pub fn withdrawals(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let bid = state.blob(blob::LATEST_BID);
    ensure(bid.len() >= BID_BLOCK_HASH_AT + 32, "the latest bid is not well formed")?;
    if state.blob(blob::LATEST_EXECUTION) != &bid[BID_BLOCK_HASH_AT..BID_BLOCK_HASH_AT + 32] {
        return Ok(());
    }
    let expected = block::expected_withdrawals(ctx, state)?;
    block::apply_withdrawals(ctx, state, &expected)
}

pub fn process_block(ctx: &mut Context, state: &mut BeaconState, block: &Block, sets: &mut Signatures) -> Result<(), Refusal> {
    let body = &block.body;
    ensure(body.parts.len() > views::GLOAS_BODY_REQUESTS, "the block body is not of Gloas")?;
    let parent_slot = u64_at(state.blob(blob::LATEST_BLOCK_HEADER), 0);
    parent_execution_payload(ctx, state, body, sets)?;
    block::block_header(ctx, state, block)?;
    withdrawals(ctx, state)?;
    execution_payload_bid(ctx, state, body.parts[views::GLOAS_BODY_BID].of(body.bytes), sets)?;
    block::randao(ctx, state, body.parts[views::BODY_RANDAO].of(body.bytes), sets)?;
    block::eth1_data(ctx, state, body.parts[views::BODY_ETH1].of(body.bytes))?;
    operations::process_operations(ctx, state, body, parent_slot, sets)?;
    block::sync_aggregate(ctx, state, body.parts[views::BODY_SYNC_AGGREGATE].of(body.bytes), sets)
}

fn container_bytes(schema: &Schema, form: TypeId, parts: &[&[u8]]) -> Option<Vec<u8>> {
    let kinds = views::fields_of(schema, form);
    if kinds.len() != parts.len() {
        return None;
    }
    let mut head: usize = 0;
    let mut total: usize = 0;
    let mut at: usize = 0;
    while at < kinds.len() {
        match schema.fixed_size(kinds[at]) {
            Some(size) => {
                if size != parts[at].len() {
                    return None;
                }
                head += size;
                total += size;
            }
            None => {
                head += 4;
                total += 4 + parts[at].len();
            }
        }
        at += 1;
    }
    if total > u32::MAX as usize {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(total);
    let mut next = head;
    at = 0;
    while at < kinds.len() {
        match schema.fixed_size(kinds[at]) {
            Some(_) => out.extend_from_slice(parts[at]),
            None => {
                out.extend_from_slice(&(next as u32).to_le_bytes());
                next += parts[at].len();
            }
        }
        at += 1;
    }
    at = 0;
    while at < kinds.len() {
        if schema.fixed_size(kinds[at]).is_none() {
            out.extend_from_slice(parts[at]);
        }
        at += 1;
    }
    Some(out)
}

fn is_pending_validator(ctx: &Context, state: &BeaconState, kept: &[u8], key: &[u8; 48]) -> bool {
    let mut at: usize = 0;
    while at + PENDING_DEPOSIT_BYTES <= kept.len() {
        let record = &kept[at..at + PENDING_DEPOSIT_BYTES];
        if record[..48] == key[..] && registry::is_valid_deposit_signature(ctx, state, key, &root_at(record, 48), u64_at(record, 80), &signature_at(record, 88)) {
            return true;
        }
        at += PENDING_DEPOSIT_BYTES;
    }
    false
}

fn onboard_builders(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let held = state.record_bytes(records::PENDING_DEPOSITS).to_vec();
    let mut kept: Vec<u8> = Vec::with_capacity(held.len());
    let mut at: usize = 0;
    while at + PENDING_DEPOSIT_BYTES <= held.len() {
        let record = &held[at..at + PENDING_DEPOSIT_BYTES];
        at += PENDING_DEPOSIT_BYTES;
        let credentials = root_at(record, 48);
        if credentials[0] != access::BUILDER_PREFIX {
            kept.extend_from_slice(record);
            continue;
        }
        let key = key_at(record, 0);
        let amount = u64_at(record, 80);
        match find_builder(state, &key) {
            Some(index) => add_to_builder(state, index, amount, None)?,
            None => {
                if registry::is_valid_deposit_signature(ctx, state, &key, &credentials, amount, &signature_at(record, 88)) {
                    add_builder(ctx, state, &key, &address_at(credentials.as_slice(), 12), amount, u64_at(record, 184))?;
                } else if state.find_validator(&key).is_some() || is_pending_validator(ctx, state, kept.as_slice(), &key) {
                    kept.extend_from_slice(record);
                }
            }
        }
    }
    if kept.len() != held.len() {
        ensure(state.replace_records(records::PENDING_DEPOSITS, kept), "the pending deposits do not fit")?;
    }
    Ok(())
}

fn later_forms(ctx: &mut Context) -> Arc<Forms> {
    if let Some(forms) = ctx.later.as_ref() {
        return forms.clone();
    }
    let made = Arc::new(Forms::new(ctx.preset(), Fork::Gloas));
    ctx.later = Some(made.clone());
    made
}

pub fn upgrade(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    ensure(!state.fork().is_gloas(), "the state is of Gloas already")?;
    let earlier = state.forms().clone();
    let later = later_forms(ctx);
    ensure(later.fork.is_gloas() && later.preset == earlier.preset, "the forms of Gloas are of another preset")?;
    let preset = *ctx.preset();
    let slot = access::slot(state);
    let epoch = access::current_epoch(&preset, state);
    let per_epoch = preset.slots_per_epoch as usize;
    let bytes = state.encode();
    let spans = match earlier.schema.fields(earlier.state, bytes.as_slice()) {
        Some(spans) => spans,
        None => return refuse("the state does not encode"),
    };
    ensure(spans.len() == 38, "the state is not of Fulu")?;
    let header_form = match earlier.payload_header {
        Some(form) => form,
        None => return refuse("no payload header in this fork"),
    };
    let header = views::parts(&earlier.schema, header_form, spans[24].of(bytes.as_slice()))?;
    let mut fork = [0u8; 16];
    fork[..4].copy_from_slice(&state.blob(blob::FORK)[4..8]);
    fork[4..8].copy_from_slice(&ctx.config.gloas_fork_version);
    fork[8..].copy_from_slice(&epoch.to_le_bytes());
    let block_hash = root_at(header[views::PAYLOAD_BLOCK_HASH], 0);
    let mut availability = vec![0xffu8; (preset.slots_per_historical_root as usize).div_ceil(8)];
    let unset = (slot % preset.slots_per_historical_root) as usize;
    availability[unset / 8] &= !(1 << (unset % 8));
    let payments = vec![0u8; per_epoch * 2 * BUILDER_PENDING_PAYMENT_BYTES];
    let no_requests = [20u8, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0, 20, 0, 0, 0];
    let requests_root = views::checked(&later.schema, later.requests, no_requests.as_slice())?;
    let latest_header = state.blob(blob::LATEST_BLOCK_HEADER);
    let mut bid: Vec<u8> = Vec::with_capacity(224);
    bid.extend_from_slice(&root_at(header[views::PAYLOAD_PARENT_HASH], 0));
    bid.extend_from_slice(&root_at(latest_header, 16));
    bid.extend_from_slice(&block_hash);
    bid.extend_from_slice(&root_at(header[views::PAYLOAD_PREV_RANDAO], 0));
    bid.extend_from_slice(&[0u8; 20]);
    bid.extend_from_slice(&u64_at(header[views::PAYLOAD_GAS_LIMIT], 0).to_le_bytes());
    bid.extend_from_slice(&SELF_BUILD.to_le_bytes());
    bid.extend_from_slice(&u64_at(latest_header, 0).to_le_bytes());
    bid.extend_from_slice(&[0u8; 16]);
    bid.extend_from_slice(&224u32.to_le_bytes());
    bid.extend_from_slice(&requests_root);
    let width = preset.ptc_size as usize * 8;
    let epochs = 2 + preset.min_seed_lookahead as usize;
    let window = vec![0u8; epochs * per_epoch * width];
    let zero = [0u8; 8];
    let mut parts: Vec<&[u8]> = Vec::with_capacity(46);
    let mut at: usize = 0;
    while at < spans.len() {
        if at == 3 {
            parts.push(fork.as_slice());
        } else if at == 24 {
            parts.push(block_hash.as_slice());
        } else {
            parts.push(spans[at].of(bytes.as_slice()));
        }
        at += 1;
    }
    parts.push(&[]);
    parts.push(zero.as_slice());
    parts.push(availability.as_slice());
    parts.push(payments.as_slice());
    parts.push(&[]);
    parts.push(bid.as_slice());
    parts.push(&[]);
    parts.push(window.as_slice());
    let encoded = match container_bytes(&later.schema, later.state, parts.as_slice()) {
        Some(encoded) => encoded,
        None => return refuse("the state of Gloas does not encode"),
    };
    let mut next = match BeaconState::decode(&later, encoded.as_slice(), state.threads()) {
        Some(next) => next,
        None => return refuse("the state of Gloas does not decode"),
    };
    let mut fresh: Vec<u8> = vec![0u8; per_epoch * width];
    let mut ahead: u64 = 0;
    while ahead <= preset.min_seed_lookahead {
        let start = access::start_slot(&preset, add(epoch, ahead)?)?;
        let mut within: u64 = 0;
        while within < preset.slots_per_epoch {
            fresh.extend_from_slice(compute_ptc(ctx, &next, add(start, within)?)?.as_slice());
            within += 1;
        }
        ahead += 1;
    }
    ensure(fresh.len() == window.len(), "the payload committees are not well formed")?;
    ensure(next.replace_records(records::PTC_WINDOW, fresh), "the payload committees are not well formed")?;
    onboard_builders(ctx, &mut next)?;
    state.upgraded(next);
    ctx.forget();
    Ok(())
}
