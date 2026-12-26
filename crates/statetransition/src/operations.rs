use beacon::hash::hash_bytes;
use beaconstate::BeaconState;
use beaconstate::bytes::address_at;
use beaconstate::bytes::key_at;
use beaconstate::bytes::root_at;
use beaconstate::bytes::signature_at;
use beaconstate::bytes::u64_at;
use beaconstate::place::blob;
use beaconstate::place::flags;
use beaconstate::place::numbers;
use beaconstate::place::records;
use beaconstate::validators::ACTIVATION;
use beaconstate::validators::EXIT;
use beaconstate::validators::FAR;
use beaconstate::validators::WITHDRAWABLE;

use crate::access;
use crate::access::FLAG_WEIGHTS;
use crate::access::PROPOSER_WEIGHT;
use crate::access::TIMELY_HEAD;
use crate::access::TIMELY_TARGET;
use crate::access::WEIGHT_DENOMINATOR;
use crate::context::Context;
use crate::math;
use crate::refusal::Refusal;
use crate::refusal::add;
use crate::refusal::ensure;
use crate::refusal::mul;
use crate::refusal::sub;
use crate::registry;
use crate::signatures::Keys;
use crate::signatures::Signatures;
use crate::views;
use crate::views::Body;

pub struct AttestationData {
    pub slot: u64,
    pub index: u64,
    pub beacon_block_root: [u8; 32],
    pub source_epoch: u64,
    pub source_root: [u8; 32],
    pub target_epoch: u64,
    pub target_root: [u8; 32],
}

pub fn attestation_data(bytes: &[u8]) -> AttestationData {
    AttestationData {
        slot: u64_at(bytes, 0),
        index: u64_at(bytes, 8),
        beacon_block_root: root_at(bytes, 16),
        source_epoch: u64_at(bytes, 48),
        source_root: root_at(bytes, 56),
        target_epoch: u64_at(bytes, 88),
        target_root: root_at(bytes, 96),
    }
}

pub fn is_slashable_validator(state: &BeaconState, index: usize, epoch: u64) -> bool {
    state.slashed()[index] == 0 && state.epoch_of(ACTIVATION, index) <= epoch && epoch < state.epoch_of(WITHDRAWABLE, index)
}

pub fn proposer_slashing(ctx: &mut Context, state: &mut BeaconState, slashing: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    ensure(slashing.len() == 416, "the proposer slashing is not well formed")?;
    let first = &slashing[..112];
    let second = &slashing[208..320];
    ensure(u64_at(first, 0) == u64_at(second, 0), "the headers are of different slots")?;
    ensure(u64_at(first, 8) == u64_at(second, 8), "the headers are of different proposers")?;
    ensure(first != second, "the headers are the same")?;
    let proposer = u64_at(first, 8);
    ensure(proposer < state.validator_count() as u64, "no such validator")?;
    let proposer = proposer as usize;
    let preset = *ctx.preset();
    ensure(is_slashable_validator(state, proposer, access::current_epoch(&preset, state)), "the proposer cannot be slashed")?;
    let forms = state.forms().clone();
    let mut at: usize = 0;
    while at < 2 {
        let header = &slashing[at * 208..at * 208 + 112];
        let domain = access::domain(state, &access::DOMAIN_BEACON_PROPOSER, access::epoch_at(&preset, u64_at(header, 0)));
        let root = views::checked(&forms.schema, forms.header, header)?;
        sets.validator(proposer, access::signing_root(&root, &domain), signature_at(slashing, at * 208 + 112));
        at += 1;
    }
    registry::slash_validator(ctx, state, proposer)
}

fn is_slashable_attestation_data(first: &[u8], second: &[u8]) -> bool {
    let one = attestation_data(first);
    let two = attestation_data(second);
    (first != second && one.target_epoch == two.target_epoch) || (one.source_epoch < two.source_epoch && two.target_epoch < one.target_epoch)
}

pub fn indexed_attestation(state: &BeaconState, attestation: &[u8], sets: &mut Signatures) -> Result<Vec<u32>, Refusal> {
    let forms = state.forms().clone();
    let parts = views::parts(&forms.schema, forms.indexed_attestation, attestation)?;
    let listed = parts[0];
    ensure(!listed.is_empty() && listed.len() % 8 == 0, "the attestation has no attesters")?;
    let count = state.validator_count() as u64;
    let mut indices: Vec<u32> = Vec::with_capacity(listed.len() / 8);
    let mut last: u64 = 0;
    let mut at: usize = 0;
    while at < listed.len() {
        let index = u64_at(listed, at);
        ensure(at == 0 || index > last, "the attesters are not sorted")?;
        ensure(index < count, "no such validator")?;
        indices.push(index as u32);
        last = index;
        at += 8;
    }
    let data = attestation_data(parts[1]);
    let domain = access::domain(state, &access::DOMAIN_BEACON_ATTESTER, data.target_epoch);
    let root = views::checked(&forms.schema, forms.attestation_data, parts[1])?;
    sets.push(Keys::Validators(indices.clone()), access::signing_root(&root, &domain), signature_at(parts[2], 0));
    Ok(indices)
}

pub fn attester_slashing(ctx: &mut Context, state: &mut BeaconState, slashing: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let both = views::parts(&forms.schema, forms.attester_slashing, slashing)?;
    let first = views::parts(&forms.schema, forms.indexed_attestation, both[0])?;
    let second = views::parts(&forms.schema, forms.indexed_attestation, both[1])?;
    ensure(is_slashable_attestation_data(first[1], second[1]), "the attestations do not contradict")?;
    let one = indexed_attestation(state, both[0], sets)?;
    let two = indexed_attestation(state, both[1], sets)?;
    let epoch = access::current_epoch(ctx.preset(), state);
    let mut slashed_any = false;
    let mut left: usize = 0;
    let mut right: usize = 0;
    while left < one.len() && right < two.len() {
        if one[left] < two[right] {
            left += 1;
        } else if one[left] > two[right] {
            right += 1;
        } else {
            let index = one[left] as usize;
            ctx.note_equivocator(one[left]);
            if is_slashable_validator(state, index, epoch) {
                registry::slash_validator(ctx, state, index)?;
                slashed_any = true;
            }
            left += 1;
            right += 1;
        }
    }
    ensure(slashed_any, "nobody was slashed")
}

pub fn participation_flags(ctx: &Context, state: &BeaconState, data: &AttestationData, delay: u64, payload_matches: bool) -> Result<[bool; 3], Refusal> {
    let preset = ctx.preset();
    let justified = access::checkpoint(state, if data.target_epoch == access::current_epoch(preset, state) { blob::CURRENT_JUSTIFIED } else { blob::PREVIOUS_JUSTIFIED });
    let matching_source = data.source_epoch == justified.epoch && data.source_root == justified.root;
    let matching_target = matching_source && data.target_root == access::block_root(preset, state, data.target_epoch)?;
    let head_matches = data.beacon_block_root == access::block_root_at_slot(preset, state, data.slot)?;
    ensure(matching_source, "the attestation has the wrong source")?;
    let matching_head = matching_target && head_matches && payload_matches;
    Ok([
        delay <= math::integer_squareroot(preset.slots_per_epoch),
        matching_target,
        matching_head && delay == preset.min_attestation_inclusion_delay,
    ])
}

const SLASHED_MARK: u8 = 0x80;

pub fn attestation(ctx: &mut Context, state: &mut BeaconState, attestation: &[u8], parent_slot: u64, sets: &mut Signatures) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let gloas = forms.fork.is_gloas();
    let preset = *ctx.preset();
    let parts = views::parts(&forms.schema, forms.attestation, attestation)?;
    let bits = parts[0];
    let data = attestation_data(parts[1]);
    let current = access::current_epoch(&preset, state);
    let previous = access::previous_epoch(&preset, state);
    ensure(data.target_epoch == previous || data.target_epoch == current, "the attestation is of another epoch")?;
    ensure(data.target_epoch == access::epoch_at(&preset, data.slot), "the attestation target is not of its slot")?;
    ensure(add(data.slot, preset.min_attestation_inclusion_delay)? <= access::slot(state), "the attestation is too new")?;
    ensure(data.index < if gloas { 2 } else { 1 }, "the attestation has a committee index")?;
    let shuffling = ctx.shuffling(state, data.target_epoch)?;
    let bit_count = views::bitlist_len(bits);
    let mut attesters: Vec<u32> = Vec::new();
    let mut offset: usize = 0;
    let mut committee_index: u64 = 0;
    while committee_index < preset.max_committees_per_slot {
        if views::bit(parts[3], committee_index as usize) {
            let committee = shuffling.committee(&preset, data.slot, committee_index)?;
            ensure(offset + committee.len() <= bit_count, "the attestation has too few bits")?;
            let before = attesters.len();
            let mut at: usize = 0;
            while at < committee.len() {
                if views::bit(bits, offset + at) {
                    attesters.push(committee[at]);
                }
                at += 1;
            }
            ensure(attesters.len() > before, "a committee has no attester")?;
            offset += committee.len();
        }
        committee_index += 1;
    }
    ensure(bit_count == offset, "the attestation has too many bits")?;
    let delay = sub(access::slot(state), data.slot)?;
    let same_slot = gloas && crate::gloas::is_attestation_same_slot(ctx, state, &data)?;
    let payload_matches = !gloas || crate::gloas::payload_matches(ctx, state, &data, same_slot, parent_slot)?;
    let wanted = participation_flags(ctx, state, &data, delay, payload_matches)?;
    let payment = crate::gloas::payment_place(ctx, state, &data);
    let weighs = same_slot && crate::gloas::payment_amount(state, payment)? > 0;
    let mut weight: u64 = 0;
    ensure(!attesters.is_empty(), "the attestation has no attesters")?;
    if sets.wanted {
        let domain = access::domain(state, &access::DOMAIN_BEACON_ATTESTER, data.target_epoch);
        let root = views::checked(&forms.schema, forms.attestation_data, parts[1])?;
        sets.push(Keys::Validators(attesters.clone()), access::signing_root(&root, &domain), signature_at(parts[2], 0));
    }
    let which = if data.target_epoch == current { flags::CURRENT_PARTICIPATION } else { flags::PREVIOUS_PARTICIPATION };
    let per_increment = ctx.base_reward_per_increment(state)?;
    let mut mask: u8 = 0;
    let mut flag: u8 = 0;
    while flag < 3 {
        if wanted[flag as usize] {
            mask |= 1 << flag;
        }
        flag += 1;
    }
    let mut changed: Vec<u32> = Vec::with_capacity(attesters.len());
    let mut fresh: Vec<u8> = Vec::with_capacity(attesters.len());
    let mut gains: Vec<u8> = Vec::with_capacity(attesters.len());
    {
        let held = state.flags(which);
        let mut at: usize = 0;
        while at < attesters.len() {
            let own = held[attesters[at] as usize];
            if own | mask != own {
                changed.push(attesters[at]);
                fresh.push(own | mask);
                gains.push(mask & !own);
            }
            at += 1;
        }
    }
    let mut balances: Vec<u64> = Vec::with_capacity(changed.len());
    {
        let effective = state.effective_balances();
        let mut at: usize = 0;
        while at < changed.len() {
            balances.push(effective[changed[at] as usize]);
            at += 1;
        }
    }
    if access::has_flag(mask, TIMELY_TARGET) {
        let slashed = state.slashed();
        let mut at: usize = 0;
        while at < changed.len() {
            if slashed[changed[at] as usize] != 0 {
                gains[at] |= SLASHED_MARK;
            }
            at += 1;
        }
    }
    let mut numerator: u64 = 0;
    let mut gained: u64 = 0;
    let mut at: usize = 0;
    while at < changed.len() {
        let effective = balances[at];
        let new = gains[at];
        let base = mul(effective / preset.effective_balance_increment, per_increment)?;
        flag = 0;
        while flag < 3 {
            if access::has_flag(new, flag) {
                numerator = add(numerator, mul(base, FLAG_WEIGHTS[flag as usize])?)?;
            }
            flag += 1;
        }
        if access::has_flag(new, TIMELY_TARGET) && new & SLASHED_MARK == 0 {
            gained = add(gained, effective)?;
        }
        if weighs && fresh[at] == new & 7 {
            weight = add(weight, effective)?;
        }
        at += 1;
    }
    ensure(state.set_flags(which, changed.as_slice(), fresh.as_slice()), "an attester is not a validator")?;
    if weight > 0 {
        crate::gloas::add_payment_weight(state, payment, weight)?;
    }
    crate::epoch::target_gained(state, data.target_epoch == current, gained)?;
    let denominator = (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT;
    let proposer = ctx.proposer_index(state)?;
    access::increase_balance(state, proposer, numerator / denominator)?;
    ctx.note_attestation(parts[1], attesters);
    Ok(())
}

pub fn voluntary_exit(ctx: &mut Context, state: &mut BeaconState, exit: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    ensure(exit.len() == 112, "the exit is not well formed")?;
    let preset = *ctx.preset();
    let epoch = u64_at(exit, 0);
    let index = u64_at(exit, 8);
    ensure(index < state.validator_count() as u64, "no such validator")?;
    let index = index as usize;
    let current = access::current_epoch(&preset, state);
    ensure(access::is_active(state, index, current), "the validator is not active")?;
    ensure(state.epoch_of(EXIT, index) == FAR, "the validator has left already")?;
    ensure(current >= epoch, "the exit is not valid yet")?;
    ensure(current >= add(state.epoch_of(ACTIVATION, index), ctx.config.shard_committee_period)?, "the validator is too new to leave")?;
    ensure(registry::pending_balance_to_withdraw(state, index)? == 0, "the validator has pending withdrawals")?;
    let forms = state.forms().clone();
    let domain = access::compute_domain(&access::DOMAIN_VOLUNTARY_EXIT, &ctx.config.capella_fork_version, &access::genesis_validators_root(state));
    let root = views::checked(&forms.schema, forms.voluntary_exit, &exit[..16])?;
    sets.validator(index, access::signing_root(&root, &domain), signature_at(exit, 16));
    registry::initiate_validator_exit(ctx, state, index)
}

pub fn bls_to_execution_change(ctx: &Context, state: &mut BeaconState, change: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    ensure(change.len() == 172, "the address change is not well formed")?;
    let index = u64_at(change, 0);
    ensure(index < state.validator_count() as u64, "no such validator")?;
    let index = index as usize;
    let from = key_at(change, 8);
    let held = state.credentials()[index];
    ensure(held[0] == access::BLS_PREFIX, "the validator has an address already")?;
    ensure(held[1..] == hash_bytes(from.as_slice())[1..], "the address change is of another key")?;
    let forms = state.forms().clone();
    let domain = access::compute_domain(&access::DOMAIN_BLS_TO_EXECUTION_CHANGE, &ctx.config.genesis_fork_version, &access::genesis_validators_root(state));
    let root = views::checked(&forms.schema, forms.bls_change, &change[..76])?;
    sets.push(Keys::Raw(from), access::signing_root(&root, &domain), signature_at(change, 76));
    let mut fresh = [0u8; 32];
    fresh[0] = access::ETH1_PREFIX;
    fresh[12..].copy_from_slice(&change[56..76]);
    state.set_credentials(index, fresh);
    Ok(())
}

pub fn deposit_request(ctx: &Context, state: &mut BeaconState, request: &[u8]) -> Result<(), Refusal> {
    ensure(request.len() == 192, "the deposit request is not well formed")?;
    let record = registry::pending_deposit(&key_at(request, 0), &root_at(request, 48), u64_at(request, 80), &signature_at(request, 88), access::slot(state));
    registry::push_pending_deposit(state, &record, ctx.preset().pending_deposits_limit)
}

pub fn withdrawal_request(ctx: &mut Context, state: &mut BeaconState, request: &[u8]) -> Result<(), Refusal> {
    ensure(request.len() == 76, "the withdrawal request is not well formed")?;
    let preset = *ctx.preset();
    let amount = u64_at(request, 68);
    let full = amount == 0;
    let pending = state.record_count(records::PENDING_PARTIAL_WITHDRAWALS) as u64;
    if pending == preset.pending_partial_withdrawals_limit && !full {
        return Ok(());
    }
    let index = match state.find_validator(&key_at(request, 20)) {
        Some(index) => index,
        None => return Ok(()),
    };
    let credentials = state.credentials()[index];
    if !(access::has_execution_credential(&credentials) && credentials[12..] == request[..20]) {
        return Ok(());
    }
    let current = access::current_epoch(&preset, state);
    if !access::is_active(state, index, current) || state.epoch_of(EXIT, index) != FAR {
        return Ok(());
    }
    if current < add(state.epoch_of(ACTIVATION, index), ctx.config.shard_committee_period)? {
        return Ok(());
    }
    let waiting = registry::pending_balance_to_withdraw(state, index)?;
    if full {
        if waiting == 0 {
            registry::initiate_validator_exit(ctx, state, index)?;
        }
        return Ok(());
    }
    let least = preset.min_activation_balance;
    let balance = state.numbers(numbers::BALANCES)[index];
    let enough = state.effective_balances()[index] >= least;
    let excess = balance > add(least, waiting)?;
    if access::has_compounding_credential(&credentials) && enough && excess {
        let room = balance - least - waiting;
        let taken = if room < amount { room } else { amount };
        let exit = registry::compute_exit_epoch_and_update_churn(ctx, state, taken)?;
        let withdrawable = add(exit, ctx.config.min_validator_withdrawability_delay)?;
        let mut record = [0u8; 24];
        record[..8].copy_from_slice(&(index as u64).to_le_bytes());
        record[8..16].copy_from_slice(&taken.to_le_bytes());
        record[16..].copy_from_slice(&withdrawable.to_le_bytes());
        ensure(pending < preset.pending_partial_withdrawals_limit, "the pending withdrawals are full")?;
        ensure(state.push_record(records::PENDING_PARTIAL_WITHDRAWALS, record.as_slice()), "the pending withdrawals are full")?;
    }
    Ok(())
}

fn switches_to_compounding(ctx: &Context, state: &mut BeaconState, request: &[u8]) -> Option<usize> {
    let source = key_at(request, 20);
    if source != key_at(request, 68) {
        return None;
    }
    let index = state.find_validator(&source)?;
    let credentials = state.credentials()[index];
    if credentials[12..] != request[..20] || !access::has_eth1_credential(&credentials) {
        return None;
    }
    let current = access::current_epoch(ctx.preset(), state);
    if !access::is_active(state, index, current) || state.epoch_of(EXIT, index) != FAR {
        return None;
    }
    Some(index)
}

pub fn consolidation_request(ctx: &mut Context, state: &mut BeaconState, request: &[u8]) -> Result<(), Refusal> {
    ensure(request.len() == 116, "the consolidation request is not well formed")?;
    let preset = *ctx.preset();
    if let Some(index) = switches_to_compounding(ctx, state, request) {
        return registry::switch_to_compounding_validator(ctx, state, index);
    }
    let source_key = key_at(request, 20);
    let target_key = key_at(request, 68);
    if source_key == target_key {
        return Ok(());
    }
    let pending = state.record_count(records::PENDING_CONSOLIDATIONS) as u64;
    if pending == preset.pending_consolidations_limit {
        return Ok(());
    }
    if registry::consolidation_churn_limit(ctx, state)? <= preset.min_activation_balance {
        return Ok(());
    }
    let source = match state.find_validator(&source_key) {
        Some(index) => index,
        None => return Ok(()),
    };
    let target = match state.find_validator(&target_key) {
        Some(index) => index,
        None => return Ok(()),
    };
    let source_credentials = state.credentials()[source];
    if !(access::has_execution_credential(&source_credentials) && source_credentials[12..] == request[..20]) {
        return Ok(());
    }
    if !access::has_compounding_credential(&state.credentials()[target]) {
        return Ok(());
    }
    let current = access::current_epoch(&preset, state);
    if !access::is_active(state, source, current) || !access::is_active(state, target, current) {
        return Ok(());
    }
    if state.epoch_of(EXIT, source) != FAR || state.epoch_of(EXIT, target) != FAR {
        return Ok(());
    }
    if current < add(state.epoch_of(ACTIVATION, source), ctx.config.shard_committee_period)? {
        return Ok(());
    }
    if registry::pending_balance_to_withdraw(state, source)? > 0 {
        return Ok(());
    }
    let exit = registry::compute_consolidation_epoch_and_update_churn(ctx, state, state.effective_balances()[source])?;
    let withdrawable = add(exit, ctx.config.min_validator_withdrawability_delay)?;
    state.set_epoch(EXIT, source, exit);
    state.set_epoch(WITHDRAWABLE, source, withdrawable);
    let mut record = [0u8; 16];
    record[..8].copy_from_slice(&(source as u64).to_le_bytes());
    record[8..].copy_from_slice(&(target as u64).to_le_bytes());
    ensure(state.push_record(records::PENDING_CONSOLIDATIONS, record.as_slice()), "the pending consolidations are full")
}

pub fn process_operations(ctx: &mut Context, state: &mut BeaconState, body: &Body, parent_slot: u64, sets: &mut Signatures) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let schema = &forms.schema;
    let kinds = views::fields_of(schema, forms.body);
    let gloas = forms.fork.is_gloas();
    ensure(body.parts[views::BODY_DEPOSITS].is_empty(), "the block has deposits")?;
    let list = |at: usize| views::items(schema, kinds[at], body.parts[at].of(body.bytes));
    for slashing in list(views::BODY_PROPOSER_SLASHINGS)? {
        proposer_slashing(ctx, state, slashing, sets)?;
    }
    for slashing in list(views::BODY_ATTESTER_SLASHINGS)? {
        attester_slashing(ctx, state, slashing, sets)?;
    }
    for item in list(views::BODY_ATTESTATIONS)? {
        attestation(ctx, state, item, parent_slot, sets)?;
    }
    for exit in list(views::BODY_EXITS)? {
        voluntary_exit(ctx, state, exit, sets)?;
    }
    for change in list(if gloas { views::GLOAS_BODY_BLS_CHANGES } else { views::FULU_BODY_BLS_CHANGES })? {
        bls_to_execution_change(ctx, state, change, sets)?;
    }
    if gloas {
        return crate::gloas::payload_attestations(ctx, state, body, sets);
    }
    let requests = body.parts[views::FULU_BODY_REQUESTS].of(body.bytes);
    execution_requests(ctx, state, requests, sets)
}

pub fn execution_requests(ctx: &mut Context, state: &mut BeaconState, requests: &[u8], sets: &mut Signatures) -> Result<(), Refusal> {
    let forms = state.forms().clone();
    let schema = &forms.schema;
    let kinds = views::fields_of(schema, forms.requests);
    let parts = views::parts(schema, forms.requests, requests)?;
    for request in views::items(schema, kinds[0], parts[0])? {
        deposit_request(ctx, state, request)?;
    }
    for request in views::items(schema, kinds[1], parts[1])? {
        withdrawal_request(ctx, state, request)?;
    }
    for request in views::items(schema, kinds[2], parts[2])? {
        consolidation_request(ctx, state, request)?;
    }
    if forms.fork.is_gloas() {
        crate::gloas::builder_requests(ctx, state, parts.as_slice())?;
    }
    Ok(())
}
