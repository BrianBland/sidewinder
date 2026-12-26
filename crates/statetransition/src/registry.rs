use beacon::signature;
use beaconstate::BeaconState;
use beaconstate::Validator;
use beaconstate::bytes::u64_at;
use beaconstate::place::flags;
use beaconstate::place::numbers;
use beaconstate::place::records;
use beaconstate::place::scalar;
use beaconstate::validators::EXIT;
use beaconstate::validators::FAR;
use beaconstate::validators::WITHDRAWABLE;

use crate::access;
use crate::context::Context;
use crate::math;
use crate::refusal::Refusal;
use crate::refusal::add;
use crate::refusal::ensure;
use crate::refusal::refuse;
use crate::refusal::sub;

pub fn balance_churn_limit(ctx: &mut Context, state: &BeaconState) -> Result<u64, Refusal> {
    let total = ctx.total_active_balance(state)?;
    let least = ctx.config.min_per_epoch_churn_limit_electra;
    match math::balance_churn_limit(total, least, ctx.config.churn_limit_quotient, ctx.preset().effective_balance_increment) {
        Some(churn) => Ok(churn),
        None => refuse("no churn limit"),
    }
}

pub fn activation_exit_churn_limit(ctx: &mut Context, state: &BeaconState) -> Result<u64, Refusal> {
    let churn = balance_churn_limit(ctx, state)?;
    let most = ctx.config.max_per_epoch_activation_exit_churn_limit;
    Ok(if churn < most { churn } else { most })
}

fn gloas_churn(ctx: &mut Context, state: &BeaconState) -> Result<u64, Refusal> {
    let total = ctx.total_active_balance(state)?;
    let least = ctx.config.min_per_epoch_churn_limit_electra;
    match math::balance_churn_limit(total, least, ctx.config.churn_limit_quotient_gloas, ctx.preset().effective_balance_increment) {
        Some(churn) => Ok(churn),
        None => refuse("no churn limit"),
    }
}

pub fn exit_churn_limit(ctx: &mut Context, state: &BeaconState) -> Result<u64, Refusal> {
    if state.fork().is_gloas() { gloas_churn(ctx, state) } else { activation_exit_churn_limit(ctx, state) }
}

pub fn activation_churn_limit(ctx: &mut Context, state: &BeaconState) -> Result<u64, Refusal> {
    if !state.fork().is_gloas() {
        return activation_exit_churn_limit(ctx, state);
    }
    let churn = gloas_churn(ctx, state)?;
    let most = ctx.config.max_per_epoch_activation_churn_limit_gloas;
    Ok(if churn < most { churn } else { most })
}

pub fn consolidation_churn_limit(ctx: &mut Context, state: &BeaconState) -> Result<u64, Refusal> {
    if !state.fork().is_gloas() {
        return sub(balance_churn_limit(ctx, state)?, activation_exit_churn_limit(ctx, state)?);
    }
    let total = ctx.total_active_balance(state)?;
    match math::share_in_increments(total, ctx.config.consolidation_churn_limit_quotient, ctx.preset().effective_balance_increment) {
        Some(churn) => Ok(churn),
        None => refuse("no churn limit"),
    }
}

pub fn activation_exit_epoch(ctx: &Context, epoch: u64) -> Result<u64, Refusal> {
    add(add(epoch, 1)?, ctx.preset().max_seed_lookahead)
}

pub fn compute_exit_epoch_and_update_churn(ctx: &mut Context, state: &mut BeaconState, balance: u64) -> Result<u64, Refusal> {
    let soonest = activation_exit_epoch(ctx, access::current_epoch(ctx.preset(), state))?;
    let per_epoch = exit_churn_limit(ctx, state)?;
    let step = math::churn_step(state.scalar(scalar::EARLIEST_EXIT_EPOCH), state.scalar(scalar::EXIT_BALANCE_TO_CONSUME), soonest, per_epoch, balance);
    match step {
        Some(next) => {
            state.set_scalar(scalar::EXIT_BALANCE_TO_CONSUME, next.left);
            state.set_scalar(scalar::EARLIEST_EXIT_EPOCH, next.epoch);
            Ok(next.epoch)
        }
        None => refuse("the exit queue overflows"),
    }
}

pub fn compute_consolidation_epoch_and_update_churn(ctx: &mut Context, state: &mut BeaconState, balance: u64) -> Result<u64, Refusal> {
    let soonest = activation_exit_epoch(ctx, access::current_epoch(ctx.preset(), state))?;
    let per_epoch = consolidation_churn_limit(ctx, state)?;
    let step = math::churn_step(
        state.scalar(scalar::EARLIEST_CONSOLIDATION_EPOCH),
        state.scalar(scalar::CONSOLIDATION_BALANCE_TO_CONSUME),
        soonest,
        per_epoch,
        balance,
    );
    match step {
        Some(next) => {
            state.set_scalar(scalar::CONSOLIDATION_BALANCE_TO_CONSUME, next.left);
            state.set_scalar(scalar::EARLIEST_CONSOLIDATION_EPOCH, next.epoch);
            Ok(next.epoch)
        }
        None => refuse("the consolidation queue overflows"),
    }
}

pub fn initiate_validator_exit(ctx: &mut Context, state: &mut BeaconState, index: usize) -> Result<(), Refusal> {
    ensure(index < state.validator_count(), "no such validator")?;
    if state.epoch_of(EXIT, index) != FAR {
        return Ok(());
    }
    let effective = state.effective_balances()[index];
    let exit = compute_exit_epoch_and_update_churn(ctx, state, effective)?;
    let withdrawable = add(exit, ctx.config.min_validator_withdrawability_delay)?;
    state.set_epoch(EXIT, index, exit);
    state.set_epoch(WITHDRAWABLE, index, withdrawable);
    Ok(())
}

pub fn slash_validator(ctx: &mut Context, state: &mut BeaconState, index: usize) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    let epoch = access::current_epoch(&preset, state);
    initiate_validator_exit(ctx, state, index)?;
    crate::epoch::target_lost(ctx, state, index)?;
    state.set_slashed(index, true);
    ctx.note_slashed(index as u32);
    let until = add(epoch, preset.epochs_per_slashings_vector)?;
    let held = state.epoch_of(WITHDRAWABLE, index);
    state.set_epoch(WITHDRAWABLE, index, if held > until { held } else { until });
    let effective = state.effective_balances()[index];
    let at = (epoch % preset.epochs_per_slashings_vector) as usize;
    let slashed = add(state.numbers(numbers::SLASHINGS)[at], effective)?;
    state.set_number(numbers::SLASHINGS, at, slashed);
    access::decrease_balance(state, index, effective / preset.min_slashing_penalty_quotient_electra)?;
    let proposer = ctx.proposer_index(state)?;
    let whistleblower_reward = effective / preset.whistleblower_reward_quotient_electra;
    let proposer_reward = whistleblower_reward * access::PROPOSER_WEIGHT / access::WEIGHT_DENOMINATOR;
    access::increase_balance(state, proposer, proposer_reward)?;
    access::increase_balance(state, proposer, whistleblower_reward - proposer_reward)?;
    if state.fork().is_gloas() {
        crate::gloas::forget_payments_of(state, index);
    }
    Ok(())
}

pub fn pending_balance_to_withdraw(state: &BeaconState, index: usize) -> Result<u64, Refusal> {
    let bytes = state.record_bytes(records::PENDING_PARTIAL_WITHDRAWALS);
    let mut sum: u64 = 0;
    let mut at: usize = 0;
    while at + 24 <= bytes.len() {
        if u64_at(bytes, at) == index as u64 {
            sum = add(sum, u64_at(bytes, at + 8))?;
        }
        at += 24;
    }
    Ok(sum)
}

pub fn pending_deposit(pubkey: &[u8; 48], credentials: &[u8; 32], amount: u64, signature: &[u8; 96], slot: u64) -> [u8; 192] {
    let mut record = [0u8; 192];
    record[..48].copy_from_slice(pubkey);
    record[48..80].copy_from_slice(credentials);
    record[80..88].copy_from_slice(&amount.to_le_bytes());
    record[88..184].copy_from_slice(signature);
    record[184..].copy_from_slice(&slot.to_le_bytes());
    record
}

pub fn infinity_signature() -> [u8; 96] {
    let mut signature = [0u8; 96];
    signature[0] = 0xc0;
    signature
}

pub fn push_pending_deposit(state: &mut BeaconState, record: &[u8; 192], limit: u64) -> Result<(), Refusal> {
    ensure((state.record_count(records::PENDING_DEPOSITS) as u64) < limit, "the pending deposits are full")?;
    ensure(state.push_record(records::PENDING_DEPOSITS, record.as_slice()), "the pending deposits are full")
}

pub fn queue_excess_active_balance(ctx: &Context, state: &mut BeaconState, index: usize) -> Result<(), Refusal> {
    let least = ctx.preset().min_activation_balance;
    let balance = state.numbers(numbers::BALANCES)[index];
    if balance > least {
        state.set_number(numbers::BALANCES, index, least);
        let record = pending_deposit(&state.pubkeys()[index], &state.credentials()[index], balance - least, &infinity_signature(), 0);
        push_pending_deposit(state, &record, ctx.preset().pending_deposits_limit)?;
    }
    Ok(())
}

pub fn switch_to_compounding_validator(ctx: &Context, state: &mut BeaconState, index: usize) -> Result<(), Refusal> {
    let mut credentials = state.credentials()[index];
    credentials[0] = access::COMPOUNDING_PREFIX;
    state.set_credentials(index, credentials);
    queue_excess_active_balance(ctx, state, index)
}

pub fn single_holds(pubkey: &[u8; 48], message: &[u8; 32], signed: &[u8; 96]) -> bool {
    match signature::public_key(pubkey.as_slice()) {
        Some(key) => signature::aggregate_holds(&[key], message.as_slice(), signed),
        None => false,
    }
}

pub fn is_valid_deposit_signature(ctx: &Context, state: &BeaconState, pubkey: &[u8; 48], credentials: &[u8; 32], amount: u64, signed: &[u8; 96]) -> bool {
    deposit_holds(ctx, state, &access::DOMAIN_DEPOSIT, pubkey, credentials, amount, signed)
}

pub fn deposit_holds(ctx: &Context, state: &BeaconState, kind: &[u8; 4], pubkey: &[u8; 48], credentials: &[u8; 32], amount: u64, signed: &[u8; 96]) -> bool {
    if !ctx.verify {
        return true;
    }
    let forms = state.forms();
    let mut message = [0u8; 88];
    message[..48].copy_from_slice(pubkey);
    message[48..80].copy_from_slice(credentials);
    message[80..].copy_from_slice(&amount.to_le_bytes());
    let root = match forms.schema.root(forms.deposit_message, message.as_slice()) {
        Some(root) => root,
        None => return false,
    };
    let domain = access::compute_domain(kind, &ctx.config.genesis_fork_version, &[0u8; 32]);
    single_holds(pubkey, &access::signing_root(&root, &domain), signed)
}

pub fn add_validator_to_registry(ctx: &Context, state: &mut BeaconState, pubkey: &[u8; 48], credentials: &[u8; 32], amount: u64) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let ceiling = access::max_effective_balance(preset, credentials);
    let whole = amount - amount % preset.effective_balance_increment;
    let validator = Validator {
        pubkey: *pubkey,
        credentials: *credentials,
        effective_balance: if whole < ceiling { whole } else { ceiling },
        slashed: false,
        epochs: [FAR, FAR, FAR, FAR],
    };
    ensure((state.validator_count() as u64) < preset.validator_registry_limit, "the registry is full")?;
    ensure(state.push_validator(&validator), "the registry is full")?;
    ensure(state.push_number(numbers::BALANCES, amount), "the registry is full")?;
    ensure(state.push_flag(flags::PREVIOUS_PARTICIPATION, 0), "the registry is full")?;
    ensure(state.push_flag(flags::CURRENT_PARTICIPATION, 0), "the registry is full")?;
    ensure(state.push_number(numbers::INACTIVITY_SCORES, 0), "the registry is full")
}
