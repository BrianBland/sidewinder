use beaconstate::BeaconState;
use beaconstate::Place;
use beaconstate::bytes::key_at;
use beaconstate::bytes::root_at;
use beaconstate::bytes::signature_at;
use beaconstate::bytes::u64_at;
use beaconstate::place::blob;
use beaconstate::place::flags;
use beaconstate::place::numbers;
use beaconstate::place::records;
use beaconstate::place::roots;
use beaconstate::place::scalar;
use beaconstate::place::side;
use beaconstate::validators::ACTIVATION;
use beaconstate::validators::ELIGIBILITY;
use beaconstate::validators::EXIT;
use beaconstate::validators::FAR;
use beaconstate::validators::WITHDRAWABLE;
use bls12_381::g1::G1_INFINITY;
use bls12_381::g1::g1_add_affine;
use bls12_381::g1::g1_affine_to_compressed;
use bls12_381::g1::g1_to_affine;

use crate::access;
use crate::access::FLAG_WEIGHTS;
use crate::access::TIMELY_HEAD;
use crate::access::TIMELY_TARGET;
use crate::access::WEIGHT_DENOMINATOR;
use crate::context;
use crate::context::Context;
use crate::math;
use crate::parts;
use crate::refusal::Refusal;
use crate::refusal::add;
use crate::refusal::ensure;
use crate::refusal::mul;
use crate::refusal::refuse;
use crate::refusal::sub;
use crate::registry;
use crate::shuffle;

pub const STEP_INACTIVITY: u32 = 1;
pub const STEP_REWARDS: u32 = 2;
pub const STEP_REGISTRY: u32 = 4;
pub const STEP_SLASHINGS: u32 = 8;
pub const STEP_ALL: u32 = 15;

pub struct Deltas {
    pub rewards: Vec<u64>,
    pub penalties: Vec<u64>,
}

struct Frame {
    current: u64,
    previous: u64,
    increment: u64,
    leak: Result<bool, Refusal>,
    base_per_increment: u64,
    active_increments: u64,
    taking_part: [u64; 3],
    bias: u64,
    quotient: u64,
}

struct Row {
    reward: [u64; 3],
    penalty: [u64; 3],
    bad: u8,
}

const BAD_BASE: u8 = 0x40;
const ROWS_AT_MOST: u64 = 4096;

struct Seen {
    activation: u64,
    exit: u64,
    entitled: bool,
    own: u8,
}

fn least(preset_increment: u64, sum: u64) -> u64 {
    if sum > preset_increment { sum } else { preset_increment }
}

fn first_refusal<T>(parts: Vec<Result<T, Refusal>>) -> Result<Vec<T>, Refusal> {
    let mut out: Vec<T> = Vec::with_capacity(parts.len());
    for part in parts {
        out.push(part?);
    }
    Ok(out)
}

fn flag_sums(state: &BeaconState, column: usize, epoch: u64) -> Result<[u64; 3], Refusal> {
    let count = state.validator_count();
    let lanes = parts::lanes(state.threads(), count, parts::LEAST_PER_LANE);
    let made = parts::in_parts(count, lanes, |start: usize, end: usize| -> Result<[u64; 3], Refusal> {
        let held = state.flags(column);
        let effective = state.effective_balances();
        let slashed = state.slashed();
        let mut sums = [0u64; 3];
        let mut index = start;
        while index < end {
            let own = held[index];
            if own != 0 && slashed[index] == 0 && access::is_active(state, index, epoch) {
                let mut flag: u8 = 0;
                while flag < 3 {
                    if access::has_flag(own, flag) {
                        sums[flag as usize] = add(sums[flag as usize], effective[index])?;
                    }
                    flag += 1;
                }
            }
            index += 1;
        }
        Ok(sums)
    });
    let mut sums = [0u64; 3];
    for part in first_refusal(made)? {
        let mut flag: usize = 0;
        while flag < 3 {
            sums[flag] = add(sums[flag], part[flag])?;
            flag += 1;
        }
    }
    Ok(sums)
}

fn frame(ctx: &mut Context, state: &BeaconState, rewards: bool) -> Result<Frame, Refusal> {
    let preset = *ctx.preset();
    let current = access::current_epoch(&preset, state);
    let previous = access::previous_epoch(&preset, state);
    let leak = match previous.checked_sub(access::finalized_epoch(state)) {
        Some(delay) => Ok(delay > preset.min_epochs_to_inactivity_penalty),
        None => refuse("finality is ahead of the previous epoch"),
    };
    let mut made = Frame {
        current: current,
        previous: previous,
        increment: preset.effective_balance_increment,
        leak: leak,
        base_per_increment: 0,
        active_increments: 0,
        taking_part: [0u64; 3],
        bias: ctx.config.inactivity_score_bias,
        quotient: preset.inactivity_penalty_quotient_bellatrix,
    };
    if rewards {
        made.base_per_increment = ctx.base_reward_per_increment(state)?;
        made.active_increments = ctx.total_active_balance(state)? / preset.effective_balance_increment;
        let sums = flag_sums(state, flags::PREVIOUS_PARTICIPATION, previous)?;
        let mut flag: usize = 0;
        while flag < 3 {
            made.taking_part[flag] = least(preset.effective_balance_increment, sums[flag]) / preset.effective_balance_increment;
            flag += 1;
        }
    }
    Ok(made)
}

fn row_of(frame: &Frame, increments: u64) -> Row {
    let mut row = Row { reward: [0u64; 3], penalty: [0u64; 3], bad: 0 };
    let base = match increments.checked_mul(frame.base_per_increment) {
        Some(base) => base,
        None => {
            row.bad = BAD_BASE;
            return row;
        }
    };
    let mut flag: usize = 0;
    while flag < 3 {
        match math::flag_reward(base, FLAG_WEIGHTS[flag], frame.taking_part[flag], frame.active_increments, WEIGHT_DENOMINATOR) {
            Some(reward) => row.reward[flag] = reward,
            None => row.bad |= 1 << flag,
        }
        if flag != TIMELY_HEAD as usize {
            match math::flag_penalty(base, FLAG_WEIGHTS[flag], WEIGHT_DENOMINATOR) {
                Some(penalty) => row.penalty[flag] = penalty,
                None => row.bad |= 8 << flag,
            }
        }
        flag += 1;
    }
    row
}

fn rows(ctx: &Context, frame: &Frame) -> Vec<Row> {
    let whole = ctx.preset().max_effective_balance_electra / frame.increment;
    let last = if whole < ROWS_AT_MOST { whole } else { ROWS_AT_MOST };
    let mut out: Vec<Row> = Vec::with_capacity(last as usize + 1);
    let mut increments: u64 = 0;
    while increments <= last {
        out.push(row_of(frame, increments));
        increments += 1;
    }
    out
}

fn seen(state: &BeaconState, frame: &Frame, index: usize) -> Seen {
    let activation = state.epoch_of(ACTIVATION, index);
    let exit = state.epoch_of(EXIT, index);
    let active = activation <= frame.previous && frame.previous < exit;
    let slashed = state.slashed()[index] != 0;
    let withdrawable = if slashed && !active { state.epoch_of(WITHDRAWABLE, index) } else { 0 };
    Seen {
        activation: activation,
        exit: exit,
        entitled: math::entitled(activation, exit, withdrawable, slashed, frame.previous),
        own: if active && !slashed { state.flags(flags::PREVIOUS_PARTICIPATION)[index] } else { 0 },
    }
}

fn flag_delta(frame: &Frame, row: &Row, own: u8, flag: u8) -> Result<(u64, u64), Refusal> {
    ensure(row.bad & BAD_BASE == 0, "a base reward overflows")?;
    if access::has_flag(own, flag) {
        if !frame.leak? {
            ensure(row.bad & (1 << flag) == 0, "a reward overflows")?;
            return Ok((row.reward[flag as usize], 0));
        }
        Ok((0, 0))
    } else if flag != TIMELY_HEAD {
        ensure(row.bad & (8 << flag) == 0, "a penalty overflows")?;
        Ok((0, row.penalty[flag as usize]))
    } else {
        Ok((0, 0))
    }
}

fn inactivity_delta(frame: &Frame, effective: u64, own: u8, score: u64) -> Result<u64, Refusal> {
    if access::has_flag(own, TIMELY_TARGET) {
        return Ok(0);
    }
    match math::inactivity_penalty(effective, score, frame.bias, frame.quotient) {
        Some(penalty) => Ok(penalty),
        None => refuse("a penalty overflows"),
    }
}

pub fn flag_deltas(ctx: &mut Context, state: &BeaconState, flag: u8) -> Result<Deltas, Refusal> {
    ensure(state.consistent() && flag < 3, "the state lists differ in length")?;
    let frame = frame(ctx, state, true)?;
    let table = rows(ctx, &frame);
    let count = state.validator_count();
    let effective = state.effective_balances();
    let mut deltas = Deltas { rewards: vec![0u64; count], penalties: vec![0u64; count] };
    let mut index: usize = 0;
    while index < count {
        let seen = seen(state, &frame, index);
        if seen.entitled {
            let increments = effective[index] / frame.increment;
            let (reward, penalty) = if increments < table.len() as u64 {
                flag_delta(&frame, &table[increments as usize], seen.own, flag)?
            } else {
                flag_delta(&frame, &row_of(&frame, increments), seen.own, flag)?
            };
            deltas.rewards[index] = reward;
            deltas.penalties[index] = penalty;
        }
        index += 1;
    }
    Ok(deltas)
}

pub fn inactivity_deltas(ctx: &mut Context, state: &BeaconState) -> Result<Deltas, Refusal> {
    ensure(state.consistent(), "the state lists differ in length")?;
    let frame = frame(ctx, state, false)?;
    let count = state.validator_count();
    let mut deltas = Deltas { rewards: vec![0u64; count], penalties: vec![0u64; count] };
    let scores = state.numbers(numbers::INACTIVITY_SCORES);
    let effective = state.effective_balances();
    let mut index: usize = 0;
    while index < count {
        let seen = seen(state, &frame, index);
        if seen.entitled {
            deltas.penalties[index] = inactivity_delta(&frame, effective[index], seen.own, scores[index])?;
        }
        index += 1;
    }
    Ok(deltas)
}

pub struct Targets {
    pub previous: u64,
    pub current: u64,
}

fn target_balance(state: &BeaconState, column: usize, epoch: u64) -> Result<u64, Refusal> {
    Ok(flag_sums(state, column, epoch)?[TIMELY_TARGET as usize])
}

pub fn count_targets(ctx: &Context, state: &BeaconState) -> Result<Targets, Refusal> {
    ensure(state.consistent(), "the state lists differ in length")?;
    let preset = ctx.preset();
    Ok(Targets {
        previous: target_balance(state, flags::PREVIOUS_PARTICIPATION, access::previous_epoch(preset, state))?,
        current: target_balance(state, flags::CURRENT_PARTICIPATION, access::current_epoch(preset, state))?,
    })
}

fn keep_targets(state: &mut BeaconState, targets: &Targets) {
    state.set_side(side::PREVIOUS_TARGET, targets.previous);
    state.set_side(side::CURRENT_TARGET, targets.current);
    state.set_side(side::TARGETS_KNOWN, 1);
}

pub fn targets(ctx: &Context, state: &mut BeaconState) -> Result<Targets, Refusal> {
    if state.side(side::TARGETS_KNOWN) == 1 {
        return Ok(Targets { previous: state.side(side::PREVIOUS_TARGET), current: state.side(side::CURRENT_TARGET) });
    }
    let counted = count_targets(ctx, state)?;
    keep_targets(state, &counted);
    Ok(counted)
}

pub fn forget_targets(state: &mut BeaconState) {
    state.set_side(side::TARGETS_KNOWN, 0);
}

pub fn target_gained(state: &mut BeaconState, current: bool, gained: u64) -> Result<(), Refusal> {
    if gained == 0 || state.side(side::TARGETS_KNOWN) != 1 {
        return Ok(());
    }
    let id = if current { side::CURRENT_TARGET } else { side::PREVIOUS_TARGET };
    let sum = add(state.side(id), gained)?;
    state.set_side(id, sum);
    Ok(())
}

pub fn target_lost(ctx: &Context, state: &mut BeaconState, index: usize) -> Result<(), Refusal> {
    if state.side(side::TARGETS_KNOWN) != 1 || state.slashed()[index] != 0 {
        return Ok(());
    }
    let preset = ctx.preset();
    let effective = state.effective_balances()[index];
    let places = [
        (side::PREVIOUS_TARGET, flags::PREVIOUS_PARTICIPATION, access::previous_epoch(preset, state)),
        (side::CURRENT_TARGET, flags::CURRENT_PARTICIPATION, access::current_epoch(preset, state)),
    ];
    let mut at: usize = 0;
    while at < places.len() {
        let (id, column, epoch) = places[at];
        if access::has_flag(state.flags(column)[index], TIMELY_TARGET) && access::is_active(state, index, epoch) {
            let sum = sub(state.side(id), effective)?;
            state.set_side(id, sum);
        }
        at += 1;
    }
    Ok(())
}

pub fn targets_after_epoch(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    ensure(state.consistent(), "the state lists differ in length")?;
    let ended = access::current_epoch(ctx.preset(), state);
    let previous = target_balance(state, flags::PREVIOUS_PARTICIPATION, ended)?;
    let current = target_balance(state, flags::CURRENT_PARTICIPATION, add(ended, 1)?)?;
    keep_targets(state, &Targets { previous: previous, current: current });
    Ok(())
}

pub struct Weighed {
    pub previous_justified: [u8; 40],
    pub current_justified: [u8; 40],
    pub finalized: [u8; 40],
    pub bits: u8,
}

fn checkpoint_of(bytes: &[u8]) -> [u8; 40] {
    access::checkpoint_bytes(u64_at(bytes, 0), &root_at(bytes, 8))
}

fn two_thirds(part: u64, total: u64) -> Result<bool, Refusal> {
    match math::two_thirds(part, total) {
        Some(holds) => Ok(holds),
        None => refuse("a balance overflows"),
    }
}

pub fn weighed(ctx: &Context, state: &BeaconState, total: u64, previous_target: u64, current_target: u64) -> Result<Weighed, Refusal> {
    let preset = *ctx.preset();
    let current = access::current_epoch(&preset, state);
    let previous = access::previous_epoch(&preset, state);
    let old_previous = checkpoint_of(state.blob(blob::PREVIOUS_JUSTIFIED));
    let old_current = checkpoint_of(state.blob(blob::CURRENT_JUSTIFIED));
    let mut made = Weighed {
        previous_justified: old_current,
        current_justified: old_current,
        finalized: checkpoint_of(state.blob(blob::FINALIZED)),
        bits: (state.blob(blob::JUSTIFICATION_BITS)[0] << 1) & 0x0f,
    };
    if two_thirds(previous_target, total)? {
        made.current_justified = access::checkpoint_bytes(previous, &access::block_root(&preset, state, previous)?);
        made.bits |= 2;
    }
    if two_thirds(current_target, total)? {
        made.current_justified = access::checkpoint_bytes(current, &access::block_root(&preset, state, current)?);
        made.bits |= 1;
    }
    let bits = made.bits;
    let old_previous_epoch = u64_at(old_previous.as_slice(), 0);
    let old_current_epoch = u64_at(old_current.as_slice(), 0);
    if bits & 0x0e == 0x0e && old_previous_epoch.checked_add(3) == Some(current) {
        made.finalized = old_previous;
    }
    if bits & 0x06 == 0x06 && old_previous_epoch.checked_add(2) == Some(current) {
        made.finalized = old_previous;
    }
    if bits & 0x07 == 0x07 && old_current_epoch.checked_add(2) == Some(current) {
        made.finalized = old_current;
    }
    if bits & 0x03 == 0x03 && old_current_epoch.checked_add(1) == Some(current) {
        made.finalized = old_current;
    }
    Ok(made)
}

pub fn weigh_justification_and_finalization(ctx: &Context, state: &mut BeaconState, total: u64, previous_target: u64, current_target: u64) -> Result<(), Refusal> {
    ensure(!state.blob(blob::JUSTIFICATION_BITS).is_empty(), "no justification bits")?;
    let made = weighed(ctx, state, total, previous_target, current_target)?;
    state.set_blob(blob::PREVIOUS_JUSTIFIED, made.previous_justified.as_slice());
    state.set_blob(blob::CURRENT_JUSTIFIED, made.current_justified.as_slice());
    state.set_blob(blob::JUSTIFICATION_BITS, &[made.bits]);
    state.set_blob(blob::FINALIZED, made.finalized.as_slice());
    Ok(())
}

pub fn justification_and_finalization(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    let current = access::current_epoch(&preset, state);
    if current <= 1 {
        return Ok(());
    }
    let total = ctx.total_active_balance(state)?;
    let counted = count_targets(ctx, state)?;
    let increment = preset.effective_balance_increment;
    weigh_justification_and_finalization(ctx, state, total, least(increment, counted.previous), least(increment, counted.current))
}

pub fn justification_from_sums(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    if access::current_epoch(&preset, state) <= 1 {
        return Ok(());
    }
    let total = ctx.total_active_balance(state)?;
    let held = targets(ctx, state)?;
    let increment = preset.effective_balance_increment;
    weigh_justification_and_finalization(ctx, state, total, least(increment, held.previous), least(increment, held.current))
}

pub fn unrealized_checkpoints(ctx: &mut Context, state: &mut BeaconState) -> Result<(access::Checkpoint, access::Checkpoint), Refusal> {
    let preset = *ctx.preset();
    if access::current_epoch(&preset, state) <= 1 {
        return Ok((access::checkpoint(state, blob::CURRENT_JUSTIFIED), access::checkpoint(state, blob::FINALIZED)));
    }
    ensure(!state.blob(blob::JUSTIFICATION_BITS).is_empty(), "no justification bits")?;
    ctx.refresh(state);
    let total = ctx.total_active_balance(state)?;
    let held = targets(ctx, state)?;
    let increment = preset.effective_balance_increment;
    let made = weighed(ctx, state, total, least(increment, held.previous), least(increment, held.current))?;
    Ok((
        access::Checkpoint { epoch: u64_at(made.current_justified.as_slice(), 0), root: root_at(made.current_justified.as_slice(), 8) },
        access::Checkpoint { epoch: u64_at(made.finalized.as_slice(), 0), root: root_at(made.finalized.as_slice(), 8) },
    ))
}

struct Steps {
    inactivity: bool,
    rewards: bool,
    registry: bool,
    slashings: bool,
    recovery: u64,
    ejection: u64,
    least_to_activate: u64,
    finalized: u64,
    per_increment: u64,
    slashing_epoch: u64,
}

struct Part {
    scores: Vec<(u32, u64)>,
    queued: Vec<u32>,
    ejected: Vec<u32>,
    activated: Vec<u32>,
    late: Vec<u32>,
    changed: usize,
}

fn pass_part(state: &BeaconState, frame: &Frame, table: &[Row], steps: &Steps, start: usize, out: &mut [u64]) -> Result<Part, Refusal> {
    let mut part = Part { scores: Vec::new(), queued: Vec::new(), ejected: Vec::new(), activated: Vec::new(), late: Vec::new(), changed: 0 };
    let effective = state.effective_balances();
    let slashed = state.slashed();
    let held_scores = state.numbers(numbers::INACTIVITY_SCORES);
    let held_balances = state.numbers(numbers::BALANCES);
    let mut at: usize = 0;
    while at < out.len() {
        let index = start + at;
        let seen = seen(state, frame, index);
        let mut score = held_scores[index];
        let mut balance = held_balances[index];
        if seen.entitled && steps.inactivity {
            if access::has_flag(seen.own, TIMELY_TARGET) {
                score = math::saturating_sub(score, 1);
            } else {
                score = add(score, frame.bias)?;
            }
            if !frame.leak? {
                score = math::saturating_sub(score, steps.recovery);
            }
            if score != held_scores[index] {
                part.scores.push((index as u32, score));
            }
        }
        if seen.entitled && steps.rewards {
            let increments = effective[index] / frame.increment;
            let direct: Row;
            let row = if increments < table.len() as u64 {
                &table[increments as usize]
            } else {
                direct = row_of(frame, increments);
                &direct
            };
            let mut flag: u8 = 0;
            while flag < 3 {
                let (reward, penalty) = flag_delta(frame, row, seen.own, flag)?;
                balance = math::saturating_sub(add(balance, reward)?, penalty);
                flag += 1;
            }
            balance = math::saturating_sub(balance, inactivity_delta(frame, effective[index], seen.own, score)?);
        }
        let mut exits = false;
        if steps.registry {
            let eligibility = state.epoch_of(ELIGIBILITY, index);
            if eligibility == FAR && effective[index] >= steps.least_to_activate {
                part.queued.push(index as u32);
            } else if seen.activation <= frame.current && frame.current < seen.exit && effective[index] <= steps.ejection {
                part.ejected.push(index as u32);
                exits = seen.exit == FAR;
            } else if eligibility <= steps.finalized && seen.activation == FAR {
                part.activated.push(index as u32);
            }
        }
        if steps.slashings && slashed[index] != 0 {
            if exits {
                part.late.push(index as u32);
            } else if state.epoch_of(WITHDRAWABLE, index) == steps.slashing_epoch {
                let penalty = mul(steps.per_increment, effective[index] / frame.increment)?;
                balance = math::saturating_sub(balance, penalty);
            }
        }
        if balance != held_balances[index] {
            part.changed += 1;
        }
        out[at] = balance;
        at += 1;
    }
    Ok(part)
}

fn put_numbers(state: &mut BeaconState, id: usize, fresh: Vec<u64>, changed: usize) {
    if changed == 0 {
        return;
    }
    if changed * 8 > fresh.len() {
        state.swap_numbers(id, fresh);
        return;
    }
    let mut index: usize = 0;
    while index < fresh.len() {
        if state.numbers(id)[index] != fresh[index] {
            state.set_number(id, index, fresh[index]);
        }
        index += 1;
    }
}

pub fn validator_pass(ctx: &mut Context, state: &mut BeaconState, wanted: u32) -> Result<(), Refusal> {
    ensure(state.consistent(), "the state lists differ in length")?;
    let preset = *ctx.preset();
    let current = access::current_epoch(&preset, state);
    let mut wanted = wanted;
    if current == 0 {
        wanted &= !(STEP_INACTIVITY | STEP_REWARDS);
    }
    let mut steps = Steps {
        inactivity: wanted & STEP_INACTIVITY != 0,
        rewards: wanted & STEP_REWARDS != 0,
        registry: wanted & STEP_REGISTRY != 0,
        slashings: wanted & STEP_SLASHINGS != 0,
        recovery: ctx.config.inactivity_score_recovery_rate,
        ejection: ctx.config.ejection_balance,
        least_to_activate: preset.min_activation_balance,
        finalized: access::finalized_epoch(state),
        per_increment: 0,
        slashing_epoch: add(current, preset.epochs_per_slashings_vector / 2)?,
    };
    let frame = frame(ctx, state, steps.rewards)?;
    let table = if steps.rewards { rows(ctx, &frame) } else { Vec::new() };
    let count = state.validator_count();
    if steps.slashings {
        let total = ctx.total_active_balance(state)?;
        let held = state.numbers(numbers::SLASHINGS);
        let mut sum: u64 = 0;
        let mut at: usize = 0;
        while at < held.len() {
            sum = add(sum, held[at])?;
            at += 1;
        }
        steps.per_increment = match math::slashing_penalty_per_increment(sum, preset.proportional_slashing_multiplier_bellatrix, total, preset.effective_balance_increment) {
            Some(penalty) => penalty,
            None => return refuse("the slashing penalty overflows"),
        };
    }
    let mut balances: Vec<u64> = vec![0u64; count];
    let made = {
        let state: &BeaconState = state;
        let frame = &frame;
        let table = table.as_slice();
        let steps = &steps;
        let lanes = parts::lanes(state.threads(), count, parts::LEAST_PER_LANE);
        first_refusal(parts::in_parts_into(balances.as_mut_slice(), lanes, |start: usize, out: &mut [u64]| pass_part(state, frame, table, steps, start, out)))?
    };
    let mut changed: usize = 0;
    let mut risen: usize = 0;
    for part in made.iter() {
        changed += part.changed;
        risen += part.scores.len();
    }
    let next = add(current, 1)?;
    for part in made.iter() {
        let mut at: usize = 0;
        while at < part.queued.len() {
            state.set_epoch(ELIGIBILITY, part.queued[at] as usize, next);
            at += 1;
        }
    }
    for part in made.iter() {
        let mut at: usize = 0;
        while at < part.ejected.len() {
            registry::initiate_validator_exit(ctx, state, part.ejected[at] as usize)?;
            at += 1;
        }
    }
    let mut activation: Option<u64> = None;
    for part in made.iter() {
        let mut at: usize = 0;
        while at < part.activated.len() {
            let epoch = match activation {
                Some(epoch) => epoch,
                None => registry::activation_exit_epoch(ctx, current)?,
            };
            activation = Some(epoch);
            state.set_epoch(ACTIVATION, part.activated[at] as usize, epoch);
            at += 1;
        }
    }
    for part in made.iter() {
        let mut at: usize = 0;
        while at < part.late.len() {
            let index = part.late[at] as usize;
            if state.epoch_of(WITHDRAWABLE, index) == steps.slashing_epoch {
                let penalty = mul(steps.per_increment, state.effective_balances()[index] / preset.effective_balance_increment)?;
                let after = math::saturating_sub(balances[index], penalty);
                if after != balances[index] {
                    balances[index] = after;
                    changed += 1;
                }
            }
            at += 1;
        }
    }
    if steps.inactivity && risen > 0 {
        if risen * 8 > count {
            let mut scores = state.numbers(numbers::INACTIVITY_SCORES).to_vec();
            for part in made.iter() {
                for (index, score) in part.scores.iter() {
                    scores[*index as usize] = *score;
                }
            }
            state.swap_numbers(numbers::INACTIVITY_SCORES, scores);
        } else {
            for part in made.iter() {
                for (index, score) in part.scores.iter() {
                    state.set_number(numbers::INACTIVITY_SCORES, *index as usize, *score);
                }
            }
        }
    }
    if steps.rewards || steps.slashings {
        put_numbers(state, numbers::BALANCES, balances, changed);
    }
    Ok(())
}

pub fn eth1_data_reset(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let next = add(access::current_epoch(ctx.preset(), state), 1)?;
    if next % ctx.preset().epochs_per_eth1_voting_period == 0 && state.record_count(records::ETH1_DATA_VOTES) > 0 {
        state.replace_records(records::ETH1_DATA_VOTES, Vec::new());
    }
    Ok(())
}

fn apply_pending_deposit(ctx: &mut Context, state: &mut BeaconState, record: &[u8]) -> Result<(), Refusal> {
    let pubkey = key_at(record, 0);
    let credentials = root_at(record, 48);
    let amount = u64_at(record, 80);
    match state.find_validator(&pubkey) {
        Some(index) => access::increase_balance(state, index, amount),
        None => {
            if registry::is_valid_deposit_signature(ctx, state, &pubkey, &credentials, amount, &signature_at(record, 88)) {
                registry::add_validator_to_registry(ctx, state, &pubkey, &credentials, amount)?;
            }
            Ok(())
        }
    }
}

pub fn pending_deposits(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    let next_epoch = add(access::current_epoch(&preset, state), 1)?;
    let available = add(state.scalar(scalar::DEPOSIT_BALANCE_TO_CONSUME), registry::activation_churn_limit(ctx, state)?)?;
    let finalized_slot = access::start_slot(&preset, access::finalized_epoch(state))?;
    let count = state.record_count(records::PENDING_DEPOSITS);
    let mut processed: u64 = 0;
    let mut taken: usize = 0;
    let mut postponed: Vec<u8> = Vec::new();
    let mut churn_reached = false;
    while taken < count {
        let mut record = [0u8; 192];
        record.copy_from_slice(state.record(records::PENDING_DEPOSITS, taken));
        if u64_at(record.as_slice(), 184) > finalized_slot {
            break;
        }
        if taken as u64 >= preset.max_pending_deposits_per_epoch {
            break;
        }
        let amount = u64_at(record.as_slice(), 80);
        let mut exited = false;
        let mut withdrawn = false;
        if let Some(index) = state.find_validator(&key_at(record.as_slice(), 0)) {
            exited = state.epoch_of(EXIT, index) < FAR;
            withdrawn = state.epoch_of(WITHDRAWABLE, index) < next_epoch;
        }
        if withdrawn {
            apply_pending_deposit(ctx, state, record.as_slice())?;
        } else if exited {
            postponed.extend_from_slice(record.as_slice());
        } else {
            churn_reached = add(processed, amount)? > available;
            if churn_reached {
                break;
            }
            processed += amount;
            apply_pending_deposit(ctx, state, record.as_slice())?;
        }
        taken += 1;
    }
    ensure(state.drop_front_records(records::PENDING_DEPOSITS, taken, postponed.as_slice()), "the pending deposits do not fit")?;
    state.set_scalar(scalar::DEPOSIT_BALANCE_TO_CONSUME, if churn_reached { available - processed } else { 0 });
    Ok(())
}

pub fn pending_consolidations(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let next_epoch = add(access::current_epoch(ctx.preset(), state), 1)?;
    let count = state.record_count(records::PENDING_CONSOLIDATIONS);
    let mut taken: usize = 0;
    while taken < count {
        let record = state.record(records::PENDING_CONSOLIDATIONS, taken);
        let source = u64_at(record, 0);
        let target = u64_at(record, 8);
        ensure(source < state.validator_count() as u64, "no such validator")?;
        let source = source as usize;
        if state.slashed()[source] != 0 {
            taken += 1;
            continue;
        }
        if state.epoch_of(WITHDRAWABLE, source) > next_epoch {
            break;
        }
        ensure(target < state.validator_count() as u64, "no such validator")?;
        let balance = state.numbers(numbers::BALANCES)[source];
        let effective = state.effective_balances()[source];
        let moved = if balance < effective { balance } else { effective };
        access::decrease_balance(state, source, moved)?;
        access::increase_balance(state, target as usize, moved)?;
        taken += 1;
    }
    ensure(state.drop_front_records(records::PENDING_CONSOLIDATIONS, taken, &[]), "the pending consolidations do not fit")
}

pub struct Carried {
    pub epoch: u64,
    pub total: u64,
    pub target: u64,
}

struct Settled {
    changed: Vec<(u32, u64)>,
    total: u64,
    target: u64,
    ahead: Vec<u32>,
}

fn settle_part(state: &BeaconState, preset: &beaconstate::Preset, band: &math::Band, current: u64, ahead: u64, start: usize, end: usize) -> Result<Settled, Refusal> {
    let mut made = Settled { changed: Vec::new(), total: 0, target: 0, ahead: Vec::new() };
    let balances = state.numbers(numbers::BALANCES);
    let effective = state.effective_balances();
    let credentials = state.credentials();
    let slashed = state.slashed();
    let voted = state.flags(flags::CURRENT_PARTICIPATION);
    let next = add(current, 1)?;
    let mut index = start;
    while index < end {
        let mut own = effective[index];
        match math::leaves_band(balances[index], own, band) {
            Some(false) => {}
            Some(true) => {
                let ceiling = access::max_effective_balance(preset, &credentials[index]);
                own = match math::effective_balance_after(balances[index], own, ceiling, preset.effective_balance_increment, band) {
                    Some(value) => value,
                    None => return refuse("an effective balance overflows"),
                };
                if own != effective[index] {
                    made.changed.push((index as u32, own));
                }
            }
            None => return refuse("an effective balance overflows"),
        }
        let activation = state.epoch_of(ACTIVATION, index);
        let exit = state.epoch_of(EXIT, index);
        if activation <= next && next < exit {
            made.total = add(made.total, own)?;
        }
        if activation <= ahead && ahead < exit {
            made.ahead.push(index as u32);
        }
        if access::has_flag(voted[index], TIMELY_TARGET) && slashed[index] == 0 && activation <= current && current < exit {
            made.target = add(made.target, own)?;
        }
        index += 1;
    }
    Ok(made)
}

pub fn settle_effective_balances(ctx: &mut Context, state: &mut BeaconState) -> Result<Carried, Refusal> {
    ensure(state.consistent(), "the state lists differ in length")?;
    let preset = *ctx.preset();
    let count = state.validator_count();
    let current = access::current_epoch(&preset, state);
    let band = match math::band(preset.effective_balance_increment, preset.hysteresis_quotient, preset.hysteresis_downward_multiplier, preset.hysteresis_upward_multiplier) {
        Some(band) => band,
        None => return refuse("an effective balance overflows"),
    };
    let ahead = add(add(current, preset.min_seed_lookahead)?, 1)?;
    let made = {
        let state: &BeaconState = state;
        let preset = &preset;
        let band = &band;
        let lanes = parts::lanes(state.threads(), count, parts::LEAST_PER_LANE);
        first_refusal(parts::in_parts(count, lanes, |start: usize, end: usize| settle_part(state, preset, band, current, ahead, start, end)))?
    };
    let mut carried = Carried { epoch: add(current, 1)?, total: 0, target: 0 };
    for part in made.iter() {
        carried.total = add(carried.total, part.total)?;
        carried.target = add(carried.target, part.target)?;
        for (index, value) in part.changed.iter() {
            state.set_effective_balance(*index as usize, *value);
        }
    }
    carried.total = least(preset.effective_balance_increment, carried.total);
    ctx.forget_totals();
    forget_targets(state);
    let mut lists: Vec<Vec<u32>> = Vec::with_capacity(made.len());
    for part in made {
        lists.push(part.ahead);
    }
    ctx.hold_active(state, ahead, parts::joined(lists));
    Ok(carried)
}

pub fn keep_carried(ctx: &mut Context, state: &mut BeaconState, carried: &Carried) {
    ctx.hold_total(state, carried.epoch, carried.total);
    keep_targets(state, &Targets { previous: carried.target, current: 0 });
}

pub fn effective_balance_updates(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    settle_effective_balances(ctx, state)?;
    Ok(())
}

pub fn slashings_reset(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let next = add(access::current_epoch(ctx.preset(), state), 1)?;
    state.set_number(numbers::SLASHINGS, (next % ctx.preset().epochs_per_slashings_vector) as usize, 0);
    Ok(())
}

pub fn randao_mixes_reset(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let current = access::current_epoch(preset, state);
    let next = add(current, 1)?;
    let mix = access::randao_mix(preset, state, current);
    state.set_root(roots::RANDAO_MIXES, (next % preset.epochs_per_historical_vector) as usize, mix);
    Ok(())
}

pub fn historical_summaries_update(ctx: &Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let preset = ctx.preset();
    let next = add(access::current_epoch(preset, state), 1)?;
    if next % (preset.slots_per_historical_root / preset.slots_per_epoch) == 0 {
        let mut record = [0u8; 64];
        record[..32].copy_from_slice(&state.place_root(Place::Roots(roots::BLOCK_ROOTS)));
        record[32..].copy_from_slice(&state.place_root(Place::Roots(roots::STATE_ROOTS)));
        ensure((state.record_count(records::HISTORICAL_SUMMARIES) as u64) < preset.historical_roots_limit, "the historical summaries are full")?;
        ensure(state.push_record(records::HISTORICAL_SUMMARIES, record.as_slice()), "the historical summaries are full")?;
    }
    Ok(())
}

pub fn participation_flag_updates(state: &mut BeaconState) -> Result<(), Refusal> {
    state.turn_participation_over();
    forget_targets(state);
    Ok(())
}

pub fn next_sync_committee_indices(ctx: &mut Context, state: &BeaconState) -> Result<Vec<u32>, Refusal> {
    let preset = *ctx.preset();
    let epoch = add(access::current_epoch(&preset, state), 1)?;
    let mut list = ctx.active(state, epoch).as_ref().clone();
    ensure(!list.is_empty(), "no active validators")?;
    let seed = access::seed(&preset, state, epoch, &access::DOMAIN_SYNC_COMMITTEE)?;
    shuffle::shuffle_list(list.as_mut_slice(), &seed, preset.shuffle_round_count as u8, state.threads());
    let total = list.len() as u64;
    let effective = state.effective_balances();
    let mut out: Vec<u32> = Vec::with_capacity(preset.sync_committee_size as usize);
    let mut dice = context::Dice::new(&seed);
    let mut at: u64 = 0;
    while (out.len() as u64) < preset.sync_committee_size {
        let candidate = list[(at % total) as usize];
        if dice.accepts(&preset, effective[candidate as usize], at) {
            out.push(candidate);
        }
        at = add(at, 1)?;
    }
    Ok(out)
}

pub fn next_sync_committee(ctx: &mut Context, state: &mut BeaconState) -> Result<Vec<u8>, Refusal> {
    let indices = next_sync_committee_indices(ctx, state)?;
    let mut bytes: Vec<u8> = Vec::with_capacity(indices.len() * 48 + 48);
    let mut total = G1_INFINITY;
    let mut at: usize = 0;
    while at < indices.len() {
        let index = indices[at] as usize;
        bytes.extend_from_slice(&state.pubkeys()[index]);
        match state.point(index) {
            Some(point) => total = g1_add_affine(&total, &point),
            None => return refuse("a sync committee key is not a valid key"),
        }
        at += 1;
    }
    bytes.extend_from_slice(&g1_affine_to_compressed(&g1_to_affine(&total)));
    Ok(bytes)
}

pub fn sync_committee_updates(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let next = add(access::current_epoch(ctx.preset(), state), 1)?;
    if next % ctx.preset().epochs_per_sync_committee_period == 0 {
        let held = state.blob(blob::NEXT_SYNC_COMMITTEE).to_vec();
        state.set_blob(blob::CURRENT_SYNC_COMMITTEE, held.as_slice());
        let fresh = next_sync_committee(ctx, state)?;
        state.set_blob(blob::NEXT_SYNC_COMMITTEE, fresh.as_slice());
    }
    Ok(())
}

pub fn proposer_lookahead(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    let preset = *ctx.preset();
    let per_epoch = preset.slots_per_epoch as usize;
    let held = state.numbers(numbers::PROPOSER_LOOKAHEAD).to_vec();
    ensure(held.len() >= per_epoch, "no proposer lookahead")?;
    let last = held.len() - per_epoch;
    let epoch = add(add(access::current_epoch(&preset, state), preset.min_seed_lookahead)?, 1)?;
    let fresh = ctx.proposer_indices(state, epoch)?;
    let mut at: usize = 0;
    while at < last {
        state.set_number(numbers::PROPOSER_LOOKAHEAD, at, held[at + per_epoch]);
        at += 1;
    }
    at = 0;
    while at < per_epoch {
        state.set_number(numbers::PROPOSER_LOOKAHEAD, last + at, fresh[at]);
        at += 1;
    }
    Ok(())
}

pub fn process_epoch(ctx: &mut Context, state: &mut BeaconState) -> Result<(), Refusal> {
    justification_from_sums(ctx, state)?;
    validator_pass(ctx, state, STEP_ALL)?;
    eth1_data_reset(ctx, state)?;
    pending_deposits(ctx, state)?;
    pending_consolidations(ctx, state)?;
    if state.fork().is_gloas() {
        crate::gloas::builder_pending_payments(ctx, state)?;
    }
    let carried = settle_effective_balances(ctx, state)?;
    slashings_reset(ctx, state)?;
    randao_mixes_reset(ctx, state)?;
    historical_summaries_update(ctx, state)?;
    participation_flag_updates(state)?;
    sync_committee_updates(ctx, state)?;
    proposer_lookahead(ctx, state)?;
    if state.fork().is_gloas() {
        crate::gloas::ptc_window(ctx, state)?;
    }
    keep_carried(ctx, state, &carried);
    Ok(())
}
