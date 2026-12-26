use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use beaconstate::place::{blob, scalar};
use beaconstate::preset::MAINNET;
use beaconstate::{BeaconState, Fork, Forms};
use statetransition::{access, block, epoch, gloas, operations, slots, views, Context, Refusal, Signatures};

use crate::replay::{config_for, numbered};

struct Times {
    names: Vec<&'static str>,
    samples: Vec<Vec<f64>>,
}

impl Times {
    fn new() -> Times {
        Times { names: Vec::new(), samples: Vec::new() }
    }

    fn add(&mut self, name: &'static str, started: Instant) -> Instant {
        let now = Instant::now();
        let ms = now.duration_since(started).as_secs_f64() * 1000.0;
        match self.names.iter().position(|held| *held == name) {
            Some(at) => self.samples[at].push(ms),
            None => {
                self.names.push(name);
                self.samples.push(vec![ms]);
            }
        }
        now
    }

    fn print(&mut self, title: &str) {
        println!("{title}");
        let mut sum = 0.0;
        for (name, samples) in self.names.iter().zip(self.samples.iter_mut()) {
            samples.sort_by(|left, right| left.total_cmp(right));
            let mid = samples[samples.len() / 2];
            sum += mid;
            println!("  {name:<34} {:>4} samples  p50 {mid:>9.3} ms  max {:>9.3} ms", samples.len(), samples[samples.len() - 1]);
        }
        println!("  {:<34}               p50 {sum:>9.3} ms", "sum of the medians");
    }
}

fn boundary(ctx: &mut Context, state: &mut BeaconState, times: &mut Times) -> Result<(), Refusal> {
    let mut at = Instant::now();
    slots::process_slot(ctx, state)?;
    at = times.add("slot (state root of the last slot)", at);
    epoch::justification_from_sums(ctx, state)?;
    at = times.add("justification and finalization", at);
    epoch::validator_pass(ctx, state, epoch::STEP_ALL)?;
    at = times.add("validator pass", at);
    epoch::eth1_data_reset(ctx, state)?;
    epoch::pending_deposits(ctx, state)?;
    at = times.add("pending deposits", at);
    epoch::pending_consolidations(ctx, state)?;
    if state.fork().is_gloas() {
        gloas::builder_pending_payments(ctx, state)?;
    }
    at = times.add("consolidations, builder payments", at);
    let carried = epoch::settle_effective_balances(ctx, state)?;
    at = times.add("effective balances, carried sums", at);
    epoch::slashings_reset(ctx, state)?;
    epoch::randao_mixes_reset(ctx, state)?;
    epoch::historical_summaries_update(ctx, state)?;
    epoch::participation_flag_updates(state)?;
    at = times.add("resets, participation turnover", at);
    epoch::sync_committee_updates(ctx, state)?;
    at = times.add("sync committee", at);
    epoch::proposer_lookahead(ctx, state)?;
    at = times.add("proposer lookahead", at);
    if state.fork().is_gloas() {
        gloas::ptc_window(ctx, state)?;
        at = times.add("payload committees (with shuffling)", at);
    }
    epoch::keep_carried(ctx, state, &carried);
    times.add("keeping the carried sums", at);
    let next = access::slot(state) + 1;
    state.set_scalar(scalar::SLOT, next);
    Ok(())
}

fn one_block(ctx: &mut Context, state: &mut BeaconState, signed: &[u8], times: &mut Times) -> Result<bool, Refusal> {
    let forms = state.forms().clone();
    let mut sets = Signatures::new(false);
    let mut at = Instant::now();
    let (parsed, _signature) = views::parse_signed(&forms, signed)?;
    at = times.add("parse and hash the block", at);
    let body = &parsed.body;
    if forms.fork.is_gloas() {
        let parent_slot = beaconstate::bytes::u64_at(state.blob(blob::LATEST_BLOCK_HEADER), 0);
        gloas::parent_execution_payload(ctx, state, body, &mut sets)?;
        at = times.add("parent execution payload", at);
        block::block_header(ctx, state, &parsed)?;
        gloas::withdrawals(ctx, state)?;
        at = times.add("header, withdrawals", at);
        gloas::execution_payload_bid(ctx, state, body.parts[views::GLOAS_BODY_BID].of(body.bytes), &mut sets)?;
        block::randao(ctx, state, body.parts[views::BODY_RANDAO].of(body.bytes), &mut sets)?;
        block::eth1_data(ctx, state, body.parts[views::BODY_ETH1].of(body.bytes))?;
        at = times.add("bid or payload, randao, eth1", at);
        operations::process_operations(ctx, state, body, parent_slot, &mut sets)?;
        at = times.add("operations", at);
    } else {
        block::block_header(ctx, state, &parsed)?;
        let payload = views::parts(&forms.schema, forms.payload, body.parts[views::FULU_BODY_PAYLOAD].of(body.bytes))?;
        block::withdrawals(ctx, state, payload[views::PAYLOAD_WITHDRAWALS])?;
        at = times.add("header, withdrawals", at);
        block::execution_payload(ctx, state, body, true)?;
        block::randao(ctx, state, body.parts[views::BODY_RANDAO].of(body.bytes), &mut sets)?;
        block::eth1_data(ctx, state, body.parts[views::BODY_ETH1].of(body.bytes))?;
        at = times.add("bid or payload, randao, eth1", at);
        operations::process_operations(ctx, state, body, 0, &mut sets)?;
        at = times.add("operations", at);
    }
    block::sync_aggregate(ctx, state, body.parts[views::BODY_SYNC_AGGREGATE].of(body.bytes), &mut sets)?;
    at = times.add("sync aggregate", at);
    let root = state.root();
    at = times.add("state root", at);
    epoch::unrealized_checkpoints(ctx, state)?;
    times.add("unrealized checkpoints", at);
    Ok(root == parsed.state_root)
}

fn thread_start(threads: usize) {
    let mut times: Vec<f64> = Vec::new();
    for _ in 0..200 {
        let started = Instant::now();
        let sums = statetransition::parts::in_parts(threads, threads, |start, end| start + end);
        times.push(started.elapsed().as_secs_f64() * 1_000_000.0);
        if sums.len() > threads {
            return;
        }
    }
    times.sort_by(|left, right| left.total_cmp(right));
    println!("starting and joining {threads} threads with nothing to do: p50 {:.0} us, max {:.0} us", times[times.len() / 2], times[times.len() - 1]);
}

pub fn run(folder: &Path, threads: usize) -> Result<bool, String> {
    let states = numbered(folder, "state-");
    let (start_slot, state_path) = states.first().ok_or("no state-<slot>.ssz in the folder")?;
    let bytes = std::fs::read(state_path).map_err(|fault| fault.to_string())?;
    let mut loaded: Option<BeaconState> = None;
    for fork in [Fork::Fulu, Fork::Gloas] {
        let forms = Arc::new(Forms::new(&MAINNET, fork));
        if let Some(state) = BeaconState::decode(&forms, &bytes, threads) {
            loaded = Some(state);
            break;
        }
    }
    drop(bytes);
    let mut state = loaded.ok_or("the state decodes as neither Fulu nor Gloas")?;
    state.root();
    let (config, network) = config_for(&state)?;
    let per_epoch = config.preset.slots_per_epoch;
    let mut ctx = Context::new(&config);
    ctx.verify = false;
    let mut epoch_times = Times::new();
    let mut block_times = Times::new();
    let mut fine = true;
    let refused = |fault: Refusal| fault.reason.to_string();
    for (slot, path) in numbered(folder, "block-") {
        if slot <= *start_slot {
            continue;
        }
        let signed = std::fs::read(&path).map_err(|fault| fault.to_string())?;
        ctx.refresh(&state);
        while access::slot(&state) < slot {
            let now = access::slot(&state);
            if (now + 1) % per_epoch == 0 {
                boundary(&mut ctx, &mut state, &mut epoch_times).map_err(refused)?;
            } else {
                let last_before = if slot / per_epoch > now / per_epoch { (now / per_epoch + 1) * per_epoch - 1 } else { slot };
                statetransition::process_slots(&mut ctx, &mut state, last_before).map_err(refused)?;
            }
        }
        if !one_block(&mut ctx, &mut state, &signed, &mut block_times).map_err(refused)? {
            println!("slot {slot}: the state root differs");
            fine = false;
            break;
        }
    }
    println!("{network} {}, {} validators, {threads} threads, every state root as in the block: {fine}", state.fork().name(), state.validator_count());
    epoch_times.print("epoch boundary by step");
    block_times.print("block by step");
    thread_start(threads);
    Ok(fine)
}
