use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use beaconstate::place;
use beaconstate::BeaconState;
use beaconstate::Config;
use beaconstate::Fork;
use beaconstate::Forms;
use statetransition::block;
use statetransition::context::Votes;
use statetransition::epoch;
use statetransition::gloas;
use statetransition::operations;
use statetransition::signatures;
use statetransition::views;
use statetransition::Checks;
use statetransition::Context;
use statetransition::Refusal;
use statetransition::Signatures;

use crate::source::Case;
use crate::yaml::{hex, root32, Yaml};

pub enum Outcome {
    Passed,
    Failed(String),
    NotCovered(&'static str),
}

pub type Verdict = Result<(), String>;

pub struct Env {
    pub forms: Arc<Forms>,
    pub config: Config,
    pub earlier: Option<Arc<Forms>>,
}

pub const LATER_RUNNERS: [&str; 1] = ["sync"];
pub const LATER_LIGHT: [&str; 3] = ["sync", "update_ranking", "data_collection"];

pub fn config_of(case: &Case, env: &Env) -> Result<Config, String> {
    let mut config = env.config.clone();
    if let Some(text) = case.text("config.yaml") {
        let yaml = Yaml::parse(&text);
        for (key, values) in &yaml.pairs {
            if let Some(value) = values.first() {
                config.set(key, value);
            }
        }
        if let Some(start) = yaml.pairs.iter().position(|pair| pair.0 == "BLOB_SCHEDULE") {
            config.blob_schedule.clear();
            let listed: Vec<&(String, Vec<String>)> =
                yaml.pairs[start + 1..].iter().take_while(|pair| pair.0 == "EPOCH" || pair.0 == "MAX_BLOBS_PER_BLOCK").collect();
            if listed.len() % 2 != 0 {
                return Err("blob schedule".into());
            }
            for entry in listed.chunks(2) {
                if entry[0].0 != "EPOCH" || entry[1].0 != "MAX_BLOBS_PER_BLOCK" {
                    return Err("blob schedule".into());
                }
                let epoch = entry[0].1.first().and_then(|word| word.parse().ok()).ok_or("blob epoch")?;
                let limit = entry[1].1.first().and_then(|word| word.parse().ok()).ok_or("blob limit")?;
                config.schedule_blobs(epoch, limit);
            }
        }
    }
    Ok(config)
}

fn outcome(verdict: Verdict) -> Outcome {
    match verdict {
        Ok(()) => Outcome::Passed,
        Err(fault) => Outcome::Failed(fault),
    }
}

pub fn load_state(forms: &Arc<Forms>, bytes: &[u8]) -> Result<BeaconState, String> {
    BeaconState::decode(forms, bytes, 1).ok_or_else(|| "state does not decode".to_string())
}

fn state_static(env: &Env, bytes: &[u8], expected: &[u8; 32]) -> Verdict {
    let mut state = load_state(&env.forms, bytes)?;
    let root = state.root();
    if root != *expected {
        return Err(format!("state root {} expected {}", hex(&root), hex(expected)));
    }
    if state.encode() != bytes {
        return Err("state does not encode to the same bytes".into());
    }
    Ok(())
}

fn ssz_static(case: &Case, env: &Env) -> Verdict {
    let id = env.forms.by_name(&case.handler).ok_or("unknown type")?;
    let bytes = case.ssz("serialized").ok_or("no serialized")?;
    let schema = &env.forms.schema;
    if case.suite == "ssz_limit" {
        let meta = Yaml::parse(&case.text("meta.yaml").ok_or("no meta")?);
        match meta.get("valid") {
            Some("false") => {
                if schema.root(id, &bytes).is_some() {
                    return Err("over the limit but accepted".into());
                }
                if case.handler == "BeaconState" && BeaconState::decode(&env.forms, &bytes, 1).is_some() {
                    return Err("over the limit but the state decoded".into());
                }
                return Ok(());
            }
            Some("true") => {}
            _ => return Err("meta without valid".into()),
        }
    }
    let roots = Yaml::parse(&case.text("roots.yaml").ok_or("no roots")?);
    let expected = roots.get("root").and_then(root32).ok_or("no root")?;
    let root = schema.root(id, &bytes).ok_or("does not decode")?;
    if root != expected {
        return Err(format!("root {} expected {}", hex(&root), hex(&expected)));
    }
    if bytes.len() > 1 && schema.root(id, &bytes[..bytes.len() - 1]).is_some_and(|root| root == expected) {
        return Err("truncated copy has the same root".into());
    }
    if case.handler == "BeaconState" {
        state_static(env, &bytes, &expected)?;
    }
    Ok(())
}

fn single_proof(case: &Case, env: &Env) -> Verdict {
    let proof = Yaml::parse(&case.text("proof.yaml").ok_or("no proof")?);
    let leaf = proof.get("leaf").and_then(root32).ok_or("no leaf")?;
    let index = proof.number("leaf_index").ok_or("no index")?;
    let mut branch: Vec<[u8; 32]> = Vec::new();
    for word in proof.list("branch") {
        branch.push(root32(&word).ok_or("branch")?);
    }
    let bytes = case.ssz("object").ok_or("no object")?;
    let gloas = env.forms.fork.is_gloas();
    let (own_leaf, own_branch, own_index, root) = if case.suite == "BeaconState" {
        let path: Vec<usize> = if case.name.starts_with("current_sync_committee") {
            vec![place::CURRENT_SYNC_COMMITTEE_FIELD]
        } else if case.name.starts_with("next_sync_committee") {
            vec![place::NEXT_SYNC_COMMITTEE_FIELD]
        } else if case.name.starts_with("finality_root") {
            vec![place::FINALIZED_FIELD, 1]
        } else {
            return Err("unknown state proof".into());
        };
        let mut state = load_state(&env.forms, &bytes)?;
        let (own_leaf, own_branch) = state.prove(&path).ok_or("no proof of ours")?;
        (own_leaf, own_branch, state.proof_index(&path), state.root())
    } else if case.suite == "BeaconBlockBody" {
        let path: Vec<usize> = if case.name.starts_with("blob_kzg_commitments") {
            vec![11]
        } else if case.name.starts_with("execution_merkle_proof") && !gloas {
            vec![9]
        } else if case.name.starts_with("execution_block_hash") && gloas {
            vec![10, 0, 0]
        } else {
            return Err("unknown body proof".into());
        };
        let schema = &env.forms.schema;
        let mut own_branch = Vec::new();
        let own_leaf = schema.prove(env.forms.body, &bytes, &path, &mut own_branch).ok_or("no proof of ours")?;
        (own_leaf, own_branch, schema.proof_index(env.forms.body, &path), schema.root(env.forms.body, &bytes).ok_or("body")?)
    } else {
        return Err("unknown object".into());
    };
    if own_index != Some(index) {
        return Err(format!("index {index} but ours is {own_index:?}"));
    }
    if own_leaf != leaf {
        return Err("leaf differs".into());
    }
    if own_branch != branch {
        return Err("branch differs".into());
    }
    if beacon::hash::branch_root(&leaf, &branch, index) != root {
        return Err("branch does not lead to the root".into());
    }
    Ok(())
}

const FIELDS: [&str; 46] = [
    "genesis_time",
    "genesis_validators_root",
    "slot",
    "fork",
    "latest_block_header",
    "block_roots",
    "state_roots",
    "historical_roots",
    "eth1_data",
    "eth1_data_votes",
    "eth1_deposit_index",
    "validators",
    "balances",
    "randao_mixes",
    "slashings",
    "previous_epoch_participation",
    "current_epoch_participation",
    "justification_bits",
    "previous_justified_checkpoint",
    "current_justified_checkpoint",
    "finalized_checkpoint",
    "inactivity_scores",
    "current_sync_committee",
    "next_sync_committee",
    "latest_execution_payload_header or latest_block_hash",
    "next_withdrawal_index",
    "next_withdrawal_validator_index",
    "historical_summaries",
    "deposit_requests_start_index",
    "deposit_balance_to_consume",
    "exit_balance_to_consume",
    "earliest_exit_epoch",
    "consolidation_balance_to_consume",
    "earliest_consolidation_epoch",
    "pending_deposits",
    "pending_partial_withdrawals",
    "pending_consolidations",
    "proposer_lookahead",
    "builders",
    "next_withdrawal_builder_index",
    "execution_payload_availability",
    "builder_pending_payments",
    "builder_pending_withdrawals",
    "latest_execution_payload_bid",
    "payload_expected_withdrawals",
    "ptc_window",
];

fn difference(forms: &Forms, ours: &[u8], theirs: &[u8]) -> String {
    let (Some(left), Some(right)) = (forms.schema.fields(forms.state, ours), forms.schema.fields(forms.state, theirs)) else {
        return "one of the states has no fields".into();
    };
    let mut names: Vec<&str> = Vec::new();
    for (at, (one, two)) in left.iter().zip(right.iter()).enumerate() {
        if one.of(ours) != two.of(theirs) {
            names.push(FIELDS.get(at).copied().unwrap_or("?"));
        }
    }
    format!("the state differs in: {}", names.join(", "))
}

fn context(case: &Case, env: &Env) -> Result<Context, String> {
    let config = config_of(case, env)?;
    let mut ctx = Context::new(&config);
    ctx.set_seed(crate::fresh_seed());
    if env.forms.fork.is_gloas() {
        ctx.later = Some(env.forms.clone());
    }
    if let Some(text) = case.text("meta.yaml") {
        if Yaml::parse(&text).number("bls_setting") == Some(2) {
            ctx.verify = false;
        }
    }
    Ok(ctx)
}

fn compare(env: &Env, state: &mut BeaconState, expected: &[u8]) -> Verdict {
    let ours = state.encode();
    if ours != expected {
        return Err(difference(&env.forms, &ours, expected));
    }
    let root = env.forms.schema.root(env.forms.state, expected).ok_or("the expected state does not decode")?;
    if state.root() != root {
        return Err("the state has the right bytes but our tree gives another root".into());
    }
    Ok(())
}

type Step<'a> = &'a mut dyn FnMut(&mut Context, &mut BeaconState, &mut Signatures) -> Result<(), Refusal>;

fn stepped(case: &Case, env: &Env, pre_name: &str, post_name: &str, run: Step) -> Verdict {
    let ctx = context(case, env)?;
    stepped_from(case, env, &env.forms, ctx, pre_name, post_name, run)
}

fn stepped_from(case: &Case, env: &Env, pre_forms: &Arc<Forms>, mut ctx: Context, pre_name: &str, post_name: &str, run: Step) -> Verdict {
    let pre = case.ssz(pre_name).ok_or("no pre state")?;
    let mut state = load_state(pre_forms, &pre)?;
    for threads in [1usize, 3] {
        state.set_threads(threads);
        ctx.refresh(&state);
        stepped_once(case, env, pre_forms, &mut ctx, &mut state, &pre, post_name, &mut *run).map_err(|fault| if threads == 1 { fault } else { format!("on {threads} threads: {fault}") })?;
    }
    Ok(())
}

fn stepped_once(case: &Case, env: &Env, pre_forms: &Arc<Forms>, ctx: &mut Context, state: &mut BeaconState, pre: &[u8], post_name: &str, run: Step) -> Verdict {
    let pre_root = state.root();
    let summed = epoch::targets(ctx, state).is_ok();
    let mut sets = Signatures::new(ctx.verify);
    let mark = state.mark();
    let mut outcome = run(ctx, state, &mut sets);
    if outcome.is_ok() {
        let together = signatures::verify(ctx, state, &sets);
        let mut unseeded = Context::new(&ctx.config);
        if signatures::verify(&mut unseeded, state, &sets) != together {
            return Err("the signatures hold one by one but not as a batch, or the other way round".into());
        }
        if !together {
            outcome = Err(Refusal { reason: "a signature does not hold" });
        }
    }
    if outcome.is_err() {
        let left = ctx.take_votes();
        if !left.attestations.is_empty() || !left.payload_attestations.is_empty() || !left.equivocators.is_empty() || !left.slashed.is_empty() {
            return Err("votes of a refused block are still in the context".into());
        }
    }
    let verdict = match (outcome, case.ssz(post_name)) {
        (Ok(()), Some(post)) => compare(env, state, &post).and_then(|_| derived(ctx, state)),
        (Ok(()), None) => Err("accepted, but it must be refused".into()),
        (Err(refusal), Some(_)) => Err(format!("refused: {}", refusal.reason)),
        (Err(_), None) => Ok(()),
    };
    state.undo_to(mark);
    if state.encode() != pre {
        return Err(format!("undo does not bring the state back; {}", difference(pre_forms, &state.encode(), &pre)));
    }
    if state.root() != pre_root {
        return Err("undo brings the bytes back but not the root".into());
    }
    if summed {
        let held = epoch::targets(ctx, state).map_err(|fault| fault.reason.to_string())?;
        let counted = epoch::count_targets(ctx, state).map_err(|fault| fault.reason.to_string())?;
        if held.previous != counted.previous || held.current != counted.current {
            return Err("undo does not bring the running target sums back".into());
        }
    }
    verdict
}

fn derived(ctx: &mut Context, state: &mut BeaconState) -> Verdict {
    let held = epoch::targets(ctx, state).map_err(|fault| format!("target sums: {}", fault.reason))?;
    let counted = epoch::count_targets(ctx, state).map_err(|fault| format!("target count: {}", fault.reason))?;
    if held.previous != counted.previous || held.current != counted.current {
        return Err(format!(
            "the running target sums are {} and {}, a full count gives {} and {}",
            held.previous, held.current, counted.previous, counted.current
        ));
    }
    let pair = |outcome: Result<(statetransition::access::Checkpoint, statetransition::access::Checkpoint), Refusal>| match outcome {
        Ok((justified, finalized)) => Ok((justified.epoch, justified.root, finalized.epoch, finalized.root)),
        Err(fault) => Err(fault.reason),
    };
    let unrealized = pair(epoch::unrealized_checkpoints(ctx, state));
    let mark = state.mark();
    let full = pair(epoch::justification_and_finalization(ctx, state).map(|_| {
        (
            statetransition::access::checkpoint(state, place::blob::CURRENT_JUSTIFIED),
            statetransition::access::checkpoint(state, place::blob::FINALIZED),
        )
    }));
    state.undo_to(mark);
    if unrealized != full {
        return Err(format!("unrealized checkpoints {unrealized:?}, justification and finalization on the same state gives {full:?}"));
    }
    Ok(())
}

fn refusal(reason: &'static str) -> Refusal {
    Refusal { reason }
}

fn epoch_step(case: &Case, env: &Env) -> Outcome {
    let handler = case.handler.as_str();
    let known = [
        "justification_and_finalization",
        "inactivity_updates",
        "rewards_and_penalties",
        "registry_updates",
        "slashings",
        "eth1_data_reset",
        "pending_deposits",
        "pending_deposits_churn",
        "pending_consolidations",
        "effective_balance_updates",
        "slashings_reset",
        "randao_mixes_reset",
        "historical_summaries_update",
        "participation_flag_updates",
        "sync_committee_updates",
        "proposer_lookahead",
        "builder_pending_payments",
        "ptc_window",
    ];
    if !known.contains(&handler) {
        return Outcome::Failed("unknown handler".into());
    }
    let mut run = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| match handler {
        "justification_and_finalization" => epoch::justification_and_finalization(ctx, state),
        "inactivity_updates" => epoch::validator_pass(ctx, state, epoch::STEP_INACTIVITY),
        "rewards_and_penalties" => epoch::validator_pass(ctx, state, epoch::STEP_REWARDS),
        "registry_updates" => epoch::validator_pass(ctx, state, epoch::STEP_REGISTRY),
        "slashings" => epoch::validator_pass(ctx, state, epoch::STEP_SLASHINGS),
        "eth1_data_reset" => epoch::eth1_data_reset(ctx, state),
        "pending_deposits" | "pending_deposits_churn" => epoch::pending_deposits(ctx, state),
        "pending_consolidations" => epoch::pending_consolidations(ctx, state),
        "effective_balance_updates" => epoch::effective_balance_updates(ctx, state),
        "slashings_reset" => epoch::slashings_reset(ctx, state),
        "randao_mixes_reset" => epoch::randao_mixes_reset(ctx, state),
        "historical_summaries_update" => epoch::historical_summaries_update(ctx, state),
        "participation_flag_updates" => epoch::participation_flag_updates(state),
        "sync_committee_updates" => epoch::sync_committee_updates(ctx, state),
        "proposer_lookahead" => epoch::proposer_lookahead(ctx, state),
        "builder_pending_payments" => gloas::builder_pending_payments(ctx, state),
        "ptc_window" => gloas::ptc_window(ctx, state),
        _ => Err(refusal("unknown handler")),
    };
    if let Err(fault) = stepped(case, env, "pre", "post", &mut run) {
        return Outcome::Failed(fault);
    }
    if case.has("pre_epoch.ssz_snappy") {
        let mut whole = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| epoch::process_epoch(ctx, state);
        if let Err(fault) = stepped(case, env, "pre_epoch", "post_epoch", &mut whole) {
            return Outcome::Failed(format!("whole epoch: {fault}"));
        }
    }
    Outcome::Passed
}

fn input(case: &Case, env: &Env, name: &str, form: usize) -> Result<Option<Vec<u8>>, String> {
    let bytes = case.ssz(name).ok_or_else(|| format!("no {name}"))?;
    Ok(if env.forms.schema.root(form, &bytes).is_some() { Some(bytes) } else { None })
}

fn operation(case: &Case, env: &Env) -> Outcome {
    let forms = &env.forms;
    let handler = case.handler.as_str();
    let (name, form) = match handler {
        "attestation" => ("attestation", forms.attestation),
        "attester_slashing" => ("attester_slashing", forms.attester_slashing),
        "proposer_slashing" => ("proposer_slashing", forms.proposer_slashing),
        "voluntary_exit" | "voluntary_exit_churn" => ("voluntary_exit", forms.signed_voluntary_exit),
        "bls_to_execution_change" => ("address_change", forms.signed_bls_change),
        "deposit_request" => ("deposit_request", forms.deposit_request),
        "withdrawal_request" => ("withdrawal_request", forms.withdrawal_request),
        "consolidation_request" => ("consolidation_request", forms.consolidation_request),
        "block_header" => ("block", forms.block),
        "sync_aggregate" => ("sync_aggregate", forms.sync_aggregate),
        "execution_payload" if forms.fork == Fork::Fulu => ("body", forms.body),
        "withdrawals" if forms.fork == Fork::Fulu => ("execution_payload", forms.payload),
        "withdrawals" => ("", forms.root),
        "execution_payload_bid" => match forms.signed_bid {
            Some(form) => ("execution_payload_bid", form),
            None => return Outcome::Failed("unknown handler".into()),
        },
        "parent_execution_payload" if forms.fork.is_gloas() => ("block", forms.block),
        "payload_attestation" => match forms.payload_attestation {
            Some(form) => ("payload_attestation", form),
            None => return Outcome::Failed("unknown handler".into()),
        },
        "builder_deposit_request" => match forms.builder_deposit_request {
            Some(form) => ("builder_deposit_request", form),
            None => return Outcome::Failed("unknown handler".into()),
        },
        "builder_exit_request" => match forms.builder_exit_request {
            Some(form) => ("builder_exit_request", form),
            None => return Outcome::Failed("unknown handler".into()),
        },
        _ => return Outcome::Failed("unknown handler".into()),
    };
    let given = if name.is_empty() {
        Some(Vec::new())
    } else {
        match input(case, env, name, form) {
            Ok(given) => given,
            Err(fault) => return Outcome::Failed(fault),
        }
    };
    let parent_slot = case.text("meta.yaml").and_then(|text| Yaml::parse(&text).number("parent_slot"));
    if handler == "attestation" && forms.fork.is_gloas() && parent_slot.is_none() {
        return Outcome::Failed("no parent_slot".into());
    }
    let parent_slot = parent_slot.unwrap_or(0);
    let execution_valid = match case.text("execution.yaml") {
        Some(text) => Yaml::parse(&text).get("execution_valid") != Some("false"),
        None => true,
    };
    let mut run = |ctx: &mut Context, state: &mut BeaconState, sets: &mut Signatures| {
        let Some(bytes) = given.as_ref() else { return Err(refusal("the input is not well formed")) };
        let forms = state.forms().clone();
        match handler {
            "attestation" => operations::attestation(ctx, state, bytes, parent_slot, sets),
            "attester_slashing" => operations::attester_slashing(ctx, state, bytes, sets),
            "proposer_slashing" => operations::proposer_slashing(ctx, state, bytes, sets),
            "voluntary_exit" | "voluntary_exit_churn" => operations::voluntary_exit(ctx, state, bytes, sets),
            "bls_to_execution_change" => operations::bls_to_execution_change(ctx, state, bytes, sets),
            "deposit_request" => operations::deposit_request(ctx, state, bytes),
            "withdrawal_request" => operations::withdrawal_request(ctx, state, bytes),
            "consolidation_request" => operations::consolidation_request(ctx, state, bytes),
            "block_header" => block::block_header(ctx, state, &views::parse_block(&forms, bytes)?),
            "sync_aggregate" => block::sync_aggregate(ctx, state, bytes, sets),
            "execution_payload" => block::execution_payload(ctx, state, &views::parse_body(&forms, bytes)?, execution_valid),
            "withdrawals" if forms.fork.is_gloas() => gloas::withdrawals(ctx, state),
            "withdrawals" => {
                let parts = views::parts(&forms.schema, forms.payload, bytes)?;
                block::withdrawals(ctx, state, parts[views::PAYLOAD_WITHDRAWALS])
            }
            "execution_payload_bid" => gloas::execution_payload_bid(ctx, state, bytes, sets),
            "parent_execution_payload" => gloas::parent_execution_payload(ctx, state, &views::parse_block(&forms, bytes)?.body, sets),
            "payload_attestation" => gloas::payload_attestation(ctx, state, bytes, sets),
            "builder_deposit_request" => gloas::builder_deposit_request(ctx, state, bytes),
            "builder_exit_request" => gloas::builder_exit_request(ctx, state, bytes),
            _ => Err(refusal("unknown handler")),
        }
    };
    outcome(stepped(case, env, "pre", "post", &mut run))
}

fn slots(case: &Case, env: &Env) -> Verdict {
    let count: u64 = case.text("slots.yaml").and_then(|text| text.lines().next().and_then(|line| line.trim().parse().ok())).ok_or("no slots")?;
    let mut run = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| {
        let target = statetransition::access::slot(state).checked_add(count).ok_or(refusal("the slot overflows"))?;
        statetransition::process_slots(ctx, state, target)
    };
    stepped(case, env, "pre", "post", &mut run)
}

fn blocks(case: &Case, env: &Env) -> Verdict {
    let meta = Yaml::parse(&case.text("meta.yaml").ok_or("no meta")?);
    let count = meta.number("blocks_count").ok_or("no blocks_count")?;
    let mut given: Vec<Vec<u8>> = Vec::new();
    for at in 0..count {
        given.push(case.ssz(&format!("blocks_{at}")).ok_or("a block is missing")?);
    }
    let mut run = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| {
        let checks = Checks { signatures: true, state_root: true, execution_valid: true };
        for block in &given {
            statetransition::state_transition(ctx, state, block, &checks)?;
        }
        Ok(())
    };
    stepped(case, env, "pre", "post", &mut run)?;
    let mut apart = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| {
        let checks = Checks { signatures: true, state_root: true, execution_valid: true };
        for block in &given {
            let slot = statetransition::slots::slot_of(state, block).ok_or(refusal("the signed block is not well formed"))?;
            if slot > statetransition::access::slot(state) {
                statetransition::process_slots(ctx, state, slot)?;
                epoch::unrealized_checkpoints(ctx, state)?;
            }
            statetransition::block_transition(ctx, state, block, &checks)?;
        }
        Ok(())
    };
    stepped(case, env, "pre", "post", &mut apart).map_err(|fault| format!("slots and block apart: {fault}"))?;
    let mut read_first = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| {
        let checks = Checks { signatures: true, state_root: true, execution_valid: true };
        ctx.collect_votes(true);
        for (at, block) in given.iter().enumerate() {
            let forms = state.forms().clone();
            let (parsed, signature) = views::parse_signed(&forms, block)?;
            if at % 2 == 1 && parsed.slot > statetransition::access::slot(state) {
                statetransition::process_slots(ctx, state, parsed.slot)?;
            }
            statetransition::parsed_transition(ctx, state, &parsed, &signature, &checks)?;
            let votes = ctx.take_votes();
            votes_fit(state, &parsed, &votes).map_err(refusal)?;
        }
        Ok(())
    };
    stepped(case, env, "pre", "post", &mut read_first).map_err(|fault| format!("read first, with votes: {fault}"))?;
    if case.has("post.ssz_snappy") {
        bent_blocks(case, env, &given).map_err(|fault| format!("bent blocks: {fault}"))?;
    }
    Ok(())
}

pub static BENT_REFUSED: AtomicUsize = AtomicUsize::new(0);
pub static BENT_APPLIED: AtomicUsize = AtomicUsize::new(0);
const BENT_A_BLOCK: usize = 16;
const SLOTS_AHEAD_AT_MOST: u64 = 64;

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 { 0 } else { (self.next() % bound as u64) as usize }
    }
}

fn bent(block: &[u8], dice: &mut Dice) -> Vec<u8> {
    let mut out = block.to_vec();
    if out.is_empty() {
        return out;
    }
    let at = dice.below(out.len());
    match dice.below(7) {
        0 => out[at] ^= 1 << dice.below(8),
        1 => out[at] = if dice.below(2) == 0 { 0 } else { 0xff },
        2 => {
            for byte in out[at..].iter_mut().take(4) {
                *byte = dice.next() as u8;
            }
        }
        3 => {
            for byte in out[at..].iter_mut().take(8) {
                *byte = 0xff;
            }
        }
        4 => out.truncate(at),
        5 => {
            for _ in 0..dice.below(64) + 1 {
                out.push(dice.next() as u8);
            }
        }
        _ => {
            if at + 4 <= out.len() {
                let word = u32::from_le_bytes([out[at], out[at + 1], out[at + 2], out[at + 3]]).wrapping_add(dice.below(9) as u32).wrapping_sub(4);
                out[at..at + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
    }
    out
}

fn bent_blocks(case: &Case, env: &Env, given: &[Vec<u8>]) -> Verdict {
    let mut ctx = context(case, env)?;
    ctx.verify = false;
    let pre = case.ssz("pre").ok_or("no pre state")?;
    let mut state = load_state(&env.forms, &pre)?;
    ctx.refresh(&state);
    let mut seed: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in case.label().bytes() {
        seed = (seed ^ byte as u64).wrapping_mul(0x0100_0000_01b3);
    }
    let mut dice = Dice(seed | 1);
    let loose = Checks { signatures: false, state_root: false, execution_valid: true };
    let strict = Checks { signatures: false, state_root: true, execution_valid: true };
    for block in given {
        let before = state.root();
        for _ in 0..BENT_A_BLOCK {
            let copy = bent(block, &mut dice);
            if statetransition::slots::slot_of(&state, &copy).is_some_and(|slot| slot > statetransition::access::slot(&state).saturating_add(SLOTS_AHEAD_AT_MOST)) {
                continue;
            }
            let mark = state.mark();
            match statetransition::state_transition(&mut ctx, &mut state, &copy, &loose) {
                Ok(()) => {
                    BENT_APPLIED.fetch_add(1, Ordering::Relaxed);
                    if !state.undo_to(mark) {
                        return Err("a bent block that was applied cannot be undone".into());
                    }
                    ctx.refresh(&state);
                }
                Err(_) => {
                    BENT_REFUSED.fetch_add(1, Ordering::Relaxed);
                    if state.mark() != mark {
                        return Err("a refused block left entries in the journal".into());
                    }
                }
            }
            if state.root() != before {
                return Err("a bent block changed the state".into());
            }
        }
        statetransition::state_transition(&mut ctx, &mut state, block, &strict).map_err(|fault| format!("the right block is refused after its bent copies: {}", fault.reason))?;
    }
    Ok(())
}

fn ones(bits: &[u8], count: usize) -> usize {
    (0..count).filter(|at| views::bit(bits, *at)).count()
}

fn votes_fit(state: &BeaconState, block: &views::Block, votes: &Votes) -> Result<(), &'static str> {
    let forms = state.forms().clone();
    let schema = &forms.schema;
    let body = &block.body;
    let kinds = views::fields_of(schema, forms.body);
    let wrong = |_: Refusal| "the block does not read a second time";
    let given = views::items(schema, kinds[views::BODY_ATTESTATIONS], body.parts[views::BODY_ATTESTATIONS].of(body.bytes)).map_err(wrong)?;
    if given.len() != votes.attestations.len() {
        return Err("the votes are not as many as the attestations");
    }
    for (item, vote) in given.iter().zip(votes.attestations.iter()) {
        let parts = views::parts(schema, forms.attestation, item).map_err(wrong)?;
        if parts[1] != vote.data.as_slice() {
            return Err("a vote has other data than its attestation");
        }
        if ones(parts[0], views::bitlist_len(parts[0])) != vote.attesters.len() {
            return Err("a vote has not as many attesters as its attestation has bits");
        }
        let mut sorted = vote.attesters.clone();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] >= pair[1]) || sorted.iter().any(|index| *index as usize >= state.validator_count()) {
            return Err("the attesters of a vote are not validators, each named once");
        }
    }
    let slashings = views::items(schema, kinds[views::BODY_ATTESTER_SLASHINGS], body.parts[views::BODY_ATTESTER_SLASHINGS].of(body.bytes)).map_err(wrong)?;
    if slashings.is_empty() != votes.equivocators.is_empty() {
        return Err("the equivocators do not fit the attester slashings");
    }
    let proposers = views::items(schema, kinds[views::BODY_PROPOSER_SLASHINGS], body.parts[views::BODY_PROPOSER_SLASHINGS].of(body.bytes)).map_err(wrong)?;
    if (slashings.is_empty() && proposers.is_empty()) != votes.slashed.is_empty() || votes.slashed.len() < proposers.len() {
        return Err("the slashed validators do not fit the slashings of the block");
    }
    if votes.slashed.iter().any(|index| state.slashed().get(*index as usize).copied().unwrap_or(0) == 0) {
        return Err("a validator is named as slashed and is not");
    }
    let mut payload: Vec<&[u8]> = Vec::new();
    if forms.fork.is_gloas() {
        let at = views::GLOAS_BODY_PAYLOAD_ATTESTATIONS;
        payload = views::items(schema, kinds[at], body.parts[at].of(body.bytes)).map_err(wrong)?;
    }
    if payload.len() != votes.payload_attestations.len() {
        return Err("the payload votes are not as many as the payload attestations");
    }
    let size = forms.preset.ptc_size as usize;
    for (item, vote) in payload.iter().zip(votes.payload_attestations.iter()) {
        let bits = size.div_ceil(8);
        if item[bits..bits + 42] != vote.data || ones(item, size) != vote.positions.len() || vote.positions.len() != vote.attesters.len() {
            return Err("a payload vote does not fit its payload attestation");
        }
        if vote.positions.iter().any(|at| !views::bit(item, *at as usize)) {
            return Err("a payload vote names a position whose bit is not set");
        }
    }
    Ok(())
}

fn fork_upgrade(case: &Case, env: &Env) -> Verdict {
    let earlier = env.earlier.as_ref().ok_or("no earlier fork")?;
    let mut run = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| gloas::upgrade(ctx, state);
    stepped_from(case, env, earlier, context(case, env)?, "pre", "post", &mut run)
}

fn fork_transition(case: &Case, env: &Env) -> Verdict {
    let earlier = env.earlier.as_ref().ok_or("no earlier fork")?;
    let meta = Yaml::parse(&case.text("meta.yaml").ok_or("no meta")?);
    if meta.get("post_fork") != Some(env.forms.fork.name()) {
        return Err("the case is of another fork".into());
    }
    let count = meta.number("blocks_count").ok_or("no blocks_count")?;
    let mut ctx = context(case, env)?;
    ctx.config.gloas_fork_epoch = meta.number("fork_epoch").ok_or("no fork_epoch")?;
    let mut given: Vec<Vec<u8>> = Vec::new();
    for at in 0..count {
        given.push(case.ssz(&format!("blocks_{at}")).ok_or("a block is missing")?);
    }
    let last_earlier = meta.number("fork_block");
    let mut run = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| {
        let checks = Checks { signatures: true, state_root: true, execution_valid: true };
        for (at, block) in given.iter().enumerate() {
            statetransition::state_transition(ctx, state, block, &checks)?;
            let before = last_earlier.is_some_and(|last| at as u64 <= last);
            if before == state.fork().is_gloas() {
                return Err(refusal("a block was applied in the wrong fork"));
            }
        }
        Ok(())
    };
    stepped_from(case, env, earlier, ctx, "pre", "post", &mut run)
}

fn deltas_bytes(deltas: &epoch::Deltas) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 16 * deltas.rewards.len());
    out.extend_from_slice(&8u32.to_le_bytes());
    out.extend_from_slice(&((8 + 8 * deltas.rewards.len()) as u32).to_le_bytes());
    for value in deltas.rewards.iter().chain(deltas.penalties.iter()) {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

fn rewards(case: &Case, env: &Env) -> Verdict {
    let pre = case.ssz("pre").ok_or("no pre state")?;
    let mut state = load_state(&env.forms, &pre)?;
    let mut ctx = context(case, env)?;
    rewards_on(case, &mut ctx, &state)?;
    state.set_threads(3);
    rewards_on(case, &mut ctx, &state).map_err(|fault| format!("on 3 threads: {fault}"))
}

fn rewards_on(case: &Case, ctx: &mut Context, state: &BeaconState) -> Verdict {
    for (flag, name) in ["source_deltas", "target_deltas", "head_deltas"].iter().enumerate() {
        let expected = case.ssz(name).ok_or("deltas are missing")?;
        let ours = epoch::flag_deltas(ctx, state, flag as u8).map_err(|fault| format!("{name} refused: {}", fault.reason))?;
        if deltas_bytes(&ours) != expected {
            return Err(format!("{name} differ"));
        }
    }
    let expected = case.ssz("inactivity_penalty_deltas").ok_or("deltas are missing")?;
    let ours = epoch::inactivity_deltas(ctx, state).map_err(|fault| format!("inactivity refused: {}", fault.reason))?;
    if deltas_bytes(&ours) != expected {
        return Err("inactivity_penalty_deltas differ".into());
    }
    Ok(())
}

pub static ENVELOPES_ACCEPTED: AtomicUsize = AtomicUsize::new(0);
pub static ENVELOPES_REFUSED: AtomicUsize = AtomicUsize::new(0);

fn flow_steps(text: &str) -> Vec<Vec<(String, String)>> {
    let mut steps: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("- ") {
            steps.push(rest.to_string());
        } else if let Some(last) = steps.last_mut() {
            last.push(' ');
            last.push_str(line);
        }
    }
    let mut out = Vec::new();
    for step in steps {
        let step = step.trim();
        let mut pairs: Vec<(String, String)> = Vec::new();
        if let Some(inner) = step.strip_prefix('{').and_then(|rest| rest.trim_end().strip_suffix('}')) {
            for pair in inner.split(',') {
                if let Some((key, value)) = pair.split_once(':') {
                    pairs.push((key.trim().to_string(), value.trim().trim_matches('\'').to_string()));
                }
            }
        }
        out.push(pairs);
    }
    out
}

fn envelopes(case: &Case, env: &Env) -> Verdict {
    let forms = &env.forms;
    let mut ctx = context(case, env)?;
    let anchor = case.ssz("anchor_state").ok_or("no anchor state")?;
    let anchor_block = case.ssz("anchor_block").ok_or("no anchor block")?;
    let first = views::parse_block(forms, &anchor_block).map_err(|fault| format!("anchor block: {}", fault.reason))?;
    let mut states: Vec<([u8; 32], Vec<u8>)> = vec![(first.root, anchor)];
    let checks = Checks { signatures: true, state_root: true, execution_valid: true };
    for step in flow_steps(&case.text("steps.yaml").ok_or("no steps")?) {
        let get = |key: &str| step.iter().find(|pair| pair.0 == key).map(|pair| pair.1.clone());
        let valid = get("valid").is_none_or(|value| value == "true");
        if let Some(name) = get("block") {
            let signed = case.ssz(&name).ok_or("a block is missing")?;
            let Ok((block, _)) = views::parse_signed(forms, &signed) else {
                if valid {
                    return Err(format!("{name} does not read"));
                }
                continue;
            };
            let Some(parent) = states.iter().find(|held| held.0 == block.parent_root) else {
                if valid {
                    return Err(format!("{name} has no known parent"));
                }
                continue;
            };
            let mut state = load_state(forms, &parent.1)?;
            match statetransition::state_transition(&mut ctx, &mut state, &signed, &checks) {
                Ok(()) => {
                    if valid {
                        states.push((block.root, state.encode()));
                    }
                }
                Err(fault) => {
                    if valid {
                        return Err(format!("{name} refused: {}", fault.reason));
                    }
                }
            }
        }
        if let Some(name) = get("execution_payload") {
            let signed = case.ssz(&name).ok_or("an envelope is missing")?;
            let judged = match views::parse_envelope(forms, &signed) {
                Err(fault) => Err(fault),
                Ok(envelope) => match states.iter().find(|held| held.0 == envelope.beacon_block_root) {
                    None => Err(refusal("the block of the envelope is unknown")),
                    Some(held) => {
                        let mut state = load_state(forms, &held.1)?;
                        let mut sets = Signatures::new(ctx.verify);
                        let before = state.encode();
                        gloas::verify_execution_payload_envelope(&ctx, &mut state, &envelope, &mut sets).and_then(|hash| {
                            if state.encode() != before {
                                Err(refusal("the check of an envelope changed the state"))
                            } else if hash != envelope.block_hash {
                                Err(refusal("the check of an envelope names another block hash"))
                            } else if signatures::verify(&mut ctx, &mut state, &sets) {
                                Ok(())
                            } else {
                                Err(refusal("the signature of the envelope does not hold"))
                            }
                        })
                    }
                },
            };
            match (judged, valid) {
                (Ok(()), true) => ENVELOPES_ACCEPTED.fetch_add(1, Ordering::Relaxed),
                (Err(_), false) => ENVELOPES_REFUSED.fetch_add(1, Ordering::Relaxed),
                (Ok(()), false) => return Err(format!("{name} accepted, but it must be refused")),
                (Err(fault), true) => return Err(format!("{name} refused: {}", fault.reason)),
            };
        }
    }
    Ok(())
}

pub fn run_case(case: &Case, env: &Env) -> Outcome {
    let fork = env.forms.fork;
    let runner = case.runner.as_str();
    if runner == "fork_choice" && fork.is_gloas() {
        if let Err(fault) = envelopes(case, env) {
            return Outcome::Failed(format!("envelopes: {fault}"));
        }
    }
    if LATER_RUNNERS.contains(&runner) {
        return Outcome::NotCovered("a later step");
    }
    match runner {
        "fork_choice" | "fast_confirmation" => crate::fork_choice::run(case, env),
        "ssz_static" => outcome(ssz_static(case, env)),
        "networking" => crate::gossip::run(case, env),
        "merkle_proof" => outcome(single_proof(case, env)),
        "light_client" => {
            if LATER_LIGHT.contains(&case.handler.as_str()) {
                Outcome::NotCovered("a later step")
            } else if case.handler == "single_merkle_proof" {
                outcome(single_proof(case, env))
            } else {
                Outcome::Failed("unknown handler".into())
            }
        }
        "fork" | "transition" if fork == Fork::Fulu => Outcome::NotCovered("begins in Electra"),
        "fork" if case.handler == "fork" => outcome(fork_upgrade(case, env)),
        "transition" if case.handler == "core" => outcome(fork_transition(case, env)),
        "epoch_processing" => epoch_step(case, env),
        "operations" => operation(case, env),
        "rewards" => outcome(rewards(case, env)),
        "sanity" if case.handler == "slots" => outcome(slots(case, env)),
        "sanity" if case.handler == "blocks" => outcome(blocks(case, env)),
        "random" if case.handler == "random" => outcome(blocks(case, env)),
        "finality" if case.handler == "finality" => outcome(blocks(case, env)),
        _ => Outcome::Failed("unknown runner".into()),
    }
}
