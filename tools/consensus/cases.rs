use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use beacon::config::{BlobLimit, Network};
use beacon::schema::TypeId;
use beaconstate::bytes::u64_at;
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
use crate::yaml::{hex, Node};

pub enum Outcome {
    Passed,
    Failed(String),
    NotCovered(&'static str),
}

pub type Verdict = Result<(), String>;

pub struct Env {
    pub forms: Arc<Forms>,
    pub names: Vec<(&'static str, TypeId)>,
    pub config: Config,
    pub earlier: Option<Arc<Forms>>,
}

const BLOBS_OF_ELECTRA: u64 = 9;

pub fn config_of(given: &Node, env: &Env) -> Result<Config, String> {
    let mut config = env.config.clone();
    config.blob_schedule = vec![BlobLimit { epoch: 0, blobs: BLOBS_OF_ELECTRA }];
    for (key, value) in given.pairs() {
        if let Some(text) = value.text() {
            config.set(key, text);
        }
    }
    if let Some(limits) = given.get("BLOB_SCHEDULE").list() {
        for entry in limits {
            let epoch = entry.get("EPOCH").number().ok_or("blob epoch")?;
            config.blob_schedule.push(BlobLimit { epoch, blobs: entry.get("MAX_BLOBS_PER_BLOCK").number().ok_or("blob limit")? });
        }
    }
    Ok(config)
}

pub fn network_of(config: &Config, genesis_validators_root: [u8; 32]) -> Network {
    Network {
        preset: config.preset,
        genesis_time: 0,
        slot_ms: config.slot_duration_ms,
        genesis_validators_root,
        forks: config.forks,
        blob_schedule: config.blob_schedule.clone(),
        attester_slashings_disabled_epoch: u64::MAX,
    }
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
    let id = env.names.iter().find(|(name, _)| *name == case.handler).ok_or("unknown type")?.1;
    let bytes = case.ssz("serialized").ok_or("no serialized")?;
    let schema = &env.forms.types.schema;
    if case.suite == "ssz_limit" {
        match case.yaml("meta.yaml")?.get("valid").flag() {
            Some(false) => {
                if schema.root(id, &bytes).is_some() {
                    return Err("over the limit but accepted".into());
                }
                if case.handler == "BeaconState" && BeaconState::decode(&env.forms, &bytes, 1).is_some() {
                    return Err("over the limit but the state decoded".into());
                }
                return Ok(());
            }
            Some(true) => {}
            None => return Err("meta without valid".into()),
        }
    }
    let expected = case.yaml("roots.yaml")?.get("root").root().ok_or("no root")?;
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
    let proof = case.yaml("proof.yaml")?;
    let leaf = proof.get("leaf").root().ok_or("no leaf")?;
    let index = proof.get("leaf_index").number().ok_or("no index")?;
    let branch: Vec<[u8; 32]> = proof.get("branch").list().ok_or("no branch")?.iter().map(Node::root).collect::<Option<_>>().ok_or("branch")?;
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
        let schema = &env.forms.types.schema;
        let mut own_branch = Vec::new();
        let own_leaf = schema.prove(env.forms.types.blocks.body, &bytes, &path, &mut own_branch).ok_or("no proof of ours")?;
        (own_leaf, own_branch, schema.proof_index(env.forms.types.blocks.body, &path), schema.root(env.forms.types.blocks.body, &bytes).ok_or("body")?)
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
    let (Some(left), Some(right)) = (forms.types.schema.fields(forms.state, ours), forms.types.schema.fields(forms.state, theirs)) else {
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

pub fn context(case: &Case, env: &Env) -> Result<Context, String> {
    let mut ctx = Context::new(&config_of(&case.yaml("config.yaml")?, env)?);
    ctx.set_seed(crate::fresh_seed());
    if env.forms.fork.is_gloas() {
        ctx.later = Some(env.forms.clone());
    }
    ctx.verify = case.yaml("meta.yaml")?.get("bls_setting").number() != Some(2);
    Ok(ctx)
}

fn compare(env: &Env, state: &mut BeaconState, expected: &[u8]) -> Verdict {
    let ours = state.encode();
    if ours != expected {
        return Err(difference(&env.forms, &ours, expected));
    }
    let root = env.forms.types.schema.root(env.forms.state, expected).ok_or("the expected state does not decode")?;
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

fn now(ctx: &Context, state: &BeaconState) -> u64 {
    statetransition::access::current_epoch(ctx.preset(), state)
}

fn epoch_step(case: &Case, env: &Env) -> Verdict {
    let handler = case.handler.as_str();
    let mut unknown = false;
    let mut run = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| match handler {
        "justification_and_finalization" => epoch::justification_and_finalization(ctx, state),
        "inactivity_updates" => epoch::validator_pass(ctx, state, epoch::STEP_INACTIVITY & epoch::steps_of(now(ctx, state))),
        "rewards_and_penalties" => epoch::validator_pass(ctx, state, epoch::STEP_REWARDS & epoch::steps_of(now(ctx, state))),
        "registry_updates" => epoch::validator_pass(ctx, state, epoch::STEP_REGISTRY),
        "slashings" => epoch::validator_pass(ctx, state, epoch::STEP_SLASHINGS),
        "eth1_data_reset" => epoch::eth1_data_reset(ctx, state),
        "pending_deposits" | "pending_deposits_churn" => epoch::pending_deposits(ctx, state),
        "pending_consolidations" => epoch::pending_consolidations(ctx, state),
        "effective_balance_updates" => epoch::settle_effective_balances(ctx, state).map(|_| ()),
        "slashings_reset" => epoch::slashings_reset(ctx, state),
        "randao_mixes_reset" => epoch::randao_mixes_reset(ctx, state),
        "historical_summaries_update" => epoch::historical_summaries_update(ctx, state),
        "participation_flag_updates" => epoch::participation_flag_updates(state),
        "sync_committee_updates" => epoch::sync_committee_updates(ctx, state),
        "proposer_lookahead" => epoch::proposer_lookahead(ctx, state),
        "builder_pending_payments" => gloas::builder_pending_payments(ctx, state),
        "ptc_window" => gloas::ptc_window(ctx, state),
        _ => {
            unknown = true;
            Ok(())
        }
    };
    stepped(case, env, "pre", "post", &mut run)?;
    if unknown {
        return Err("unknown handler".into());
    }
    if case.has("pre_epoch.ssz_snappy") {
        let mut whole = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| epoch::process_epoch(ctx, state);
        stepped(case, env, "pre_epoch", "post_epoch", &mut whole).map_err(|fault| format!("whole epoch: {fault}"))?;
    }
    Ok(())
}

fn input(case: &Case, env: &Env, name: &str, form: usize) -> Result<Option<Vec<u8>>, String> {
    let bytes = case.ssz(name).ok_or_else(|| format!("no {name}"))?;
    Ok(if env.forms.types.schema.root(form, &bytes).is_some() { Some(bytes) } else { None })
}

fn operation(case: &Case, env: &Env) -> Verdict {
    let forms = &env.forms;
    let handler = case.handler.as_str();
    let bids = forms.types.bids.ok_or("unknown handler");
    let (name, form) = match handler {
        "attestation" => ("attestation", forms.types.blocks.attestation),
        "attester_slashing" => ("attester_slashing", forms.types.blocks.attester_slashing),
        "proposer_slashing" => ("proposer_slashing", forms.types.blocks.proposer_slashing),
        "voluntary_exit" | "voluntary_exit_churn" => ("voluntary_exit", forms.types.blocks.signed_voluntary_exit),
        "bls_to_execution_change" => ("address_change", forms.types.blocks.signed_bls_change),
        "deposit_request" => ("deposit_request", forms.types.deposit_request),
        "withdrawal_request" => ("withdrawal_request", forms.types.withdrawal_request),
        "consolidation_request" => ("consolidation_request", forms.types.consolidation_request),
        "block_header" => ("block", forms.types.blocks.block),
        "sync_aggregate" => ("sync_aggregate", forms.types.aggregate),
        "execution_payload" if forms.fork == Fork::Fulu => ("body", forms.types.blocks.body),
        "withdrawals" if forms.fork == Fork::Fulu => ("execution_payload", forms.types.payload),
        "withdrawals" => ("", forms.types.hash),
        "execution_payload_bid" => ("execution_payload_bid", bids?.signed_bid),
        "parent_execution_payload" if forms.fork.is_gloas() => ("block", forms.types.blocks.block),
        "payload_attestation" => ("payload_attestation", bids?.payload_attestation),
        "builder_deposit_request" => ("builder_deposit_request", bids?.builder_deposit_request),
        "builder_exit_request" => ("builder_exit_request", bids?.builder_exit_request),
        _ => return Err("unknown handler".into()),
    };
    let given = if name.is_empty() { Some(Vec::new()) } else { input(case, env, name, form)? };
    let parent_slot = case.yaml("meta.yaml")?.get("parent_slot").number();
    if handler == "attestation" && forms.fork.is_gloas() && parent_slot.is_none() {
        return Err("no parent_slot".into());
    }
    let parent_slot = parent_slot.unwrap_or(0);
    let execution_valid = case.yaml("execution.yaml")?.get("execution_valid").flag().unwrap_or(true);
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
                let parts = views::parts(&forms.types.schema, forms.types.payload, bytes)?;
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
    stepped(case, env, "pre", "post", &mut run)
}

fn slots(case: &Case, env: &Env) -> Verdict {
    let count: u64 = case.text("slots.yaml").and_then(|text| text.lines().next().and_then(|line| line.trim().parse().ok())).ok_or("no slots")?;
    let mut run = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| {
        let target = statetransition::access::slot(state).checked_add(count).ok_or(refusal("the slot overflows"))?;
        statetransition::process_slots(ctx, state, target)
    };
    stepped(case, env, "pre", "post", &mut run)
}

fn blocks_of(case: &Case) -> Result<Vec<Vec<u8>>, String> {
    let count = case.yaml("meta.yaml")?.get("blocks_count").number().ok_or("no blocks_count")?;
    (0..count).map(|at| case.ssz(&format!("blocks_{at}")).ok_or("a block is missing".to_string())).collect()
}

fn leaves_no_votes(ctx: &mut Context, outcome: Result<(), Refusal>) -> Result<(), Refusal> {
    if outcome.is_err() {
        let left = ctx.take_votes();
        let gone = left.attestations.is_empty() && left.payload_attestations.is_empty() && left.equivocators.is_empty() && left.slashed.is_empty();
        assert!(gone, "votes of a refused block are still in the context");
    }
    outcome
}

fn blocks(case: &Case, env: &Env) -> Verdict {
    let given = blocks_of(case)?;
    let mut run = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| {
        let checks = Checks { signatures: true, state_root: true, execution_valid: true };
        for block in &given {
            let outcome = statetransition::state_transition(ctx, state, block, &checks);
            leaves_no_votes(ctx, outcome)?;
        }
        Ok(())
    };
    stepped(case, env, "pre", "post", &mut run)?;
    let mut read_first = |ctx: &mut Context, state: &mut BeaconState, _sets: &mut Signatures| {
        let checks = Checks { signatures: true, state_root: true, execution_valid: true };
        for (at, block) in given.iter().enumerate() {
            let forms = state.forms().clone();
            let (parsed, signature) = views::parse_signed(&forms, block)?;
            if at % 2 == 1 && parsed.slot > statetransition::access::slot(state) {
                statetransition::process_slots(ctx, state, parsed.slot)?;
                epoch::unrealized_checkpoints(ctx, state)?;
            }
            let outcome = statetransition::parsed_transition(ctx, state, &parsed, &signature, &checks);
            leaves_no_votes(ctx, outcome)?;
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
    let schema = &forms.types.schema;
    let body = &block.body;
    let kinds = views::fields_of(schema, forms.types.blocks.body);
    let wrong = |_: Refusal| "the block does not read a second time";
    let given = views::items(schema, kinds[views::BODY_ATTESTATIONS], body.parts[views::BODY_ATTESTATIONS].of(body.bytes)).map_err(wrong)?;
    if given.len() != votes.attestations.len() {
        return Err("the votes are not as many as the attestations");
    }
    for (item, vote) in given.iter().zip(votes.attestations.iter()) {
        let parts = views::parts(schema, forms.types.blocks.attestation, item).map_err(wrong)?;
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
    let size = forms.types.preset.ptc_size as usize;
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
    let meta = case.yaml("meta.yaml")?;
    if meta.get("post_fork").text() != Some(env.forms.fork.name()) {
        return Err("the case is of another fork".into());
    }
    let mut ctx = context(case, env)?;
    ctx.config.forks.gloas.epoch = meta.get("fork_epoch").number().ok_or("no fork_epoch")?;
    let given = blocks_of(case)?;
    let last_earlier = meta.get("fork_block").number();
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

fn rewards(case: &Case, env: &Env) -> Verdict {
    let mut state = load_state(&env.forms, &case.ssz("pre").ok_or("no pre state")?)?;
    let mut ctx = context(case, env)?;
    let mut expected = state.numbers(place::numbers::BALANCES).to_vec();
    for name in ["source_deltas", "target_deltas", "head_deltas", "inactivity_penalty_deltas"] {
        let bytes = case.ssz(name).ok_or("deltas are missing")?;
        let (rewards, penalties) = bytes.get(8..).ok_or("short deltas")?.split_at(8 * expected.len());
        for (balance, (reward, penalty)) in expected.iter_mut().zip(rewards.chunks_exact(8).zip(penalties.chunks_exact(8))) {
            *balance = (*balance + u64_at(reward, 0)).saturating_sub(u64_at(penalty, 0));
        }
    }
    let mark = state.mark();
    for threads in [1usize, 3] {
        state.set_threads(threads);
        epoch::validator_pass(&mut ctx, &mut state, epoch::STEP_REWARDS).map_err(|fault| format!("refused: {}", fault.reason))?;
        if state.numbers(place::numbers::BALANCES) != expected.as_slice() {
            return Err(format!("the balances differ on {threads} threads"));
        }
        state.undo_to(mark);
        ctx.refresh(&state);
    }
    Ok(())
}

pub fn run_case(case: &Case, env: &Env) -> Outcome {
    let fork = env.forms.fork;
    let runner = case.runner.as_str();
    match runner {
        "fork_choice" => crate::fork_choice::run(case, env),
        "fast_confirmation" => Outcome::NotCovered("the safe block is the justified one"),
        "ssz_static" => outcome(ssz_static(case, env)),
        "networking" => crate::gossip::run(case, env),
        "merkle_proof" => outcome(single_proof(case, env)),
        "sync" => Outcome::NotCovered("a later step"),
        "light_client" if case.handler == "single_merkle_proof" => outcome(single_proof(case, env)),
        "light_client" if case.handler == "sync" => outcome(crate::light::sync(case, env)),
        "light_client" if case.handler == "data_collection" => outcome(crate::light::collection(case, env)),
        "light_client" if case.handler == "update_ranking" => Outcome::NotCovered("an update that is not final is never applied by force"),
        "fork" | "transition" if fork == Fork::Fulu => Outcome::NotCovered("begins in Electra"),
        "fork" if case.handler == "fork" => outcome(fork_upgrade(case, env)),
        "transition" if case.handler == "core" => outcome(fork_transition(case, env)),
        "epoch_processing" => outcome(epoch_step(case, env)),
        "operations" => outcome(operation(case, env)),
        "rewards" => outcome(rewards(case, env)),
        "sanity" if case.handler == "slots" => outcome(slots(case, env)),
        "sanity" if case.handler == "blocks" => outcome(blocks(case, env)),
        "random" if case.handler == "random" => outcome(blocks(case, env)),
        "finality" if case.handler == "finality" => outcome(blocks(case, env)),
        _ => Outcome::Failed("unknown runner".into()),
    }
}
