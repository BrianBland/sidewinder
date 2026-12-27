use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use beaconstate::place::{records, scalar};
use beaconstate::validators::{ACTIVATION, EXIT, WITHDRAWABLE};
use beaconstate::{BeaconState, Config, Forms, Preset};
use gossiprules::asked;
use gossiprules::batch;
use gossiprules::chain::{BuilderFacts, Payload, PlainBlock, PlainChain, Status, ValidatorFacts};
use gossiprules::claim::{settle, Look};
use gossiprules::epochs::{self, Epochs, Known, Wanted};
use gossiprules::verdict::{Awaited, Verdict};
use gossiprules::{attestation, bid, block, column, envelope, gloas, operations, partial, preferences, ptc, rooted, sync, wire};
use gossiprules::{Chain, Live, Rules, Seen, View};
use kzg::Cells;
use statetransition::{access, registry, views, Checks, Context};

use crate::cases::{config_of, Env, Outcome};
use crate::source::Case;
use crate::tree::{self, Node};
use crate::yaml::{hex, root32};

static KERNEL: OnceLock<Cells> = OnceLock::new();

struct LiveState<'a> {
    state: &'a BeaconState,
    preset: Preset,
    finalized_epoch: u64,
}

fn number_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

impl Live for LiveState<'_> {
    fn epoch(&self) -> u64 {
        access::current_epoch(&self.preset, self.state)
    }

    fn validator_count(&self) -> u64 {
        self.state.validator_count() as u64
    }

    fn validator(&self, index: u64) -> Option<ValidatorFacts> {
        if index >= self.state.validator_count() as u64 {
            return None;
        }
        let held = self.state.validator(index as usize);
        Some(ValidatorFacts {
            key: held.pubkey,
            credentials: held.credentials,
            slashed: held.slashed,
            activation_epoch: held.epochs[ACTIVATION],
            exit_epoch: held.epochs[EXIT],
            withdrawable_epoch: held.epochs[WITHDRAWABLE],
        })
    }

    fn pending_balance_to_withdraw(&self, index: u64) -> u64 {
        registry::pending_balance_to_withdraw(self.state, index as usize).unwrap_or(u64::MAX)
    }

    fn finalized_epoch(&self) -> u64 {
        self.finalized_epoch
    }

    fn builder_count(&self) -> u64 {
        self.state.record_count(records::BUILDERS) as u64
    }

    fn builder(&self, index: u64) -> Option<BuilderFacts> {
        if index >= self.builder_count() {
            return None;
        }
        let held = self.state.record(records::BUILDERS, index as usize);
        Some(BuilderFacts {
            key: held[0..48].try_into().ok()?,
            version: held[48],
            address: held[49..69].try_into().ok()?,
            balance: number_at(held, 69),
            deposit_epoch: number_at(held, 77),
            withdrawable_epoch: number_at(held, 85),
        })
    }

    fn builder_pending(&self, index: u64) -> u64 {
        let mut sum = 0u64;
        for owed in self.state.record_bytes(records::BUILDER_PENDING_WITHDRAWALS).chunks_exact(36) {
            if number_at(owed, 28) == index {
                sum = sum.saturating_add(number_at(owed, 20));
            }
        }
        for payment in self.state.record_bytes(records::BUILDER_PENDING_PAYMENTS).chunks_exact(52) {
            if number_at(payment, 36) == index {
                sum = sum.saturating_add(number_at(payment, 28));
            }
        }
        sum
    }
}

struct States {
    packed: BTreeMap<[u8; 32], Vec<u8>>,
}

impl States {
    fn put(&mut self, root: [u8; 32], encoded: &[u8]) {
        let mut packed = Vec::new();
        snappy::compress(encoded, &mut packed).expect("a state compresses");
        self.packed.insert(root, packed);
    }

    fn get(&self, forms: &Arc<Forms>, root: &[u8; 32]) -> Option<BeaconState> {
        let mut plain = Vec::new();
        snappy::decompress(self.packed.get(root)?, 1 << 30, &mut plain).ok()?;
        BeaconState::decode(forms, &plain, 1)
    }
}

struct World {
    config: Config,
    forms: Arc<Forms>,
    rules: Rules,
    chain: PlainChain,
    states: States,
    seen: Seen,
    known: Known,
    head_state: BeaconState,
    supplied: Vec<(bool, u64, [u8; 32])>,
    finality_given: bool,
    factors: batch::Factors,
    partial: Option<(Vec<u8>, u64)>,
}

fn context(config: &Config, forms: &Arc<Forms>) -> Context {
    let mut ctx = Context::new(config);
    if forms.fork.is_gloas() {
        ctx.later = Some(forms.clone());
    }
    ctx
}

fn named_root(name: &str) -> Result<[u8; 32], String> {
    let (_, text) = name.rsplit_once('_').ok_or("a file name without a root")?;
    root32(text).ok_or_else(|| "a file name without a root".to_string())
}

fn head_of(chain: &PlainChain, anchor: &[u8; 32], gloas: bool) -> [u8; 32] {
    let mut at = *anchor;
    loop {
        let mut best: Option<[u8; 32]> = None;
        let here = chain.find(&at).copied();
        for held in &chain.blocks {
            if held.parent != at || held.root == at || held.status != Status::Imported {
                continue;
            }
            if gloas {
                let full = here.is_some_and(|here| here.payload_seen);
                let builds_on_payload = match (here.and_then(|here| here.bid), held.bid) {
                    (Some(parent), Some(child)) => child.parent_block_hash == parent.block_hash,
                    _ => false,
                };
                if full != builds_on_payload {
                    continue;
                }
            }
            if best.is_none_or(|other| held.root > other) {
                best = Some(held.root);
            }
        }
        match best {
            Some(next) => at = next,
            None => return at,
        }
    }
}

fn decisions(rules: &Rules, chain: &PlainChain, root: &[u8; 32], epoch: u64) -> [[u8; 32]; 3] {
    let clock = &rules.clock;
    [
        chain.decision(root, clock.decision_slot(epoch.saturating_sub(1))),
        chain.decision(root, clock.decision_slot(epoch)),
        chain.decision(root, clock.decision_slot(epoch.saturating_add(1))),
    ]
}

fn epochs_of(world_config: &Config, forms: &Arc<Forms>, rules: &Rules, chain: &PlainChain, root: &[u8; 32], state: &mut BeaconState) -> Result<Epochs, String> {
    let mut ctx = context(world_config, forms);
    let epoch = access::current_epoch(&world_config.preset, state);
    let given = decisions(rules, chain, root, epoch);
    epochs::of_state(&mut ctx, state, &given, None, &Wanted { all_keys: true, sums: true }).map_err(|fault| format!("epoch data: {}", fault.reason))
}

fn build(case: &Case, env: &Env, meta: &Node) -> Result<World, String> {
    let config = config_of(case, env)?;
    let forms = env.forms.clone();
    let anchor_bytes = case.ssz("state").ok_or("no state")?;
    let mut anchor_state = BeaconState::decode(&forms, &anchor_bytes, 1).ok_or("the state does not decode")?;
    let mut rules = Rules::new(&config, &forms, anchor_state.scalar(scalar::GENESIS_TIME));
    if let Some(text) = case.text("config.yaml") {
        if let Node::Map(pairs) = tree::parse(&text)? {
            for (key, value) in &pairs {
                if let Some(value) = value.as_text() {
                    rules.set(key, value);
                }
            }
        }
    }
    let mut chain = PlainChain::new();
    let mut states = States { packed: BTreeMap::new() };
    let listed = meta.items("blocks");
    if listed.is_empty() {
        return Err("no anchor block".into());
    }
    let mut anchor = [0u8; 32];
    let mut late: Vec<[u8; 32]> = Vec::new();
    for (at, entry) in listed.iter().enumerate() {
        let name = entry.text("block").ok_or("a block entry without a file")?;
        let bytes = case.ssz(name).ok_or("a block file is missing")?;
        let (parsed, _) = views::parse_signed(&forms, &bytes).map_err(|fault| format!("block: {}", fault.reason))?;
        if forms.schema.root(forms.signed_block, &bytes) != Some(named_root(name)?) {
            return Err(format!("block {} differs from its file name", hex(&parsed.root)));
        }
        let payload = match entry.text("payload_status") {
            None | Some("NOT_VALIDATED") => Payload::NotValidated,
            Some("VALID") => Payload::Valid,
            Some("INVALIDATED") => Payload::Invalidated,
            Some(other) => return Err(format!("unknown payload status {other}")),
        };
        for key in entry.keys() {
            if !["block", "failed", "pending", "payload_status", "payload", "late"].contains(&key) {
                return Err(format!("unknown block key {key}"));
            }
        }
        let mut status = Status::Imported;
        let mut after = None;
        if at == 0 {
            anchor = parsed.root;
            if parsed.state_root != anchor_state.root() {
                return Err("the anchor block does not fit the state".into());
            }
            states.put(parsed.root, &anchor_bytes);
            after = gloas::after_of(&forms, &anchor_state);
        } else if entry.flag("failed") {
            status = Status::Failed;
        } else if entry.flag("pending") {
            status = Status::Pending;
        } else {
            let mut state = states.get(&forms, &parsed.parent_root).ok_or("a block's parent has no state")?;
            let mut ctx = context(&config, &forms);
            let checks = Checks { signatures: false, state_root: true, execution_valid: true };
            statetransition::state_transition(&mut ctx, &mut state, &bytes, &checks).map_err(|fault| format!("import of {name}: {}", fault.reason))?;
            states.put(parsed.root, &state.encode());
            after = gloas::after_of(&forms, &state);
        }
        let mut held = PlainBlock::new(parsed.root, parsed.parent_root, parsed.slot, status);
        held.payload = payload;
        held.after = after;
        let bid = gloas::bid_of_block(&forms, &parsed);
        held.bid = bid.as_ref().and_then(|bid| gloas::bid_facts(&bid.parts));
        if forms.fork.is_gloas() && held.bid.is_none() {
            return Err("a block without a bid".into());
        }
        let mut exits: Option<Vec<u8>> = None;
        if let Some(name) = entry.text("payload") {
            let sent = case.ssz(name).ok_or("a payload file is missing")?;
            let read = envelope::envelope(&rules, &sent).ok_or("a payload does not decode")?;
            held.payload_seen = true;
            held.payload_gas_limit = Some(wire::number(read.payload[views::PAYLOAD_GAS_LIMIT], 0));
            exits = Some(envelope::builder_exits(&rules, &read).ok_or("a payload's requests do not decode")?.to_vec());
        }
        if entry.flag("late") {
            late.push(parsed.root);
        }
        chain.add(held);
        if let Some(exits) = &exits {
            chain.set_builder_exits(&parsed.root, exits);
        }
        if let Some(bid) = &bid {
            chain.set_commitments(&parsed.root, bid.parts[views::BID_COMMITMENTS]);
        }
    }
    chain.finalized_epoch = access::current_epoch(&config.preset, &anchor_state);
    chain.finalized_root = anchor;
    if let Some(given) = meta.get("finalized_checkpoint") {
        chain.finalized_epoch = given.number("epoch").ok_or("a checkpoint without an epoch")?;
        chain.finalized_root = match (given.text("root"), given.text("block")) {
            (Some(text), None) => root32(text).ok_or("a checkpoint root")?,
            (None, Some(name)) => {
                let bytes = case.ssz(name).ok_or("the checkpoint's block file is missing")?;
                views::parse_signed(&forms, &bytes).map_err(|fault| format!("block: {}", fault.reason))?.0.root
            }
            _ => return Err("a checkpoint needs a root or a block".into()),
        };
    }
    let head = head_of(&chain, &anchor, forms.fork.is_gloas());
    chain.head = head;
    let at_head = chain.find(&head).copied().ok_or("the head is not in the tree")?;
    chain.late = late.contains(&head);
    chain.builds_on_full = at_head.payload_seen;
    chain.equivocation = chain
        .blocks
        .iter()
        .filter(|held| held.status == Status::Imported && held.slot == at_head.slot && held.after.map(|after| after.proposer) == at_head.after.map(|after| after.proposer))
        .count()
        > 1;
    let finality_given = meta.get("finalized_checkpoint").is_some();
    let mut head_state = states.get(&forms, &head).ok_or("the head has no state")?;
    let head_epochs = epochs_of(&config, &forms, &rules, &chain, &head, &mut head_state)?;
    Ok(World { config, forms, rules, chain, states, seen: Seen::new(), known: Known::new(Arc::new(head_epochs)), head_state, supplied: Vec::new(), finality_given, factors: batch::Factors::new(anchor), partial: None })
}

fn parent_of(world: &World, topic: &str, bytes: &[u8]) -> Option<[u8; 32]> {
    match topic {
        "beacon_block" => views::parse_signed(&world.forms, bytes).ok().map(|found| found.0.parent_root),
        "proposer_preferences" if bytes.len() >= 32 => Some(wire::root(bytes, 0)),
        "data_column_sidecar" if world.forms.fork.is_gloas() => None,
        "data_column_sidecar" => {
            let depth = world.config.preset.kzg_commitments_inclusion_proof_depth as usize;
            wire::column_sidecar(bytes, depth, column::MOST_COMMITMENTS).map(|sidecar| sidecar.header.parent_root)
        }
        _ => None,
    }
}

fn supply(world: &mut World, topic: &str, bytes: &[u8], epoch: u64, decision: [u8; 32]) -> Result<bool, String> {
    let parent = parent_of(world, topic, bytes);
    let key = (parent.is_some(), epoch, decision);
    if world.supplied.contains(&key) {
        return Ok(false);
    }
    world.supplied.push(key);
    match parent {
        Some(parent) => {
            let Some(mut state) = world.states.get(&world.forms, &parent) else { return Ok(false) };
            let first = world.rules.clock.first_slot_capped(if topic == "proposer_preferences" { epoch.saturating_sub(1) } else { epoch });
            if access::slot(&state) < first {
                let mut ctx = context(&world.config, &world.forms);
                statetransition::process_slots(&mut ctx, &mut state, first).map_err(|fault| format!("slots: {}", fault.reason))?;
            }
            let made = epochs_of(&world.config, &world.forms, &world.rules, &world.chain, &parent, &mut state)?;
            world.known.others.push(Arc::new(made));
        }
        None => {
            let mut ctx = context(&world.config, &world.forms);
            let Ok(found) = epochs::committees_of_state(&mut ctx, &world.head_state, epoch, &decision, None) else { return Ok(false) };
            let mut made: Epochs = (*world.known.head).clone();
            made.committees = vec![found];
            made.proposers = Vec::new();
            world.known.others.push(Arc::new(made));
        }
    }
    Ok(true)
}

fn awaited_shuffling(look: &Look) -> Option<(u64, [u8; 32])> {
    let pick = |verdict: &Verdict| match verdict {
        Verdict::Wait(_, Awaited::Shuffling(epoch, decision)) => Some((*epoch, *decision)),
        _ => None,
    };
    match look {
        Look::Done(verdict) => pick(verdict),
        Look::Claim(claim) => pick(&claim.after_signatures).or_else(|| pick(&claim.after_cells)),
    }
}

fn look(world: &World, topic: &str, bytes: &[u8], now_ms: u64, subnet: Option<u64>) -> Result<Look, String> {
    let view = View { rules: &world.rules, seen: &world.seen, chain: &world.chain, known: &world.known, now_ms };
    let own_state = match topic {
        "execution_payload" => envelope::envelope(&world.rules, bytes).and_then(|sent| world.states.get(&world.forms, &sent.block_root)),
        "execution_payload_bid" => match bid::wanted(&world.forms, bytes).and_then(|(parent, slot)| world.states.get(&world.forms, &parent).map(|held| (held, slot))) {
            Some((mut state, slot)) => {
                let clock = &world.rules.clock;
                if access::slot(&state) < slot && clock.epoch_of(slot) <= clock.epoch_of(access::slot(&state)).saturating_add(1) {
                    let mut ctx = context(&world.config, &world.forms);
                    statetransition::process_slots(&mut ctx, &mut state, slot).map_err(|fault| format!("slots: {}", fault.reason))?;
                }
                Some(state)
            }
            None => None,
        },
        _ => None,
    };
    let state = own_state.as_ref().unwrap_or(&world.head_state);
    let finalized_epoch = if topic == "execution_payload_bid" && !world.finality_given { access::finalized_epoch(state) } else { world.chain.finalized_epoch };
    let live = LiveState { state, preset: world.config.preset, finalized_epoch };
    let subnet_of = || subnet.ok_or_else(|| "no subnet_id".to_string());
    Ok(match topic {
        "beacon_block" => block::look_block(&view, bytes).look,
        "beacon_aggregate_and_proof" => attestation::look_aggregate(&view, bytes),
        "beacon_attestation" => attestation::look_attestation(&view, bytes, subnet_of()?),
        "sync_committee_contribution_and_proof" => sync::look_contribution(&view, bytes),
        "sync_committee" => sync::look_sync_message(&view, bytes, subnet_of()?),
        "voluntary_exit" => operations::look_exit(&view, &live, bytes),
        "proposer_slashing" => operations::look_proposer_slashing(&view, &live, bytes),
        "attester_slashing" => operations::look_attester_slashing(&view, &live, bytes),
        "bls_to_execution_change" => operations::look_bls_change(&view, &live, bytes),
        "data_column_sidecar" => column::look_column(&view, bytes, subnet_of()?),
        "partial_data_column_sidecar" => match &world.partial {
            Some((group, column)) => partial::look_partial_column(&view, bytes, group.as_slice(), *column),
            None => return Err("a partial column without its group".into()),
        },
        "payload_attestation_message" => ptc::look_payload_attestation(&view, bytes),
        "proposer_preferences" => preferences::look_preferences(&view, bytes),
        "execution_payload" => envelope::look_envelope(&view, &live, bytes),
        "execution_payload_bid" => bid::look_bid(&view, &live, bytes),
        _ => return Err(format!("unknown topic {topic}")),
    })
}

fn judge(world: &mut World, topic: &str, bytes: &[u8], now_ms: u64, subnet: Option<u64>) -> Result<Verdict, String> {
    let mut found = look(world, topic, bytes, now_ms, subnet)?;
    let mut rounds = 0;
    while let Some((epoch, decision)) = awaited_shuffling(&found) {
        rounds += 1;
        if rounds > 4 || !supply(world, topic, bytes, epoch, decision)? {
            break;
        }
        found = look(world, topic, bytes, now_ms, subnet)?;
    }
    match found {
        Look::Done(verdict) => Ok(verdict),
        Look::Claim(claim) => {
            let kernel = if claim.cells.is_some() { Some(KERNEL.get_or_init(Cells::new)) } else { None };
            let claims = [claim];
            let outcomes = batch::outcomes(&claims, &[bytes], kernel, &mut world.factors);
            Ok(settle(&mut world.seen, &claims[0], &outcomes[0]))
        }
    }
}

fn asked_column(world: &World, bytes: &[u8], verdict: &Verdict) -> Result<(), String> {
    let gloas = world.forms.fork.is_gloas();
    let (root, slot, commitments) = if gloas {
        let Some(sidecar) = gloas::block_column(bytes, column::MOST_COMMITMENTS) else { return Ok(()) };
        let Some(commitments) = world.chain.commitments(&sidecar.block_root) else { return Ok(()) };
        (sidecar.block_root, sidecar.slot, commitments.to_vec())
    } else {
        let depth = world.config.preset.kzg_commitments_inclusion_proof_depth as usize;
        let Some(sidecar) = wire::column_sidecar(bytes, depth, column::MOST_COMMITMENTS) else { return Ok(()) };
        (gossiprules::roots::header_root(&world.rules.zeros, sidecar.header.bytes), sidecar.header.slot, sidecar.commitments.to_vec())
    };
    let claim = asked::column(&world.rules, bytes, &root, slot, &commitments);
    let holds = claim.as_ref().map(|claim| batch::cells(&[(claim, bytes)], KERNEL.get_or_init(Cells::new))[0]);
    let single = claim.as_ref().map(|claim| claim.holds(bytes, KERNEL.get_or_init(Cells::new)));
    if holds != single {
        return Err("the batch of one column differs from the single check".into());
    }
    match (verdict, holds) {
        (Verdict::Accept, Some(true)) => Ok(()),
        (Verdict::Accept, other) => Err(format!("asked column of a valid sidecar: {other:?}")),
        (Verdict::Reject("invalid sidecar kzg proofs"), Some(false)) => Ok(()),
        (Verdict::Reject("invalid sidecar kzg proofs"), other) => Err(format!("asked column with wrong proofs: {other:?}")),
        (Verdict::Reject("invalid sidecar"), None) => Ok(()),
        (Verdict::Reject("invalid sidecar"), other) => Err(format!("asked column of an invalid sidecar: {other:?}")),
        _ => Ok(()),
    }
}

fn asked_block(world: &World, bytes: &[u8], verdict: &Verdict) -> Result<(), String> {
    let Ok((block, signature)) = views::parse_signed(&world.rules.forms, bytes) else { return Ok(()) };
    let held = rooted::rooted(&block, bytes.len());
    match rooted::reparse(&world.rules.forms, bytes, &held) {
        Some((again, signed)) => {
            let same = again.root == block.root && again.slot == block.slot && again.proposer_index == block.proposer_index && again.parent_root == block.parent_root;
            let body = again.state_root == block.state_root && again.body.root == block.body.root && again.body.roots == block.body.roots && again.body.payload_roots == block.body.payload_roots;
            if !same || !body || again.body.parts != block.body.parts || again.body.bytes != block.body.bytes || signed != signature {
                return Err("a block read with its roots at hand differs from the block read anew".into());
            }
        }
        None => return Err("a block is not read with its own roots".into()),
    }
    let mut bent = bytes.to_vec();
    bent[108] ^= 1;
    let other = rooted::Rooted { root: [7; 32], ..held.clone() };
    if rooted::reparse(&world.rules.forms, &bent, &held).is_some() || rooted::reparse(&world.rules.forms, &bytes[..bytes.len() - 1], &held).is_some() || rooted::reparse(&world.rules.forms, bytes, &other).is_some() {
        return Err("a block is read with roots that are not its own".into());
    }
    let view = View { rules: &world.rules, seen: &world.seen, chain: &world.chain, known: &world.known, now_ms: 0 };
    if !matches!(asked::judged_block(&view, bytes, &[0x5a; 32]), asked::Asked::Wrong) {
        return Err("asked block under another root is not called wrong".into());
    }
    let nobody = Known::new(Arc::new(Epochs { keys: epochs::KeyTable::new(), validator_count: 0, ..(*world.known.head).clone() }));
    let blind = View { rules: &world.rules, seen: &world.seen, chain: &world.chain, known: &nobody, now_ms: 0 };
    if !matches!(asked::judged_block(&blind, bytes, &block.root), asked::Asked::Unjudged) {
        return Err("asked block of a proposer whose key is not at hand is judged".into());
    }
    let holds = match asked::judged_block(&view, bytes, &block.root) {
        asked::Asked::Claim(claim) => Some(claim.sets.len() == 1 && batch::verify_one(&claim.sets[0])),
        _ => None,
    };
    if holds.is_some() != asked::block(&view, bytes, &block.root).is_some() {
        return Err("the two checks of an asked block differ".into());
    }
    match (verdict, holds) {
        (Verdict::Accept, Some(true)) => Ok(()),
        (Verdict::Accept, other) => Err(format!("asked block of a valid message: {other:?}")),
        (Verdict::Reject("invalid proposer signature"), Some(true)) => Err("asked block with a wrong signature holds".into()),
        _ => Ok(()),
    }
}

fn asked_envelope(world: &World, bytes: &[u8], verdict: &Verdict) -> Result<(), String> {
    let Some(sent) = envelope::envelope(&world.rules, bytes) else { return Ok(()) };
    let view = View { rules: &world.rules, seen: &world.seen, chain: &world.chain, known: &world.known, now_ms: 0 };
    let own_state = world.states.get(&world.forms, &sent.block_root);
    let live = LiveState { state: own_state.as_ref().unwrap_or(&world.head_state), preset: world.config.preset, finalized_epoch: world.chain.finalized_epoch };
    let claim = asked::envelope(&view, &live, bytes, &sent.block_root, sent.slot);
    if asked::envelope(&view, &live, bytes, &sent.block_root, sent.slot + 1).is_some() || asked::envelope(&view, &live, bytes, &[0x5a; 32], sent.slot).is_some() {
        return Err("asked envelope of another block or slot is taken".into());
    }
    let holds = claim.as_ref().map(|claim| claim.sets.len() == 1 && batch::verify_one(&claim.sets[0]));
    match (verdict, holds) {
        (Verdict::Accept, Some(true)) => Ok(()),
        (Verdict::Accept, other) => Err(format!("asked envelope of a valid message: {other:?}")),
        (Verdict::Reject("invalid envelope signature"), Some(false)) => Ok(()),
        (Verdict::Reject(reason), Some(_)) => Err(format!("asked envelope taken, but gossip rejects: {reason}")),
        _ => Ok(()),
    }
}

fn kind_of(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Accept => "valid",
        Verdict::Ignore(_) | Verdict::Wait(_, _) => "ignore",
        Verdict::Reject(_) => "reject",
    }
}

fn reason_of(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Accept => "",
        Verdict::Ignore(reason) | Verdict::Wait(reason, _) | Verdict::Reject(reason) => reason,
    }
}

fn topic_case(case: &Case, env: &Env) -> Result<(), String> {
    let meta = tree::parse(&case.text("meta.yaml").ok_or("no meta")?)?;
    for key in meta.keys() {
        if !["topic", "blocks", "finalized_checkpoint", "messages", "bls_setting", "seen_partial_data_column_headers"].contains(&key) {
            return Err(format!("unknown meta key {key}"));
        }
    }
    if meta.number("bls_setting").is_some_and(|setting| setting != 1) {
        return Err("signatures must be checked in these cases".into());
    }
    let topic = meta.text("topic").ok_or("no topic")?.to_string();
    if format!("gossip_{topic}") != case.handler
        && !(topic == "sync_committee" && case.handler == "gossip_sync_committee_message")
        && !(topic == "execution_payload" && case.handler == "gossip_execution_payload_envelope")
    {
        return Err(format!("topic {topic} under another handler"));
    }
    let mut world = build(case, env, &meta)?;
    let head_slot = access::slot(&world.head_state);
    for held in meta.items("seen_partial_data_column_headers").iter() {
        let root = root32(held.text("block_root").ok_or("a cached header without its root")?).ok_or("a root that is none")?;
        let bytes = case.ssz(held.text("header").ok_or("a cached header without its file")?).ok_or("a header file is missing")?;
        let depth = world.config.preset.kzg_commitments_inclusion_proof_depth as usize;
        world.seen.partial_headers.push(partial::held_header(&bytes, &root, depth).ok_or("a cached header that does not parse")?);
    }
    let messages = meta.items("messages");
    if messages.is_empty() {
        return Err("no messages".into());
    }
    for (at, entry) in messages.iter().enumerate() {
        for key in entry.keys() {
            if !["current_time_ms", "subnet_id", "message", "expected", "reason", "group_id", "column_index"].contains(&key) {
                return Err(format!("unknown message key {key}"));
            }
        }
        let name = entry.text("message").ok_or("a message without a file")?;
        let bytes = case.ssz(name).ok_or("a message file is missing")?;
        let now_ms = match entry.get("current_time_ms") {
            Some(_) => entry.number("current_time_ms").ok_or("a time that is not a number")?,
            None => world.rules.clock.genesis_ms.saturating_add(head_slot.saturating_mul(world.rules.clock.slot_ms)),
        };
        let subnet = match entry.get("subnet_id") {
            Some(_) => Some(entry.number("subnet_id").ok_or("a subnet that is not a number")?),
            None => None,
        };
        world.partial = match entry.text("group_id") {
            Some(group) => Some((case.ssz(group).ok_or("a group id file is missing")?, entry.number("column_index").ok_or("no column_index")?)),
            None => None,
        };
        let sent_as = if name.starts_with("proposer_preferences_") {
            "proposer_preferences"
        } else if name.starts_with("execution_payload_envelope_") {
            "execution_payload"
        } else if name.starts_with("execution_payload_bid_") {
            "execution_payload_bid"
        } else {
            topic.as_str()
        };
        let verdict = judge(&mut world, sent_as, &bytes, now_ms, subnet)?;
        match sent_as {
            "data_column_sidecar" => asked_column(&world, &bytes, &verdict)?,
            "execution_payload" => asked_envelope(&world, &bytes, &verdict)?,
            "beacon_block" => asked_block(&world, &bytes, &verdict)?,
            _ => {}
        }
        let expected = entry.text("expected").ok_or("no expected")?;
        if !["valid", "ignore", "reject"].contains(&expected) {
            return Err(format!("unknown expected {expected}"));
        }
        if kind_of(&verdict) != expected {
            return Err(format!("message {at}: {} ({}) expected {expected} ({})", kind_of(&verdict), reason_of(&verdict), entry.text("reason").unwrap_or("")));
        }
        if let Some(reason) = entry.text("reason") {
            if reason != reason_of(&verdict) {
                return Err(format!("message {at}: {expected} for \"{}\" expected \"{reason}\"", reason_of(&verdict)));
            }
        }
    }
    Ok(())
}

fn node_id(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if text.is_empty() {
        return None;
    }
    for letter in text.bytes() {
        if !letter.is_ascii_digit() {
            return None;
        }
        let mut carry = (letter - b'0') as u32;
        for byte in out.iter_mut().rev() {
            let value = (*byte as u32) * 10 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(out)
}

fn numbers(meta: &Node, key: &str) -> Result<Vec<u64>, String> {
    match meta.get(key) {
        Some(Node::List(items)) => items.iter().map(|item| item.as_text().and_then(|text| text.parse().ok()).ok_or_else(|| "not a number".to_string())).collect(),
        _ => Err(format!("no {key}")),
    }
}

fn custody_groups(case: &Case) -> Result<(), String> {
    let meta = tree::parse(&case.text("meta.yaml").ok_or("no meta")?)?;
    let node = meta.text("node_id").and_then(node_id).ok_or("no node_id")?;
    let count = meta.number("custody_group_count").ok_or("no custody_group_count")?;
    let expected = numbers(&meta, "result")?;
    let ours = beacon::custody::groups(&node, count);
    if ours != expected {
        return Err(format!("groups {ours:?} expected {expected:?}"));
    }
    Ok(())
}

fn custody_columns(case: &Case) -> Result<(), String> {
    let meta = tree::parse(&case.text("meta.yaml").ok_or("no meta")?)?;
    let group = meta.number("custody_group").ok_or("no custody_group")?;
    let expected = numbers(&meta, "result")?;
    let ours = beacon::custody::columns_of_group(group);
    if ours != expected {
        return Err(format!("columns {ours:?} expected {expected:?}"));
    }
    Ok(())
}

pub fn run(case: &Case, env: &Env) -> Outcome {
    let handler = case.handler.as_str();
    let verdict = match handler {
        "get_custody_groups" => custody_groups(case),
        "compute_columns_for_custody_group" => custody_columns(case),
        "gossip_beacon_block"
        | "gossip_beacon_aggregate_and_proof"
        | "gossip_beacon_attestation"
        | "gossip_sync_committee_contribution_and_proof"
        | "gossip_sync_committee_message"
        | "gossip_voluntary_exit"
        | "gossip_proposer_slashing"
        | "gossip_attester_slashing"
        | "gossip_bls_to_execution_change"
        | "gossip_data_column_sidecar"
        | "gossip_partial_data_column_sidecar" => topic_case(case, env),
        "gossip_payload_attestation_message" | "gossip_proposer_preferences" | "gossip_execution_payload_envelope" | "gossip_execution_payload_bid"
            if env.forms.fork.is_gloas() =>
        {
            topic_case(case, env)
        }
        _ => Err("unknown handler".into()),
    };
    match verdict {
        Ok(()) => Outcome::Passed,
        Err(fault) => Outcome::Failed(fault),
    }
}
