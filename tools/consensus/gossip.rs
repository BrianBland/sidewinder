use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use beaconstate::place::{records, scalar};
use beaconstate::bytes::key_at;
use beaconstate::{BeaconState, Config, Forms};
use gossiprules::asked;
use gossiprules::batch;
use gossiprules::chain::{Payload, PlainBlock, PlainChain, Status};
use gossiprules::claim::{settle, Claim, Look};
use gossiprules::epochs::{self, Epochs, Known};
use gossiprules::verdict::{Awaited, Refusal, Verdict};
use gossiprules::{attestation, block, column, envelope, gloas, ptc, rooted, wire};
use gossiprules::{Chain, Rules, Seen, View};
use kzg::Cells;
use statetransition::{access, views, Checks, Context};

use crate::cases::{config_of, Env, Outcome};
use crate::source::Case;
use crate::yaml::{hex, root32, Node};

static KERNEL: OnceLock<Cells> = OnceLock::new();

pub fn plain_block(forms: &Forms, block: &views::Block, state: Option<&BeaconState>, status: Status) -> PlainBlock {
    let mut held = PlainBlock::new(block.root, block.parent_root, block.slot, status);
    held.after = state.and_then(|state| gloas::after_of(forms, state));
    held.bid = gloas::bid_of_block(forms, block).and_then(|bid| gloas::bid_facts(&bid));
    held
}

pub fn builder_of(state: &BeaconState, index: u64) -> Option<[u8; 48]> {
    if index >= state.record_count(records::BUILDERS) as u64 {
        return None;
    }
    Some(key_at(state.record(records::BUILDERS, index as usize), 0))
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
    factors: batch::Factors,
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
    epochs::of_state(&mut ctx, state, &given, None).map_err(|fault| format!("epoch data: {}", fault.reason))
}

fn build(case: &Case, env: &Env, meta: &Node) -> Result<World, String> {
    let given = case.yaml("config.yaml")?;
    let config = config_of(&given, env)?;
    let forms = env.forms.clone();
    let anchor_bytes = case.ssz("state").ok_or("no state")?;
    let mut anchor_state = BeaconState::decode(&forms, &anchor_bytes, 1).ok_or("the state does not decode")?;
    let mut rules = Rules::new(&config, &forms, anchor_state.scalar(scalar::GENESIS_TIME));
    for (key, value) in given.pairs() {
        let Some(value) = value.number() else { continue };
        match key.as_ref() {
            "MAXIMUM_GOSSIP_CLOCK_DISPARITY" => rules.clock.disparity_ms = value,
            "ATTESTER_SLASHINGS_DISABLED_EPOCH" => rules.attester_slashings_disabled_epoch = value,
            "DATA_COLUMN_SIDECAR_SUBNET_COUNT" => rules.column_subnets = value,
            _ => {}
        }
    }
    let mut chain = PlainChain::new();
    let mut states = States { packed: BTreeMap::new() };
    let listed = meta.get("blocks").list().ok_or("no anchor block")?;
    let mut anchor = [0u8; 32];
    for (at, entry) in listed.iter().enumerate() {
        let name = entry.get("block").text().ok_or("a block entry without a file")?;
        let bytes = case.ssz(name).ok_or("a block file is missing")?;
        let (parsed, _) = views::parse_signed(&forms, &bytes).map_err(|fault| format!("block: {}", fault.reason))?;
        if forms.types.schema.root(forms.types.blocks.signed_block, &bytes) != Some(named_root(name)?) {
            return Err(format!("block {} differs from its file name", hex(&parsed.root)));
        }
        let payload = match entry.get("payload_status").text() {
            None | Some("NOT_VALIDATED") => Payload::NotValidated,
            Some("VALID") => Payload::Valid,
            Some("INVALIDATED") => Payload::Invalidated,
            Some(other) => return Err(format!("unknown payload status {other}")),
        };
        for (key, _) in entry.pairs() {
            if !["block", "failed", "pending", "payload_status", "payload", "late"].contains(&key.as_str()) {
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
        } else if entry.get("failed").flag() == Some(true) {
            status = Status::Failed;
        } else if entry.get("pending").flag() == Some(true) {
            status = Status::Pending;
        } else {
            let mut state = states.get(&forms, &parsed.parent_root).ok_or("a block's parent has no state")?;
            let mut ctx = context(&config, &forms);
            let checks = Checks { signatures: false, state_root: true, execution_valid: true };
            statetransition::state_transition(&mut ctx, &mut state, &bytes, &checks).map_err(|fault| format!("import of {name}: {}", fault.reason))?;
            states.put(parsed.root, &state.encode());
            after = gloas::after_of(&forms, &state);
        }
        let mut held = plain_block(&forms, &parsed, None, status);
        held.payload = payload;
        held.after = after;
        let bid = gloas::bid_of_block(&forms, &parsed);
        if forms.fork.is_gloas() && held.bid.is_none() {
            return Err("a block without a bid".into());
        }
        if let Some(name) = entry.get("payload").text() {
            let sent = case.ssz(name).ok_or("a payload file is missing")?;
            let read = envelope::envelope(&rules, &sent).ok_or("a payload does not decode")?;
            held.payload_seen = true;
            held.payload_gas_limit = Some(wire::number(read.payload[views::PAYLOAD_GAS_LIMIT], 0));
        }
        chain.add(held);
        if let Some(bid) = &bid {
            chain.set_commitments(&parsed.root, bid[views::BID_COMMITMENTS]);
        }
    }
    chain.finalized_epoch = access::current_epoch(&config.preset, &anchor_state);
    chain.finalized_root = anchor;
    if let Some(given) = meta.find("finalized_checkpoint") {
        chain.finalized_epoch = given.get("epoch").number().ok_or("a checkpoint without an epoch")?;
        chain.finalized_root = match (given.get("root").text(), given.get("block").text()) {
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
    let mut head_state = states.get(&forms, &head).ok_or("the head has no state")?;
    let head_epochs = epochs_of(&config, &forms, &rules, &chain, &head, &mut head_state)?;
    Ok(World { config, forms, rules, chain, states, seen: Seen::new(), known: Known::new(Arc::new(head_epochs)), head_state, supplied: Vec::new(), factors: batch::Factors::new(anchor) })
}

fn parent_of(world: &World, topic: &str, bytes: &[u8]) -> Option<[u8; 32]> {
    match topic {
        "beacon_block" => views::parse_signed(&world.forms, bytes).ok().map(|found| found.0.parent_root),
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
            let first = world.rules.clock.first_slot_capped(epoch);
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
    match look {
        Err(Refusal::Wait(_, Awaited::Shuffling(epoch, decision))) => Some((*epoch, *decision)),
        Ok(Claim { after: Err(Refusal::Wait(_, Awaited::Shuffling(epoch, decision))), .. }) => Some((*epoch, *decision)),
        _ => None,
    }
}

fn look(world: &World, topic: &str, bytes: &[u8], now_ms: u64, subnet: Option<u64>) -> Result<Look, String> {
    let view = View { rules: &world.rules, seen: &world.seen, chain: &world.chain, known: &world.known, now_ms };
    let subnet_of = || subnet.ok_or_else(|| "no subnet_id".to_string());
    Ok(match topic {
        "beacon_block" => block::look_block(&view, bytes),
        "beacon_aggregate_and_proof" => attestation::look_aggregate(&view, bytes),
        "data_column_sidecar" => column::look_column(&view, bytes, subnet_of()?),
        "payload_attestation_message" => ptc::look_payload_attestation(&view, bytes),
        "execution_payload" => {
            let sent = envelope::envelope(&world.rules, bytes);
            let builder = sent.and_then(|sent| {
                let own_state = world.states.get(&world.forms, &sent.block_root);
                builder_of(own_state.as_ref().unwrap_or(&world.head_state), sent.builder_index)
            });
            envelope::look_envelope(&view, builder.as_ref(), bytes)
        }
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
        Err(refusal) => Ok(Err(refusal)),
        Ok(claim) => {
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
        (world.rules.header_root(sidecar.header.bytes).ok_or("a header that does not decode")?, sidecar.header.slot, sidecar.commitments.to_vec())
    };
    let claim = asked::column(&world.rules, bytes, &root, slot, &commitments);
    let holds = claim.as_ref().map(|claim| batch::cells(&[(claim, bytes)], KERNEL.get_or_init(Cells::new))[0]);
    match (verdict, holds) {
        (Ok(()), Some(true)) => Ok(()),
        (Ok(()), other) => Err(format!("asked column of a valid sidecar: {other:?}")),
        (Err(Refusal::Reject("invalid sidecar kzg proofs")), Some(false)) => Ok(()),
        (Err(Refusal::Reject("invalid sidecar kzg proofs")), other) => Err(format!("asked column with wrong proofs: {other:?}")),
        (Err(Refusal::Reject("invalid sidecar")), None) => Ok(()),
        (Err(Refusal::Reject("invalid sidecar")), other) => Err(format!("asked column of an invalid sidecar: {other:?}")),
        _ => Ok(()),
    }
}

fn holds(world: &World, claim: &Claim) -> bool {
    batch::verify(&claim.sets, &mut batch::Factors::new([world.config.preset.slots_per_epoch as u8; 32])) == [true]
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
    if !asked::block(&view, bytes, &[0x5a; 32]).is_none() {
        return Err("asked block under another root is not called wrong".into());
    }
    let nobody = Known::new(Arc::new(Epochs { keys: epochs::KeyTable::new(), validator_count: 0, ..(*world.known.head).clone() }));
    let blind = View { rules: &world.rules, seen: &world.seen, chain: &world.chain, known: &nobody, now_ms: 0 };
    if !asked::block(&blind, bytes, &block.root).is_none() {
        return Err("asked block of a proposer whose key is not at hand is judged".into());
    }
    let holds = asked::block(&view, bytes, &block.root).map(|claim| claim.sets.len() == 1 && holds(world, &claim));
    match (verdict, holds) {
        (Ok(()), Some(true)) => Ok(()),
        (Ok(()), other) => Err(format!("asked block of a valid message: {other:?}")),
        (Err(Refusal::Reject("invalid proposer signature")), Some(true)) => Err("asked block with a wrong signature holds".into()),
        _ => Ok(()),
    }
}

fn asked_envelope(world: &World, bytes: &[u8], verdict: &Verdict) -> Result<(), String> {
    let Some(sent) = envelope::envelope(&world.rules, bytes) else { return Ok(()) };
    let view = View { rules: &world.rules, seen: &world.seen, chain: &world.chain, known: &world.known, now_ms: 0 };
    let own_state = world.states.get(&world.forms, &sent.block_root);
    let builder = builder_of(own_state.as_ref().unwrap_or(&world.head_state), sent.builder_index);
    let claim = asked::envelope(&view, builder.as_ref(), bytes, &sent.block_root, sent.slot);
    if asked::envelope(&view, builder.as_ref(), bytes, &sent.block_root, sent.slot + 1).is_some() || asked::envelope(&view, builder.as_ref(), bytes, &[0x5a; 32], sent.slot).is_some() {
        return Err("asked envelope of another block or slot is taken".into());
    }
    let holds = claim.as_ref().map(|claim| claim.sets.len() == 1 && holds(world, claim));
    match (verdict, holds) {
        (Ok(()), Some(true)) => Ok(()),
        (Ok(()), other) => Err(format!("asked envelope of a valid message: {other:?}")),
        (Err(Refusal::Reject("invalid envelope signature")), Some(false)) => Ok(()),
        (Err(Refusal::Reject(reason)), Some(_)) => Err(format!("asked envelope taken, but gossip rejects: {reason}")),
        _ => Ok(()),
    }
}

fn kind_of(verdict: &Verdict) -> &'static str {
    match verdict {
        Ok(()) => "valid",
        Err(Refusal::Ignore(_) | Refusal::Wait(_, _)) => "ignore",
        Err(Refusal::Reject(_)) => "reject",
    }
}

fn reason_of(verdict: &Verdict) -> &'static str {
    match verdict {
        Ok(()) => "",
        Err(Refusal::Ignore(reason) | Refusal::Wait(reason, _) | Refusal::Reject(reason)) => reason,
    }
}

fn topic_case(case: &Case, env: &Env) -> Result<(), String> {
    let meta = case.yaml("meta.yaml")?;
    for (key, _) in meta.pairs() {
        if !["topic", "blocks", "finalized_checkpoint", "messages", "bls_setting"].contains(&key.as_str()) {
            return Err(format!("unknown meta key {key}"));
        }
    }
    if meta.get("bls_setting").number().is_some_and(|setting| setting != 1) {
        return Err("signatures must be checked in these cases".into());
    }
    let topic = meta.get("topic").text().ok_or("no topic")?.to_string();
    if format!("gossip_{topic}") != case.handler
        && !(topic == "execution_payload" && case.handler == "gossip_execution_payload_envelope")
    {
        return Err(format!("topic {topic} under another handler"));
    }
    let mut world = build(case, env, &meta)?;
    let head_slot = access::slot(&world.head_state);
    for (at, entry) in meta.get("messages").list().ok_or("no messages")?.iter().enumerate() {
        for (key, _) in entry.pairs() {
            if !["current_time_ms", "subnet_id", "message", "expected", "reason"].contains(&key.as_str()) {
                return Err(format!("unknown message key {key}"));
            }
        }
        let name = entry.get("message").text().ok_or("a message without a file")?;
        let bytes = case.ssz(name).ok_or("a message file is missing")?;
        let now_ms = match entry.find("current_time_ms") {
            Some(time) => time.number().ok_or("a time that is not a number")?,
            None => world.rules.clock.genesis_ms.saturating_add(head_slot.saturating_mul(world.rules.clock.slot_ms)),
        };
        let subnet = match entry.find("subnet_id") {
            Some(subnet) => Some(subnet.number().ok_or("a subnet that is not a number")?),
            None => None,
        };
        let verdict = judge(&mut world, topic.as_str(), &bytes, now_ms, subnet)?;
        match topic.as_str() {
            "data_column_sidecar" => asked_column(&world, &bytes, &verdict)?,
            "execution_payload" => asked_envelope(&world, &bytes, &verdict)?,
            "beacon_block" => asked_block(&world, &bytes, &verdict)?,
            _ => {}
        }
        let expected = entry.get("expected").text().ok_or("no expected")?;
        if !["valid", "ignore", "reject"].contains(&expected) {
            return Err(format!("unknown expected {expected}"));
        }
        if kind_of(&verdict) != expected {
            return Err(format!("message {at}: {} ({}) expected {expected} ({})", kind_of(&verdict), reason_of(&verdict), entry.get("reason").text().unwrap_or("")));
        }
        if let Some(reason) = entry.get("reason").text() {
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
    meta.get(key).list().ok_or(format!("no {key}"))?.iter().map(|item| item.number().ok_or("not a number".to_string())).collect()
}

fn custody_groups(case: &Case) -> Result<(), String> {
    let meta = case.yaml("meta.yaml")?;
    let node = meta.get("node_id").text().and_then(node_id).ok_or("no node_id")?;
    let count = meta.get("custody_group_count").number().ok_or("no custody_group_count")?;
    let expected = numbers(&meta, "result")?;
    let ours = beacon::custody::groups(&node, count);
    if ours != expected {
        return Err(format!("groups {ours:?} expected {expected:?}"));
    }
    Ok(())
}

fn custody_columns(case: &Case) -> Result<(), String> {
    let meta = case.yaml("meta.yaml")?;
    let group = meta.get("custody_group").number().ok_or("no custody_group")?;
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
        | "gossip_data_column_sidecar" => topic_case(case, env),
        "gossip_payload_attestation_message" | "gossip_execution_payload_envelope"
            if env.forms.fork.is_gloas() =>
        {
            topic_case(case, env)
        }
        "gossip_beacon_attestation"
        | "gossip_sync_committee_contribution_and_proof"
        | "gossip_sync_committee_message"
        | "gossip_voluntary_exit"
        | "gossip_proposer_slashing"
        | "gossip_attester_slashing"
        | "gossip_bls_to_execution_change"
        | "gossip_partial_data_column_sidecar"
        | "gossip_proposer_preferences"
        | "gossip_execution_payload_bid" => return Outcome::NotCovered("a topic for validators and builders"),
        _ => Err("unknown handler".into()),
    };
    match verdict {
        Ok(()) => Outcome::Passed,
        Err(fault) => Outcome::Failed(fault),
    }
}
