use beacon::signing::signing_root;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Arc;

use beaconstate::bytes::root_at;
use beaconstate::bytes::signature_at;
use beaconstate::bytes::u64_at;
use beaconstate::place::blob;
use beaconstate::place::scalar;
use beaconstate::BeaconState;
use beaconstate::Forms;
use forkchoice::Balances;
use forkchoice::Block;
use forkchoice::Chain;
use forkchoice::Checkpoint;
use forkchoice::Node;
use forkchoice::PayloadVote;
use forkchoice::Root;
use forkchoice::Status;
use forkchoice::Store;
use forkchoice::Vote;
use statetransition::access;
use statetransition::epoch;
use statetransition::gloas::payload_committee;
use statetransition::operations;
use statetransition::signatures;
use statetransition::signatures::Keys;
use statetransition::views;
use statetransition::Checks;
use statetransition::Context;
use statetransition::Signatures;

use gossiprules::chain::{PlainBlock, PlainChain};
use gossiprules::epochs;
use gossiprules::{asked, batch, envelope, Rules, Seen, View};

use crate::cases::context;
use crate::cases::load_state;
use crate::cases::network_of;
use crate::cases::Env;
use crate::cases::Outcome;
use crate::gossip::{builder_of, plain_block};
use crate::source::Case;
use crate::yaml::{hex, Node as Value};

const SELF_BUILD: u64 = u64::MAX;
const PAYLOAD_VOTE_BYTES: usize = 42;
const FOR_PROPOSERS: &str = "get_proposer_head";
const KEPT_STATES: usize = 6;

struct Known {
    parent: Root,
    payload_hash: [u8; 32],
    parent_payload_hash: [u8; 32],
    state: Vec<u8>,
    plain: PlainBlock,
}

struct World {
    forms: Arc<Forms>,
    ctx: Context,
    blocks: BTreeMap<Root, Known>,
    targets: Vec<(Checkpoint, BeaconState)>,
    recent: Vec<(Root, BeaconState)>,
    cells: Option<kzg::cells::Cells>,
    genesis_time: u64,
}

type Step = Result<(), String>;

fn reason(refusal: statetransition::Refusal) -> String {
    refusal.reason.to_string()
}

fn refused(refusal: forkchoice::Refusal) -> String {
    format!("{refusal:?}")
}

fn need(holds: bool, fault: &str) -> Step {
    if holds { Ok(()) } else { Err(fault.to_string()) }
}

fn point(state: &BeaconState, id: usize) -> Checkpoint {
    let held = access::checkpoint(state, id);
    Checkpoint { epoch: held.epoch, root: held.root }
}

fn gloas_config(forms: &Forms, config: &beaconstate::Config, yaml: &Value) -> forkchoice::Config {
    let preset = &config.preset;
    let mut out = if preset.slots_per_epoch == 32 { forkchoice::Config::mainnet() } else { forkchoice::Config::minimal() };
    out.slots_per_epoch = preset.slots_per_epoch;
    out.slot_ms = config.slot_duration_ms;
    out.increment = preset.effective_balance_increment;
    out.min_seed_lookahead = preset.min_seed_lookahead;
    out.ptc_size = preset.ptc_size as usize;
    out.gloas_epoch = if forms.fork.is_gloas() { config.forks.gloas.epoch } else { forkchoice::FAR_FUTURE };
    let mut set = |key: &str, target: &mut u64| {
        if let Some(value) = yaml.get(key).number() {
            *target = value;
        }
    };
    set("PROPOSER_SCORE_BOOST", &mut out.proposer_score_boost);
    set("REORG_HEAD_WEIGHT_THRESHOLD", &mut out.reorg_head_weight_threshold);
    set("ATTESTATION_DUE_BPS", &mut out.attestation_due_bps);
    set("ATTESTATION_DUE_BPS_GLOAS", &mut out.attestation_due_bps_gloas);
    set("PAYLOAD_ATTESTATION_DUE_BPS", &mut out.payload_attestation_due_bps);
    set("ATTESTER_SLASHINGS_DISABLED_EPOCH", &mut out.attester_slashings_disabled_epoch);
    out
}

fn hashes(forms: &Forms, body: &views::Body) -> Result<([u8; 32], [u8; 32]), String> {
    let schema = &forms.types.schema;
    if forms.fork.is_gloas() {
        let (Some(bid), Some(signed)) = (forms.types.bids.map(|held| held.bid), forms.types.bids.map(|held| held.signed_bid)) else { return Err("no bids in this fork".into()) };
        let outer = views::parts(schema, signed, body.parts[views::GLOAS_BODY_BID].of(body.bytes)).map_err(reason)?;
        let fields = views::parts(schema, bid, outer[0]).map_err(reason)?;
        Ok((root_at(fields[views::BID_BLOCK_HASH], 0), root_at(fields[views::BID_PARENT_HASH], 0)))
    } else {
        let fields = views::parts(schema, forms.types.payload, body.parts[views::FULU_BODY_PAYLOAD].of(body.bytes)).map_err(reason)?;
        Ok((root_at(fields[views::PAYLOAD_BLOCK_HASH], 0), root_at(fields[views::PAYLOAD_PARENT_HASH], 0)))
    }
}

fn listed<'a>(forms: &Forms, body: &views::Body<'a>, field: usize) -> Result<Vec<&'a [u8]>, String> {
    let kinds = views::fields_of(&forms.types.schema, forms.types.blocks.body);
    need(field < kinds.len() && field < body.parts.len(), "the body has no such list")?;
    views::items(&forms.types.schema, kinds[field], body.parts[field].of(body.bytes)).map_err(reason)
}

impl World {
    fn decoded(&self, root: &Root) -> Result<BeaconState, String> {
        let known = self.blocks.get(root).ok_or("no state of that block")?;
        load_state(&self.forms, &known.state)
    }

    fn state_at(&mut self, root: &Root) -> Option<usize> {
        if let Some(found) = self.recent.iter().position(|held| held.0 == *root) {
            let held = self.recent.remove(found);
            self.recent.push(held);
        } else {
            let state = self.decoded(root).ok()?;
            if self.recent.len() >= KEPT_STATES {
                self.recent.remove(0);
            }
            self.recent.push((*root, state));
        }
        Some(self.recent.len() - 1)
    }

    fn target_at(&mut self, checkpoint: &Checkpoint) -> Result<usize, String> {
        if let Some(found) = self.targets.iter().position(|held| held.0 == *checkpoint) {
            return Ok(found);
        }
        let mut state = self.decoded(&checkpoint.root)?;
        let start = checkpoint.epoch.checked_mul(self.ctx.preset().slots_per_epoch).ok_or("the epoch is too large")?;
        if access::slot(&state) < start {
            self.ctx.forget();
            statetransition::process_slots(&mut self.ctx, &mut state, start).map_err(reason)?;
            state.forget();
        }
        self.targets.push((*checkpoint, state));
        Ok(self.targets.len() - 1)
    }

    fn available(&mut self, root: &Root, columns: &[Vec<u8>]) -> Step {
        let network = network_of(&self.ctx.config, [0u8; 32]);
        let types = beacon::types::Types::new(network.preset, beacon::Fork::Fulu);
        if self.cells.is_none() {
            self.cells = Some(kzg::cells::Cells::new());
        }
        let Some(cells) = self.cells.as_ref() else { return Err("no cells".into()) };
        for bytes in columns {
            let column = beacon::columns::read(&network, &types, bytes).map_err(|fault| format!("column sidecar: {fault:?}"))?;
            need(column.block_root == *root, "a column sidecar is of another block")?;
            need(column.proofs_hold(cells, &column.commitments), "the proofs of a column do not hold")?;
        }
        Ok(())
    }

    fn on_block(&mut self, store: &mut Store, signed: &[u8], columns: Option<&[Vec<u8>]>) -> Step {
        let forms = self.forms.clone();
        let (block, _) = views::parse_signed(&forms, signed).map_err(reason)?;
        let (payload_hash, parent_payload_hash) = hashes(&forms, &block.body)?;
        let slashings = listed(&forms, &block.body, views::BODY_ATTESTER_SLASHINGS)?;
        let none = Checkpoint { epoch: 0, root: [0u8; 32] };
        let mut entry = Block {
            root: block.root,
            parent: block.parent_root,
            slot: block.slot,
            proposer: block.proposer_index,
            justified: none,
            finalized: none,
            unrealized_justified: none,
            unrealized_finalized: none,
            payload_hash,
            parent_payload_hash,
            payload_validated: true,
            attester_slashings: slashings.len() as u32,
        };
        let fresh = store.admit(&entry).map_err(refused)?.is_some();
        if fresh {
            if let Some(columns) = columns {
                need(!columns.is_empty(), "the columns are not available")?;
                self.available(&block.root, columns)?;
            }
            let mut state = self.decoded(&block.parent_root)?;
            self.ctx.forget();
            let checks = Checks { signatures: true, state_root: true, execution_valid: true };
            statetransition::state_transition(&mut self.ctx, &mut state, signed, &checks).map_err(reason)?;
            state.forget();
            entry.justified = point(&state, blob::CURRENT_JUSTIFIED);
            entry.finalized = point(&state, blob::FINALIZED);
            let mark = state.mark();
            epoch::justification_and_finalization(&mut self.ctx, &mut state).map_err(reason)?;
            entry.unrealized_justified = point(&state, blob::CURRENT_JUSTIFIED);
            entry.unrealized_finalized = point(&state, blob::FINALIZED);
            state.undo_to(mark);
            self.ctx.forget();
            let known = Known { parent: block.parent_root, payload_hash, parent_payload_hash, state: state.encode(), plain: plain_block(&forms, &block, Some(&state), gossiprules::chain::Status::Imported) };
            self.blocks.insert(block.root, known);
            if let Err(refusal) = store.on_block(&entry, self) {
                self.blocks.remove(&block.root);
                return Err(refused(refusal));
            }
        }
        for attestation in listed(&forms, &block.body, views::BODY_ATTESTATIONS)? {
            self.on_attestation(store, attestation, true).map_err(|fault| format!("an attestation of the block: {fault}"))?;
        }
        for slashing in slashings {
            self.on_attester_slashing(store, slashing).map_err(|fault| format!("a slashing of the block: {fault}"))?;
        }
        if forms.fork.is_gloas() {
            let size = self.ctx.preset().ptc_size as usize;
            let bits = size.div_ceil(8);
            for attestation in listed(&forms, &block.body, views::GLOAS_BODY_PAYLOAD_ATTESTATIONS)? {
                need(attestation.len() == bits + PAYLOAD_VOTE_BYTES + 96, "a payload attestation is not well formed")?;
                let data = &attestation[bits..bits + PAYLOAD_VOTE_BYTES];
                let own = self.state_at(&block.root).ok_or("no state of the block")?;
                let committee = payload_committee(&self.ctx, &self.recent[own].1, u64_at(data, 32)).map_err(reason)?;
                let mut voters: Vec<u64> = Vec::new();
                for place in 0..size.min(committee.len()) {
                    if views::bit(attestation, place) {
                        voters.push(u64::from(committee[place]));
                    }
                }
                for voter in voters {
                    self.on_payload_vote(store, voter, data, None).map_err(|fault| format!("a payload attestation of the block: {fault}"))?;
                }
            }
        }
        Ok(())
    }

    fn on_attestation(&mut self, store: &mut Store, attestation: &[u8], from_block: bool) -> Step {
        let forms = self.forms.clone();
        let parts = views::parts(&forms.types.schema, forms.types.blocks.attestation, attestation).map_err(reason)?;
        let data = operations::attestation_data(parts[1]);
        let vote = Vote { slot: data.slot, index: data.index, block: data.beacon_block_root, target: Checkpoint { epoch: data.target_epoch, root: data.target_root } };
        store.judge(&vote, from_block).map_err(refused)?;
        let at = self.target_at(&vote.target)?;
        let preset = *self.ctx.preset();
        self.ctx.forget();
        let shuffling = self.ctx.shuffling(&self.targets[at].1, data.target_epoch).map_err(reason)?;
        let bit_count = views::bitlist_len(parts[0]);
        let mut attesters: Vec<u32> = Vec::new();
        let mut offset = 0;
        for index in 0..preset.max_committees_per_slot {
            if views::bit(parts[3], index as usize) {
                let committee = shuffling.committee(&preset, data.slot, index).map_err(reason)?;
                let before = attesters.len();
                for (place, member) in committee.iter().enumerate() {
                    need(offset + place < bit_count, "the attestation has too few bits")?;
                    if views::bit(parts[0], offset + place) {
                        attesters.push(*member);
                    }
                }
                need(attesters.len() > before, "a committee has no attester")?;
                offset += committee.len();
            }
        }
        need(bit_count == offset, "the attestation has too many bits")?;
        attesters.sort_unstable();
        attesters.dedup();
        need(!attesters.is_empty(), "the attestation has no attesters")?;
        let state = &mut self.targets[at].1;
        let mut sets = Signatures::new(self.ctx.verify);
        let domain = access::domain(state, &access::DOMAIN_BEACON_ATTESTER, data.target_epoch);
        let root = views::checked(&forms.types.schema, forms.types.blocks.attestation_data, parts[1]).map_err(reason)?;
        sets.push(Keys::Validators(attesters.clone()), signing_root(&root, &domain), signature_at(parts[2], 0));
        need(signatures::verify(&mut self.ctx, state, &sets), "the signature of the attestation does not hold")?;
        store.on_attestation(&vote, &attesters, from_block).map_err(refused)
    }

    fn on_attester_slashing(&mut self, store: &mut Store, slashing: &[u8]) -> Step {
        let forms = self.forms.clone();
        let both = views::parts(&forms.types.schema, forms.types.blocks.attester_slashing, slashing).map_err(reason)?;
        let first = views::parts(&forms.types.schema, forms.types.blocks.indexed_attestation, both[0]).map_err(reason)?;
        let second = views::parts(&forms.types.schema, forms.types.blocks.indexed_attestation, both[1]).map_err(reason)?;
        let one = operations::attestation_data(first[1]);
        let two = operations::attestation_data(second[1]);
        let slashable = (first[1] != second[1] && one.target_epoch == two.target_epoch) || (one.source_epoch < two.source_epoch && two.target_epoch < one.target_epoch);
        need(slashable, "the attestations do not contradict")?;
        let at = self.state_at(&store.justified().root).ok_or("no state of the justified block")?;
        let state = &mut self.recent[at].1;
        let mut sets = Signatures::new(self.ctx.verify);
        let left = operations::indexed_attestation(state, both[0], &mut sets).map_err(reason)?;
        let right = operations::indexed_attestation(state, both[1], &mut sets).map_err(reason)?;
        need(signatures::verify(&mut self.ctx, state, &sets), "a signature of the slashing does not hold")?;
        let shared: Vec<u32> = left.iter().copied().filter(|index| right.binary_search(index).is_ok()).collect();
        store.on_attester_slashing(&shared).map_err(refused)
    }

    fn on_payload_vote(&mut self, store: &mut Store, voter: u64, data: &[u8], signature: Option<[u8; 96]>) -> Step {
        let forms = self.forms.clone();
        let root = root_at(data, 0);
        let slot = u64_at(data, 32);
        need(store.knows(&root), "the block of the payload attestation is unknown")?;
        let at = self.state_at(&root).ok_or("no state of that block")?;
        let state = &mut self.recent[at].1;
        if slot != access::slot(state) {
            return Ok(());
        }
        let committee = statetransition::gloas::payload_committee(&self.ctx, state, slot).map_err(reason)?;
        let positions: Vec<u32> = (0..committee.len()).filter(|place| committee[*place] as u64 == voter).map(|place| place as u32).collect();
        need(!positions.is_empty(), "the validator is not in the payload committee")?;
        if let Some(signature) = signature {
            need(slot == store.now(), "the payload attestation is not of the current slot")?;
            need(voter < state.validator_count() as u64, "no such validator")?;
            let form = forms.types.bids.ok_or("no payload attestations in this fork")?.payload_attestation_data;
            let mut sets = Signatures::new(self.ctx.verify);
            let domain = access::domain(state, &access::DOMAIN_PTC_ATTESTER, slot / self.ctx.preset().slots_per_epoch);
            let message = views::checked(&forms.types.schema, form, data).map_err(reason)?;
            sets.validator(voter as usize, signing_root(&message, &domain), signature);
            need(signatures::verify(&mut self.ctx, state, &sets), "the signature of the payload attestation does not hold")?;
        }
        let vote = PayloadVote { block: root, slot, present: data[40] != 0, available: data[41] != 0 };
        store.on_payload_attestation(&vote, &positions, signature.is_none()).map(|_| ()).map_err(refused)
    }

    fn on_payload_message(&mut self, store: &mut Store, message: &[u8]) -> Step {
        need(message.len() == 8 + PAYLOAD_VOTE_BYTES + 96, "the payload attestation message is not well formed")?;
        let data = &message[8..8 + PAYLOAD_VOTE_BYTES];
        self.on_payload_vote(store, u64_at(message, 0), data, Some(signature_at(message, 8 + PAYLOAD_VOTE_BYTES)))
    }

    fn on_envelope(&mut self, store: &mut Store, signed: &[u8]) -> Step {
        let forms = self.forms.clone();
        let rules = Rules::new(&self.ctx.config, &forms, self.genesis_time);
        let sent = envelope::envelope(&rules, signed).ok_or("the envelope is not well formed")?;
        let root = sent.block_root;
        need(store.knows(&root), "the block of the envelope is unknown")?;
        let mut chain = PlainChain::new();
        chain.add(self.blocks.get(&root).ok_or("the block of the envelope is unknown")?.plain);
        let at = self.state_at(&root).ok_or("no state of that block")?;
        let state = &mut self.recent[at].1;
        let builder = builder_of(state, sent.builder_index);
        let known = epochs::of_state(&mut self.ctx, state, &[[0u8; 32]; 3], None).map_err(reason)?;
        let view = View { rules: &rules, seen: &Seen::new(), chain: &chain, known: &epochs::Known::new(Arc::new(known)), now_ms: 0 };
        let claim = asked::envelope(&view, builder.as_ref(), signed, &root, access::slot(state)).ok_or("the envelope does not fit its block")?;
        need(!self.ctx.verify || batch::verify(&claim.sets, &mut batch::Factors::new([1; 32])).iter().all(|held| *held), "the signature of the envelope does not hold")?;
        store.on_payload(&root, true).map_err(refused)
    }

    fn above(&self, node: &Node) -> Option<(Root, u8)> {
        match node.status {
            Status::Empty | Status::Full => Some((node.root, Status::Pending.number())),
            Status::Pending => {
                let known = self.blocks.get(&node.root)?;
                let parent = self.blocks.get(&known.parent)?;
                if !self.forms.fork.is_gloas() {
                    Some((known.parent, Status::Pending.number()))
                } else if known.parent_payload_hash == parent.payload_hash {
                    Some((known.parent, Status::Full.number()))
                } else {
                    Some((known.parent, Status::Empty.number()))
                }
            }
        }
    }
}

impl Chain for World {
    fn balances(&mut self, checkpoint: &Checkpoint) -> Option<Balances> {
        let at = self.target_at(checkpoint).ok()?;
        let state = &self.targets[at].1;
        let preset = self.ctx.preset();
        let epoch = access::current_epoch(preset, state);
        let effective = state.effective_balances();
        let slashed = state.slashed();
        Balances::filled(preset.effective_balance_increment, state.validator_count(), |index| (effective[index], access::is_active(state, index, epoch), slashed[index] != 0))
    }

    fn committee(&mut self, root: &Root, slot: u64) -> Option<Vec<u32>> {
        let at = self.state_at(root)?;
        let preset = *self.ctx.preset();
        self.ctx.forget();
        let shuffling = self.ctx.shuffling(&self.recent[at].1, slot / preset.slots_per_epoch).ok()?;
        Some(shuffling.slot_members(&preset, slot).to_vec())
    }
}

fn root_of(value: &Value) -> Result<Root, String> {
    value.root().ok_or_else(|| "a root is missing".to_string())
}

fn point_of(value: &Value) -> Result<Checkpoint, String> {
    let epoch = value.get("epoch").number().ok_or("an epoch is missing")?;
    Ok(Checkpoint { epoch, root: root_of(value.get("root"))? })
}

fn same_point(name: &str, ours: Checkpoint, value: &Value) -> Step {
    let theirs = point_of(value)?;
    if ours != theirs {
        return Err(format!("{name}: ours {} {}, expected {} {}", ours.epoch, hex(&ours.root), theirs.epoch, hex(&theirs.root)));
    }
    Ok(())
}

fn same_root(name: &str, ours: Root, value: &Value) -> Step {
    let theirs = root_of(value)?;
    if ours != theirs {
        return Err(format!("{name}: ours {}, expected {}", hex(&ours), hex(&theirs)));
    }
    Ok(())
}

fn same_number(name: &str, ours: u64, value: &Value) -> Step {
    let theirs = value.number().ok_or("a number is missing")?;
    if ours != theirs {
        return Err(format!("{name}: ours {ours}, expected {theirs}"));
    }
    Ok(())
}

fn same_votes(name: &str, ours: &[Option<bool>], value: &Value) -> Step {
    let theirs: Vec<Option<bool>> = value.get("votes").list().ok_or("votes are missing")?.iter().map(Value::flag).collect();
    if ours != theirs.as_slice() {
        return Err(format!("{name}: ours {ours:?}, expected {theirs:?}"));
    }
    Ok(())
}

fn check(world: &mut World, store: &mut Store, checks: &Value) -> Step {
    for (key, value) in checks.pairs() {
        match key.as_str() {
            "time" => same_number(key, store.time_ms() / 1000, value)?,
            "genesis_time" => same_number(key, store.genesis_ms() / 1000, value)?,
            "head" => {
                let head = store.head(world).map_err(refused)?;
                same_root("head", head.root, value.get("root"))?;
                same_number("head slot", store.slot_of(&head.root).unwrap_or(u64::MAX), value.get("slot"))?;
                if let Some(status) = value.find("payload_status") {
                    same_number("head payload status", head.status.number() as u64, status)?;
                }
            }
            "justified_checkpoint" => same_point(key, store.justified(), value)?,
            "finalized_checkpoint" => same_point(key, store.finalized(), value)?,
            "proposer_boost_root" => same_root(key, store.proposer_boost_root(), value)?,
            FOR_PROPOSERS => {}
            "viable_for_head_roots_and_weights" => {
                let nodes = store.viable(world).map_err(refused)?;
                let inner: BTreeSet<(Root, u8)> = nodes.iter().filter_map(|node| world.above(node)).collect();
                let mut ours: Vec<(Root, u8, u64)> = Vec::new();
                for node in nodes.iter().filter(|node| !inner.contains(&(node.root, node.status.number()))) {
                    ours.push((node.root, node.status.number(), store.weight(node, world).map_err(refused)?));
                }
                let mut theirs: Vec<(Root, u8, u64)> = Vec::new();
                for leaf in value.list().ok_or("leaves are missing")? {
                    let status = match leaf.find("payload_status") {
                        Some(status) => status.number().ok_or("a status is missing")? as u8,
                        None => Status::Pending.number(),
                    };
                    theirs.push((root_of(leaf.get("root"))?, status, leaf.get("weight").number().ok_or("a weight is missing")?));
                }
                ours.sort();
                theirs.sort();
                if ours != theirs {
                    let show = |leaves: &[(Root, u8, u64)]| leaves.iter().map(|leaf| format!("{} {} {}", hex(&leaf.0[..4]), leaf.1, leaf.2)).collect::<Vec<String>>().join(", ");
                    return Err(format!("viable leaves: ours [{}], expected [{}]", show(&ours), show(&theirs)));
                }
            }
            "payload_timeliness_vote" | "payload_data_availability_vote" => {
                let root = root_of(value.get("block_root"))?;
                let said = store.payload_votes(&root).ok_or("the block of the payload votes is unknown")?;
                let size = store.config().ptc_size;
                let ours: Vec<Option<bool>> = (0..size).map(|at| said.get(at).copied().flatten().map(|said| if key == "payload_timeliness_vote" { said.present } else { said.available })).collect();
                same_votes(key, &ours, value)?;
            }
            _ => return Err(format!("unknown check {key}")),
        }
    }
    Ok(())
}

fn file(case: &Case, value: &Value) -> Result<Vec<u8>, String> {
    let name = value.text().ok_or("a file name is missing")?;
    case.ssz(name).ok_or_else(|| format!("no file {name}"))
}

fn step(case: &Case, world: &mut World, store: &mut Store, step: &Value) -> Result<Option<Step>, String> {
    if let Some(checks) = step.find("checks") {
        check(world, store, checks)?;
        return Ok(None);
    }
    let outcome = if let Some(tick) = step.find("tick") {
        let seconds = tick.number().ok_or("a tick without a time")?;
        match seconds.checked_mul(1000) {
            Some(time) => store.on_tick(time).map_err(refused),
            None => Err("the time is too large".into()),
        }
    } else if let Some(block) = step.find("block") {
        let signed = file(case, block)?;
        let columns = match step.find("columns") {
            Some(names) => Some(names.list().ok_or("columns are not a list")?.iter().map(|name| file(case, name)).collect::<Result<Vec<Vec<u8>>, String>>()?),
            None => None,
        };
        world.on_block(store, &signed, columns.as_deref())
    } else if let Some(attestation) = step.find("attestation") {
        world.on_attestation(store, &file(case, attestation)?, false)
    } else if let Some(slashing) = step.find("attester_slashing") {
        world.on_attester_slashing(store, &file(case, slashing)?)
    } else if let Some(envelope) = step.find("execution_payload") {
        world.on_envelope(store, &file(case, envelope)?)
    } else if let Some(message) = step.find("payload_attestation_message") {
        world.on_payload_message(store, &file(case, message)?)
    } else {
        return Err(format!("unknown step {:?}", step.pairs().iter().map(|pair| pair.0.as_str()).collect::<Vec<&str>>()));
    };
    Ok(Some(outcome))
}

fn run_steps(case: &Case, env: &Env) -> Step {
    let ctx = context(case, env)?;
    let forms = env.forms.clone();
    let state_bytes = case.ssz("anchor_state").ok_or("no anchor state")?;
    let mut state = load_state(&forms, &state_bytes)?;
    let block_bytes = case.ssz("anchor_block").ok_or("no anchor block")?;
    let block = views::parse_block(&forms, &block_bytes).map_err(reason)?;
    need(block.state_root == state.root(), "the anchor block is not of the anchor state")?;
    let (payload_hash, parent_payload_hash) = hashes(&forms, &block.body)?;
    let justified = point(&state, blob::CURRENT_JUSTIFIED);
    let finalized = point(&state, blob::FINALIZED);
    let anchor = Block {
        root: block.root,
        parent: block.parent_root,
        slot: block.slot,
        proposer: block.proposer_index,
        justified,
        finalized,
        unrealized_justified: justified,
        unrealized_finalized: finalized,
        payload_hash,
        parent_payload_hash,
        payload_validated: true,
        attester_slashings: 0,
    };
    let genesis_ms = state.scalar(scalar::GENESIS_TIME).checked_mul(1000).ok_or("the genesis time is too large")?;
    let mut store = Store::new(gloas_config(&forms, &ctx.config, &case.yaml("config.yaml")?), genesis_ms, &anchor, access::slot(&state)).map_err(refused)?;
    let mut world = World { forms: forms.clone(), ctx, blocks: BTreeMap::new(), targets: Vec::new(), recent: Vec::new(), cells: None, genesis_time: state.scalar(scalar::GENESIS_TIME) };
    world.blocks.insert(block.root, Known { parent: block.parent_root, payload_hash, parent_payload_hash, state: state_bytes, plain: plain_block(&forms, &block, Some(&state), gossiprules::chain::Status::Imported) });
    let steps = case.yaml("steps.yaml")?;
    for (number, each) in steps.list().ok_or("the steps are not a list")?.iter().enumerate() {
        let expected = each.get("valid").flag().unwrap_or(true);
        match step(case, &mut world, &mut store, each) {
            Err(fault) => return Err(format!("step {number}: {fault}")),
            Ok(None) => {}
            Ok(Some(Ok(()))) if expected => {}
            Ok(Some(Err(_))) if !expected => {}
            Ok(Some(Ok(()))) => return Err(format!("step {number}: accepted, but it must be refused")),
            Ok(Some(Err(fault))) => return Err(format!("step {number}: refused: {fault}")),
        }
    }
    Ok(())
}

pub fn run(case: &Case, env: &Env) -> Outcome {
    match run_steps(case, env) {
        Err(fault) => Outcome::Failed(fault),
        Ok(()) if case.text("steps.yaml").is_some_and(|steps| steps.contains(FOR_PROPOSERS)) => Outcome::NotCovered("the head a proposer builds on"),
        Ok(()) => Outcome::Passed,
    }
}
