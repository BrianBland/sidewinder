use bls12_381::g1::G1Projective;

use crate::chain::Chain;
use crate::chain::Payload;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::clock::subnet_of_committee;
use crate::epochs::Committees;
use crate::epochs::Epochs;
use crate::roots;
use crate::rules::DOMAIN_AGGREGATE_AND_PROOF;
use crate::rules::DOMAIN_BEACON_ATTESTER;
use crate::rules::DOMAIN_SELECTION_PROOF;
use crate::verdict::Awaited;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::view::key_of;
use crate::wire;
use crate::wire::Data;
use crate::wire::SingleAttestation;
use crate::wire::SignedAggregate;
use crate::wire::Bits;

const UNSEEN: &str = "block being voted for has not been seen";
const FAILED: &str = "block being voted for failed validation";
const MISMATCH: &str = "attestation epoch does not match target epoch";
const TARGET: &str = "target block is not an ancestor of LMD vote block";
const FINALIZED: &str = "finalized checkpoint is not an ancestor of block";

fn contains(members: &[u32], validator: u64) -> bool {
    let mut at: usize = 0;
    while at < members.len() {
        if members[at] as u64 == validator {
            return true;
        }
        at += 1;
    }
    false
}

fn timely<C: Chain>(view: &View<C>, data: &Data, future: &'static str, window: &'static str) -> Verdict {
    let clock = &view.rules.clock;
    if clock.is_future_slot(data.slot, view.now_ms) {
        return Verdict::Wait(future, Awaited::Slot(data.slot));
    }
    if !clock.is_current_or_previous_epoch(clock.epoch_of(data.slot), view.now_ms) {
        return Verdict::Ignore(window);
    }
    if data.target_epoch != clock.epoch_of(data.slot) {
        return Verdict::Reject(MISMATCH);
    }
    Verdict::Accept
}

fn without_shuffling<C: Chain>(view: &View<C>, data: &Data, awaited: Awaited, future: &'static str, window: &'static str) -> Verdict {
    let timing = timely(view, data, future, window);
    if !timing.is_accept() {
        return timing;
    }
    Verdict::Wait("the committees of the epoch are not known", awaited)
}

fn parked(block: &Verdict) -> bool {
    match block {
        Verdict::Wait(_, _) => true,
        _ => false,
    }
}

fn asked_of_nobody(block: &Verdict) -> bool {
    match block {
        Verdict::Wait(_, Awaited::Block(_)) => true,
        _ => false,
    }
}

fn waiting(sets: Vec<SignatureSet>, block: Verdict, mark: Mark) -> Look {
    if sets.is_empty() || !asked_of_nobody(&block) {
        return Look::Done(block);
    }
    Look::Claim(Claim { sets: sets, cells: None, after_signatures: block, after_cells: Verdict::Accept, mark: mark })
}

fn after<C: Chain>(view: &View<C>, data: &Data) -> Verdict {
    match view.checkpoint_block(&data.block_root, data.target_epoch) {
        Some(found) => {
            if found != data.target_root {
                return Verdict::Reject(TARGET);
            }
        }
        None => return Verdict::Reject(TARGET),
    }
    if !view.finalized_above(&data.block_root) {
        return Verdict::Ignore(FINALIZED);
    }
    if view.rules.forms.fork.is_gloas() {
        return payload_status(view, data);
    }
    Verdict::Accept
}

fn payload_status<C: Chain>(view: &View<C>, data: &Data) -> Verdict {
    let root = &data.block_root;
    if view.chain.slot(root) == Some(data.slot) && data.index != 0 {
        return Verdict::Reject("same-slot attestation must attest with index 0");
    }
    if data.index != 1 {
        return Verdict::Accept;
    }
    if !view.chain.payload_seen(root) {
        return Verdict::Wait("execution payload envelope has not been seen", Awaited::Payload(*root));
    }
    match view.chain.payload(root) {
        Payload::NotValidated => Verdict::Ignore("attested payload is optimistic"),
        Payload::Invalidated => Verdict::Reject("attested payload is invalid"),
        Payload::Valid => Verdict::Accept,
    }
}

fn index_fault<C: Chain>(view: &View<C>, data: &Data, zero: &'static str, small: &'static str) -> Option<&'static str> {
    if view.rules.forms.fork.is_gloas() {
        if data.index > 1 { Some(small) } else { None }
    } else if data.index != 0 {
        Some(zero)
    } else {
        None
    }
}

fn vote_before_its_block<C: Chain>(view: &View<C>, message: &SingleAttestation, subnet: u64, block: Verdict, future: &'static str, window: &'static str, reason: &'static str) -> Look {
    let rules = view.rules;
    let clock = &rules.clock;
    let data = &message.data;
    let held = view.known.only(data.target_epoch);
    if let Some((_, committees)) = held {
        let per_slot = committees.per_slot();
        if message.committee_index >= per_slot {
            return Look::Done(Verdict::Reject("committee index out of range"));
        }
        if subnet_of_committee(per_slot, data.slot % clock.slots_per_epoch, message.committee_index, rules.attestation_subnets) != Some(subnet) {
            return Look::Done(Verdict::Reject("attestation is for wrong subnet"));
        }
    }
    let timing = timely(view, data, future, window);
    if !timing.is_accept() {
        return Look::Done(timing);
    }
    if let Some((_, committees)) = held {
        let members = match committees.committee(clock.slots_per_epoch, data.slot, message.committee_index) {
            Some(members) => members,
            None => return Look::Done(Verdict::Reject("committee index out of range")),
        };
        if !contains(members, message.attester_index) {
            return Look::Done(Verdict::Reject("attester is not a member of the committee"));
        }
    }
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    if asked_of_nobody(&block) {
        let head = &view.known.head;
        if let Some(key) = key_of(head, message.attester_index) {
            let object = roots::data_root(&rules.zeros, data.bytes);
            let signed = roots::signing_root(&object, &head.domain(&DOMAIN_BEACON_ATTESTER, data.target_epoch));
            sets.push(SignatureSet { key: key, message: signed, signature: wire::signature(message.signature, 0), reason: reason });
        }
    }
    waiting(sets, block, Mark::Attestation { epoch: data.target_epoch, validator: message.attester_index })
}

pub fn look_attestation<C: Chain>(view: &View<C>, bytes: &[u8], subnet: u64) -> Look {
    let rules = view.rules;
    let clock = &rules.clock;
    let message = match wire::single_attestation(bytes) {
        Some(message) => message,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let data = &message.data;
    if view.seen.epoch_forgotten(data.target_epoch) {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    if view.seen.attester(data.target_epoch, message.attester_index) {
        return Look::Done(Verdict::Ignore("already seen attestation for this epoch and validator"));
    }
    if let Some(fault) = index_fault(view, data, "attestation data index is non-zero", "attestation data index must be 0 or 1") {
        return Look::Done(Verdict::Reject(fault));
    }
    let block = view.known_block(&data.block_root, UNSEEN, FAILED);
    let future = "attestation slot is from a future slot";
    let window = "attestation epoch is not current or previous epoch";
    let reason = "invalid attestation signature";
    if parked(&block) {
        return vote_before_its_block(view, &message, subnet, block, future, window, reason);
    }
    if !block.is_accept() {
        return Look::Done(block);
    }
    let (epochs, committees): (&Epochs, &Committees) = match view.committees(&data.block_root, data.target_epoch) {
        Ok(found) => found,
        Err(awaited) => return Look::Done(without_shuffling(view, data, awaited, future, window)),
    };
    let per_slot = committees.per_slot();
    if message.committee_index >= per_slot {
        return Look::Done(Verdict::Reject("committee index out of range"));
    }
    if subnet_of_committee(per_slot, data.slot % clock.slots_per_epoch, message.committee_index, rules.attestation_subnets) != Some(subnet) {
        return Look::Done(Verdict::Reject("attestation is for wrong subnet"));
    }
    if clock.is_future_slot(data.slot, view.now_ms) {
        return Look::Done(Verdict::Wait(future, Awaited::Slot(data.slot)));
    }
    if !clock.is_current_or_previous_epoch(clock.epoch_of(data.slot), view.now_ms) {
        return Look::Done(Verdict::Ignore(window));
    }
    if data.target_epoch != clock.epoch_of(data.slot) {
        return Look::Done(Verdict::Reject(MISMATCH));
    }
    let members = match committees.committee(clock.slots_per_epoch, data.slot, message.committee_index) {
        Some(members) => members,
        None => return Look::Done(Verdict::Reject("committee index out of range")),
    };
    if !contains(members, message.attester_index) {
        return Look::Done(Verdict::Reject("attester is not a member of the committee"));
    }
    let key = match key_of(epochs, message.attester_index) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(reason)),
    };
    let object = roots::data_root(&rules.zeros, data.bytes);
    let signed = roots::signing_root(&object, &epochs.domain(&DOMAIN_BEACON_ATTESTER, data.target_epoch));
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: signed, signature: wire::signature(message.signature, 0), reason: reason });
    claimed(Claim {
        sets: sets,
        cells: None,
        after_signatures: after(view, data),
        after_cells: Verdict::Accept,
        mark: Mark::Attestation { epoch: data.target_epoch, validator: message.attester_index },
    })
}

const PROOF: &str = "invalid selection proof signature";

fn aggregator_sets<C: Chain>(view: &View<C>, epochs: &Epochs, signed: &SignedAggregate, object: &[u8; 32], aggregator: G1Projective) -> Option<Vec<SignatureSet>> {
    let rules = view.rules;
    let data = &signed.aggregate.data;
    let message = match rules.aggregate_and_proof {
        Some(form) => rules.forms.schema.root(form, signed.message)?,
        None => {
            let whole = roots::attestation_root(&rules.zeros, &signed.aggregate, object, rules.bit_depth);
            roots::aggregate_and_proof_root(&rules.zeros, signed.aggregator_index, &whole, signed.selection_proof)
        }
    };
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(3);
    sets.push(SignatureSet {
        key: aggregator,
        message: roots::signing_root(&roots::chunk_of(data.slot), &epochs.domain(&DOMAIN_SELECTION_PROOF, data.target_epoch)),
        signature: wire::signature(signed.selection_proof, 0),
        reason: PROOF,
    });
    sets.push(SignatureSet {
        key: aggregator,
        message: roots::signing_root(&message, &epochs.domain(&DOMAIN_AGGREGATE_AND_PROOF, data.target_epoch)),
        signature: wire::signature(signed.signature, 0),
        reason: "invalid aggregator signature",
    });
    Some(sets)
}

fn aggregate_before_its_block<C: Chain>(view: &View<C>, signed: &SignedAggregate, index: u64, bits: Option<Bits>, block: Verdict, future: &'static str, window: &'static str) -> Look {
    let data = &signed.aggregate.data;
    let timing = timely(view, data, future, window);
    if !timing.is_accept() {
        return Look::Done(timing);
    }
    let bits = match bits {
        Some(bits) => bits,
        None => return Look::Done(Verdict::Reject("aggregation bits length does not match committee size")),
    };
    if bits.count() == 0 {
        return Look::Done(Verdict::Reject("aggregate has no participants"));
    }
    if !asked_of_nobody(&block) {
        return Look::Done(block);
    }
    let head: &Epochs = &view.known.head;
    let aggregator = match key_of(head, signed.aggregator_index) {
        Some(key) => key,
        None => return Look::Done(block),
    };
    let object = roots::data_root(&view.rules.zeros, data.bytes);
    let mut held = [0u8; 128];
    held.copy_from_slice(data.bytes);
    match aggregator_sets(view, head, signed, &object, aggregator) {
        Some(sets) => waiting(sets, block, Mark::Aggregate { epoch: data.target_epoch, aggregator: signed.aggregator_index, data: held, committee: index, bits: bits }),
        None => Look::Done(Verdict::Reject(MALFORMED)),
    }
}

pub fn look_aggregate<C: Chain>(view: &View<C>, bytes: &[u8]) -> Look {
    let rules = view.rules;
    let clock = &rules.clock;
    let preset = &rules.config.preset;
    let signed = match wire::signed_aggregate(bytes, preset.max_committees_per_slot as usize, rules.bit_limit()) {
        Some(signed) => signed,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let aggregate = &signed.aggregate;
    let data = &aggregate.data;
    if let Some(fault) = index_fault(view, data, "aggregate data index is non-zero", "aggregate data index must be 0 or 1") {
        return Look::Done(Verdict::Reject(fault));
    }
    let one = "aggregate committee bits must specify exactly one committee";
    let chosen = match wire::bitvector(aggregate.committee_bits, preset.max_committees_per_slot as usize) {
        Some(chosen) => chosen,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    if chosen.count() != 1 {
        return Look::Done(Verdict::Reject(one));
    }
    let mut index: u64 = 0;
    while !chosen.get(index as usize) {
        index += 1;
    }
    if view.seen.epoch_forgotten(data.target_epoch) {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    let bits = wire::bits_of(aggregate.bits, aggregate.bit_count);
    if let Some(bits) = &bits {
        if view.seen.aggregate_covered(data.target_epoch, data.bytes, index, bits) {
            return Look::Done(Verdict::Ignore("already seen aggregate for this data"));
        }
    }
    if view.seen.aggregator(data.target_epoch, signed.aggregator_index) {
        return Look::Done(Verdict::Ignore("already seen aggregate for this epoch and aggregator"));
    }
    let block = view.known_block(&data.block_root, UNSEEN, FAILED);
    let early = parked(&block);
    if !early && !block.is_accept() {
        return Look::Done(block);
    }
    let future = "aggregate slot is from a future slot";
    let window = "aggregate epoch is not current or previous epoch";
    let found: Option<(&Epochs, &Committees)> = if early {
        view.known.only(data.target_epoch)
    } else {
        match view.committees(&data.block_root, data.target_epoch) {
            Ok(found) => Some(found),
            Err(awaited) => return Look::Done(without_shuffling(view, data, awaited, future, window)),
        }
    };
    let (epochs, committees): (&Epochs, &Committees) = match found {
        Some(found) => found,
        None => return aggregate_before_its_block(view, &signed, index, bits, block, future, window),
    };
    if index >= committees.per_slot() {
        return Look::Done(Verdict::Reject("committee index out of range"));
    }
    let timing = timely(view, data, future, window);
    if !timing.is_accept() {
        return Look::Done(timing);
    }
    let members = match committees.committee(clock.slots_per_epoch, data.slot, index) {
        Some(members) => members,
        None => return Look::Done(Verdict::Reject("committee index out of range")),
    };
    let bits = match bits {
        Some(bits) => bits,
        None => return Look::Done(Verdict::Reject("aggregation bits length does not match committee size")),
    };
    if bits.len as usize != members.len() {
        return Look::Done(Verdict::Reject("aggregation bits length does not match committee size"));
    }
    if bits.count() == 0 {
        return Look::Done(Verdict::Reject("aggregate has no participants"));
    }
    let each = (members.len() as u64) / rules.target_aggregators_per_committee;
    let modulo = if each == 0 { 1 } else { each };
    if roots::first_eight(signed.selection_proof) % modulo != 0 {
        return Look::Done(Verdict::Reject("validator is not selected as aggregator"));
    }
    if !contains(members, signed.aggregator_index) {
        return Look::Done(Verdict::Reject("aggregator is not a member of the committee"));
    }
    if early && !asked_of_nobody(&block) {
        return Look::Done(block);
    }
    let aggregator = match key_of(epochs, signed.aggregator_index) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(PROOF)),
    };
    let object = roots::data_root(&rules.zeros, data.bytes);
    let mut sets = match aggregator_sets(view, epochs, &signed, &object, aggregator) {
        Some(sets) => sets,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let mut after_signatures = if early { block } else { after(view, data) };
    match epochs.key_sum(members, &bits, committees.sum(clock.slots_per_epoch, data.slot, index)) {
        Some(sum) => sets.push(SignatureSet {
            key: sum,
            message: roots::signing_root(&object, &epochs.domain(&DOMAIN_BEACON_ATTESTER, data.target_epoch)),
            signature: wire::signature(aggregate.signature, 0),
            reason: "invalid aggregate signature",
        }),
        None => {
            if !early {
                after_signatures = Verdict::Reject("invalid aggregate signature");
            }
        }
    }
    let mut held = [0u8; 128];
    held.copy_from_slice(data.bytes);
    let mark = Mark::Aggregate { epoch: data.target_epoch, aggregator: signed.aggregator_index, data: held, committee: index, bits: bits };
    if early {
        return waiting(sets, after_signatures, mark);
    }
    claimed(Claim { sets: sets, cells: None, after_signatures: after_signatures, after_cells: Verdict::Accept, mark: mark })
}
