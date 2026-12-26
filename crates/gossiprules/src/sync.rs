use bls12_381::g1::G1_INFINITY;
use bls12_381::g1::g1_add_affine;

use crate::chain::Chain;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::epochs::NO_VALIDATOR;
use crate::roots;
use crate::rules::DOMAIN_CONTRIBUTION_AND_PROOF;
use crate::rules::DOMAIN_SYNC_COMMITTEE;
use crate::rules::DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::view::key_of;
use crate::wire;

pub fn look_sync_message<C: Chain>(view: &View<C>, bytes: &[u8], subnet: u64) -> Look {
    let rules = view.rules;
    let clock = &rules.clock;
    let message = match wire::sync_message(bytes) {
        Some(message) => message,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    if view.seen.slot_forgotten(message.slot) {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    if view.seen.sync_message(message.slot, message.validator_index, subnet) {
        return Look::Done(Verdict::Ignore("already seen message from this validator for this slot and subnet"));
    }
    if !clock.is_current_slot(message.slot, view.now_ms) {
        return Look::Done(Verdict::Ignore("message is not for the current slot"));
    }
    let head = &view.known.head;
    if message.validator_index >= head.validator_count {
        return Look::Done(Verdict::Reject("validator index out of range"));
    }
    let size = rules.subcommittee_size();
    let members = head.sync_for(rules.config.preset.epochs_per_sync_committee_period, clock.epoch_of(message.slot.saturating_add(1)));
    let start = (subnet as u128) * (size as u128);
    if subnet >= rules.sync_subnets || start > u32::MAX as u128 || !members.holds(message.validator_index, start as usize, start as usize + size) {
        return Look::Done(Verdict::Reject("subnet_id is not valid for the validator"));
    }
    let reason = "invalid sync committee message signature";
    let key = match key_of(head, message.validator_index) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(reason)),
    };
    let domain = head.domain(&DOMAIN_SYNC_COMMITTEE, clock.epoch_of(message.slot));
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: roots::signing_root(&message.block_root, &domain), signature: wire::signature(message.signature, 0), reason: reason });
    claimed(Claim {
        sets: sets,
        cells: None,
        after_signatures: Verdict::Accept,
        after_cells: Verdict::Accept,
        mark: Mark::SyncMessage { slot: message.slot, validator: message.validator_index, subnet: subnet },
    })
}

pub fn look_contribution<C: Chain>(view: &View<C>, bytes: &[u8]) -> Look {
    let rules = view.rules;
    let clock = &rules.clock;
    let size = rules.subcommittee_size();
    let signed = match wire::signed_contribution(bytes, size) {
        Some(signed) => signed,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let bits = match wire::bitvector(signed.bits, size) {
        Some(bits) => bits,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    if view.seen.slot_forgotten(signed.slot) {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    if view.seen.contribution_covered(signed.slot, &signed.block_root, signed.subcommittee_index, &bits) {
        return Look::Done(Verdict::Ignore("already seen contribution for this data"));
    }
    if view.seen.contributor(signed.slot, signed.aggregator_index, signed.subcommittee_index) {
        return Look::Done(Verdict::Ignore("already seen contribution from this aggregator"));
    }
    if !clock.is_current_slot(signed.slot, view.now_ms) {
        return Look::Done(Verdict::Ignore("contribution is not for the current slot"));
    }
    if signed.subcommittee_index >= rules.sync_subnets {
        return Look::Done(Verdict::Reject("subcommittee index out of range"));
    }
    if bits.count() == 0 {
        return Look::Done(Verdict::Reject("contribution has no participants"));
    }
    let each = (size as u64) / rules.target_aggregators_per_sync_subcommittee;
    let modulo = if each == 0 { 1 } else { each };
    if roots::first_eight(signed.selection_proof) % modulo != 0 {
        return Look::Done(Verdict::Reject("validator is not selected as aggregator"));
    }
    let head = &view.known.head;
    if signed.aggregator_index >= head.validator_count {
        return Look::Done(Verdict::Reject("aggregator index out of range"));
    }
    let epoch = clock.epoch_of(signed.slot);
    let members = head.sync_for(rules.config.preset.epochs_per_sync_committee_period, clock.epoch_of(signed.slot.saturating_add(1)));
    let start = (signed.subcommittee_index as usize) * size;
    if !members.holds(signed.aggregator_index, start, start + size) {
        return Look::Done(Verdict::Reject("aggregator is not a member of the committee"));
    }
    let proof_reason = "invalid selection proof signature";
    let aggregator = match key_of(head, signed.aggregator_index) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(proof_reason)),
    };
    let zeros = &rules.zeros;
    let contribution = roots::contribution_root(zeros, signed.slot, &signed.block_root, signed.subcommittee_index, signed.bits, signed.contribution_signature);
    let message = roots::contribution_and_proof_root(zeros, signed.aggregator_index, &contribution, signed.selection_proof);
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(3);
    sets.push(SignatureSet {
        key: aggregator,
        message: roots::signing_root(&roots::selection_data_root(signed.slot, signed.subcommittee_index), &head.domain(&DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, epoch)),
        signature: wire::signature(signed.selection_proof, 0),
        reason: proof_reason,
    });
    sets.push(SignatureSet {
        key: aggregator,
        message: roots::signing_root(&message, &head.domain(&DOMAIN_CONTRIBUTION_AND_PROOF, epoch)),
        signature: wire::signature(signed.signature, 0),
        reason: "invalid aggregator signature",
    });
    let mut after_signatures = Verdict::Accept;
    let mut total = G1_INFINITY;
    let mut at: usize = 0;
    while at < size {
        if bits.get(at) {
            let member = if start + at < members.members.len() { members.members[start + at] } else { NO_VALIDATOR };
            match head.keys.point(member as u64) {
                Some(point) => total = g1_add_affine(&total, &point),
                None => after_signatures = Verdict::Reject("invalid aggregate signature"),
            }
        }
        at += 1;
    }
    if after_signatures.is_accept() {
        sets.push(SignatureSet {
            key: total,
            message: roots::signing_root(&signed.block_root, &head.domain(&DOMAIN_SYNC_COMMITTEE, epoch)),
            signature: wire::signature(signed.contribution_signature, 0),
            reason: "invalid aggregate signature",
        });
    }
    claimed(Claim {
        sets: sets,
        cells: None,
        after_signatures: after_signatures,
        after_cells: Verdict::Accept,
        mark: Mark::Contribution { slot: signed.slot, aggregator: signed.aggregator_index, block_root: signed.block_root, subcommittee: signed.subcommittee_index, bits: bits },
    })
}
