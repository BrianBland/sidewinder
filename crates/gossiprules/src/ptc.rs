use bls12_381::g1::G1Projective;

use crate::chain::Chain;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::roots;
use crate::rules::DOMAIN_PTC_ATTESTER;
use crate::verdict::Awaited;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::view::key_of;
use crate::wire;

pub const MESSAGE_BYTES: usize = 146;
pub const DATA_BYTES: usize = 42;

fn holds(members: &[u64], validator: u64) -> bool {
    let mut at: usize = 0;
    while at < members.len() {
        if members[at] == validator {
            return true;
        }
        at += 1;
    }
    false
}

const REASON: &str = "invalid payload attestation signature";

fn signed<C: Chain>(view: &View<C>, key: G1Projective, data: &[u8], bytes: &[u8], epoch: u64) -> Option<SignatureSet> {
    let rules = view.rules;
    let object = rules.forms.schema.root(rules.forms.payload_attestation_data?, data)?;
    Some(SignatureSet { key: key, message: roots::signing_root(&object, &view.known.head.domain(&DOMAIN_PTC_ATTESTER, epoch)), signature: wire::signature(&bytes[50..146], 0), reason: REASON })
}

pub fn look_payload_attestation<C: Chain>(view: &View<C>, bytes: &[u8]) -> Look {
    let rules = view.rules;
    let clock = &rules.clock;
    if bytes.len() != MESSAGE_BYTES {
        return Look::Done(Verdict::Reject(MALFORMED));
    }
    let validator = wire::number(bytes, 0);
    let data = &bytes[8..8 + DATA_BYTES];
    if data[40] > 1 || data[41] > 1 {
        return Look::Done(Verdict::Reject(MALFORMED));
    }
    let root = wire::root(data, 0);
    let slot = wire::number(data, 32);
    let epoch = clock.epoch_of(slot);
    if epoch < rules.config.gloas_fork_epoch {
        return Look::Done(Verdict::Reject("payload attestation's slot is pre-gloas"));
    }
    if view.seen.slot_forgotten(slot) {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    if view.seen.payload_attester(slot, validator) {
        return Look::Done(Verdict::Ignore("already seen payload attestation from this validator"));
    }
    if !clock.is_current_slot(slot, view.now_ms) {
        return Look::Done(Verdict::Ignore("payload attestation is not for the current slot"));
    }
    let block = view.known_block(&root, "payload attestation's block has not been seen", "payload attestation's block failed validation");
    if let Verdict::Wait(_, Awaited::Block(_)) = block {
        let head = &view.known.head;
        return match key_of(head, validator) {
            Some(key) => match signed(view, key, data, bytes, epoch) {
                Some(set) => {
                    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
                    sets.push(set);
                    Look::Claim(Claim { sets: sets, cells: None, after_signatures: block, after_cells: Verdict::Accept, mark: Mark::PayloadAttestation { slot: slot, validator: validator } })
                }
                None => Look::Done(Verdict::Reject(MALFORMED)),
            },
            None => Look::Done(block),
        };
    }
    if !block.is_accept() {
        return Look::Done(block);
    }
    if view.chain.slot(&root) != Some(slot) {
        return Look::Done(Verdict::Ignore("payload attestation's block is not at the assigned slot"));
    }
    let head = &view.known.head;
    if validator >= head.validator_count {
        return Look::Done(Verdict::Reject("validator index out of range"));
    }
    let members = match head.ptc_of(clock.slots_per_epoch, slot) {
        Some(members) => members,
        None => return Look::Done(Verdict::Ignore("the payload timeliness committee of the slot is not known")),
    };
    if !holds(members, validator) {
        return Look::Done(Verdict::Reject("validator is not in the payload timeliness committee"));
    }
    let key = match key_of(head, validator) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(REASON)),
    };
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    match signed(view, key, data, bytes, epoch) {
        Some(set) => sets.push(set),
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    }
    claimed(Claim { sets: sets, cells: None, after_signatures: Verdict::Accept, after_cells: Verdict::Accept, mark: Mark::PayloadAttestation { slot: slot, validator: validator } })
}
