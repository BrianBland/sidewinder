use statetransition::views;

use crate::chain::Chain;
use crate::chain::Payload;
use crate::chain::Status;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::roots;
use crate::rules::DOMAIN_BEACON_PROPOSER;
use crate::verdict::Awaited;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::view::key_of;
use crate::wire;

const UNSEEN: &str = "block's parent has not been seen";
const PROPOSER: &str = "block proposer_index does not match expected proposer";

pub struct Looked {
    pub look: Look,
    pub root: Option<[u8; 32]>,
}

fn done(verdict: Verdict) -> Looked {
    Looked { look: Look::Done(verdict), root: None }
}

pub fn look_block<C: Chain>(view: &View<C>, bytes: &[u8]) -> Looked {
    let rules = view.rules;
    let clock = &rules.clock;
    let forms = &rules.forms;
    let gloas = forms.fork.is_gloas();
    let (block, signature) = match views::parse_signed(forms, bytes) {
        Ok(found) => found,
        Err(_) => return done(Verdict::Reject(MALFORMED)),
    };
    let slot = block.slot;
    let epoch = clock.epoch_of(slot);
    let body = &block.body;
    if view.seen.final_forgotten(slot) {
        return done(Verdict::Ignore(TOO_OLD));
    }
    if view.seen.proposer_slot(slot, block.proposer_index) {
        return done(Verdict::Ignore("block is not the first valid block for this slot and proposer"));
    }
    if epoch >= rules.attester_slashings_disabled_epoch && !body.parts[views::BODY_ATTESTER_SLASHINGS].is_empty() {
        return done(Verdict::Reject("block contains attester slashings"));
    }
    if clock.is_future_slot(slot, view.now_ms) {
        return done(Verdict::Wait("block is from a future slot", Awaited::Slot(slot)));
    }
    if slot <= view.finalized_slot() {
        return done(Verdict::Ignore("block is not from a slot greater than the latest finalized slot"));
    }
    let parent = &block.parent_root;
    match view.chain.status(parent) {
        Status::Unknown => return done(Verdict::Wait(UNSEEN, Awaited::Block(*parent))),
        Status::Pending => return done(Verdict::Wait(UNSEEN, Awaited::Import(*parent))),
        Status::Failed => {
            if gloas {
                return done(Verdict::Reject("block's parent is invalid"));
            }
            if view.chain.payload(parent) == Payload::NotValidated {
                return done(Verdict::Reject("block's parent is invalid and its payload is optimistic"));
            }
            return done(Verdict::Ignore("block's parent is invalid and its payload is processed"));
        }
        Status::Imported => {}
    }
    if !gloas && view.chain.payload(parent) == Payload::Invalidated {
        return done(Verdict::Ignore("block's parent is valid and its payload is invalid"));
    }
    let head = &view.known.head;
    if block.proposer_index >= head.validator_count {
        return done(Verdict::Reject("proposer index out of range"));
    }
    let reason = "invalid proposer signature";
    let key = match key_of(head, block.proposer_index) {
        Some(key) => key,
        None => return done(Verdict::Reject(reason)),
    };
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: roots::signing_root(&block.root, &head.domain(&DOMAIN_BEACON_PROPOSER, epoch)), signature: signature, reason: reason });
    let after = if gloas { crate::gloas::after_block(view, &block) } else { after_fulu(view, &block) };
    Looked {
        look: claimed(Claim { sets: sets, cells: None, after_signatures: after, after_cells: Verdict::Accept, mark: Mark::Block { slot: slot, proposer: block.proposer_index } }),
        root: Some(block.root),
    }
}

pub fn lineage<C: Chain>(view: &View<C>, slot: u64, parent: &[u8; 32], higher: &'static str, finalized: &'static str) -> Verdict {
    match view.chain.slot(parent) {
        Some(parent_slot) => {
            if slot <= parent_slot {
                return Verdict::Reject(higher);
            }
        }
        None => return Verdict::Reject(higher),
    }
    if !view.finalized_above(parent) {
        return Verdict::Reject(finalized);
    }
    Verdict::Accept
}

pub fn expected_proposer<C: Chain>(view: &View<C>, slot: u64, parent: &[u8; 32], proposer: u64, reason: &'static str) -> Verdict {
    match view.proposer(parent, slot) {
        Ok(expected) => if expected == proposer { Verdict::Accept } else { Verdict::Reject(reason) },
        Err(awaited) => Verdict::Wait("the proposers of the epoch are not known", awaited),
    }
}

fn after_fulu<C: Chain>(view: &View<C>, block: &views::Block) -> Verdict {
    let rules = view.rules;
    let body = &block.body;
    let payload = body.parts[views::FULU_BODY_PAYLOAD].of(body.bytes);
    let parts = match rules.forms.schema.fields(rules.forms.payload, payload) {
        Some(parts) => parts,
        None => return Verdict::Reject(MALFORMED),
    };
    if (wire::number(parts[views::PAYLOAD_TIMESTAMP].of(payload), 0) as u128) != rules.seconds_at(block.slot) {
        return Verdict::Reject("incorrect execution payload timestamp");
    }
    let line = lineage(view, block.slot, &block.parent_root, "block is not from a higher slot than its parent", "finalized checkpoint is not an ancestor of block");
    if !line.is_accept() {
        return line;
    }
    let commitments = (body.parts[views::FULU_BODY_COMMITMENTS].len() / 48) as u64;
    if commitments > rules.config.max_blobs_per_block(rules.clock.epoch_of(block.slot)) {
        return Verdict::Reject("too many blob kzg commitments");
    }
    expected_proposer(view, block.slot, &block.parent_root, block.proposer_index, PROPOSER)
}
