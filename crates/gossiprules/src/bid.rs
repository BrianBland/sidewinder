use beacon::signature::public_key;
use beaconstate::Forms;
use bls12_381::g1::g1_from_affine;
use statetransition::views;

use crate::chain::Chain;
use crate::chain::Live;
use crate::chain::Status;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::clock::start_ms;
use crate::gloas::BID_EXECUTION_PAYMENT;
use crate::gloas::BID_GAS_LIMIT;
use crate::gloas::signed_bid;
use crate::roots;
use crate::rules::DOMAIN_BEACON_BUILDER;
use crate::rules::FAR_FUTURE_EPOCH;
use crate::verdict::Awaited;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::wire;
use crate::wire::KEY_BYTES;

pub const PAYLOAD_BUILDER_VERSION: u8 = 0;
pub const ETH_TO_GWEI: u64 = 1_000_000_000;
pub const BUILDER_EXIT_BYTES: usize = 68;

pub fn gas_limit_fits(parent: u64, offered: u64, target: u64) -> bool {
    let step = (parent / 1024).saturating_sub(1);
    let least = parent - step;
    let most = parent.saturating_add(step);
    if target < least {
        return offered == least;
    }
    if target > most {
        return offered == most;
    }
    offered == target
}

pub fn fits_head<C: Chain>(view: &View<C>, slot: u64, parent_root: &[u8; 32], parent_hash: &[u8; 32]) -> bool {
    let chain = view.chain;
    let head = chain.head();
    let head_bid = match chain.bid(&head) {
        Some(bid) => bid,
        None => return false,
    };
    let head_slot = match chain.slot(&head) {
        Some(slot) => slot,
        None => return false,
    };
    let on_parent_payload = *parent_hash == head_bid.parent_block_hash;
    if chain.parent(&head) == Some(*parent_root) && on_parent_payload {
        return head_slot.checked_add(1) == Some(slot) && (chain.head_late() || chain.head_equivocation());
    }
    if *parent_root != head {
        return false;
    }
    if chain.head_builds_on_full(slot) {
        return *parent_hash == head_bid.block_hash;
    }
    on_parent_payload
}

fn exits_hold(exits: &[u8], key: &[u8; 48], address: &[u8; 20]) -> bool {
    let mut at: usize = 0;
    while at + BUILDER_EXIT_BYTES <= exits.len() {
        if exits[at..at + 20] == address[..] && exits[at + 20..at + 68] == key[..] {
            return true;
        }
        at += BUILDER_EXIT_BYTES;
    }
    false
}

pub fn wanted(forms: &Forms, bytes: &[u8]) -> Option<([u8; 32], u64)> {
    let bid = signed_bid(forms, bytes)?;
    Some((wire::root(bid.parts[views::BID_PARENT_ROOT], 0), wire::number(bid.parts[views::BID_SLOT], 0)))
}

pub fn look_bid<C: Chain, L: Live>(view: &View<C>, live: &L, bytes: &[u8]) -> Look {
    let rules = view.rules;
    let clock = &rules.clock;
    let forms = &rules.forms;
    let bid = match signed_bid(forms, bytes) {
        Some(bid) => bid,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let parts = &bid.parts;
    let parent_hash = wire::root(parts[views::BID_PARENT_HASH], 0);
    let parent_root = wire::root(parts[views::BID_PARENT_ROOT], 0);
    let block_hash = wire::root(parts[views::BID_BLOCK_HASH], 0);
    let slot = wire::number(parts[views::BID_SLOT], 0);
    let value = wire::number(parts[views::BID_VALUE], 0);
    let builder_index = wire::number(parts[views::BID_BUILDER_INDEX], 0);
    if let Some(best) = view.seen.best_bid(slot, &parent_hash, &parent_root) {
        if value <= best {
            return Look::Done(Verdict::Ignore("bid is not the highest value bid seen for this slot and parent"));
        }
    }
    if !clock.is_current_or_next_slot(slot, view.now_ms) {
        return Look::Done(Verdict::Ignore("bid's slot is not the current or next slot"));
    }
    if view.seen.slot_forgotten(slot) {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    let early = "bid is received before the payload attestation deadline";
    if slot == 0 {
        return Look::Done(Verdict::Ignore(early));
    }
    let due = (rules.payload_attestation_due_bps as u128) * (clock.slot_ms as u128) / 10_000;
    if (view.now_ms as u128) < start_ms(clock.genesis_ms, clock.slot_ms, (slot - 1) as u128) + due {
        return Look::Done(Verdict::Ignore(early));
    }
    if wire::number(parts[BID_EXECUTION_PAYMENT], 0) != 0 {
        return Look::Done(Verdict::Reject("bid's execution payment must be zero"));
    }
    if block_hash == parent_hash {
        return Look::Done(Verdict::Reject("bid's block hash equals its parent block hash"));
    }
    let epoch = clock.epoch_of(slot);
    if (parts[views::BID_COMMITMENTS].len() / KEY_BYTES) as u64 > rules.config.max_blobs_per_block(epoch) {
        return Look::Done(Verdict::Reject("too many blob kzg commitments"));
    }
    let status = view.chain.status(&parent_root);
    let parent_slot = match view.chain.slot(&parent_root) {
        Some(parent_slot) => parent_slot,
        None => return Look::Done(Verdict::Wait("bid's parent block root is not a known beacon block", Awaited::Block(parent_root))),
    };
    if status == Status::Unknown {
        return Look::Done(Verdict::Wait("bid's parent block root is not a known beacon block", Awaited::Block(parent_root)));
    }
    if slot <= parent_slot {
        return Look::Done(Verdict::Reject("bid's slot is not higher than its parent's slot"));
    }
    let unavailable = "bid's parent block post-state is unavailable";
    match status {
        Status::Imported => {}
        Status::Failed => return Look::Done(Verdict::Ignore(unavailable)),
        _ => return Look::Done(Verdict::Wait(unavailable, Awaited::Import(parent_root))),
    }
    let after = match view.chain.after(&parent_root) {
        Some(after) => after,
        None => return Look::Done(Verdict::Wait(unavailable, Awaited::Import(parent_root))),
    };
    if epoch > clock.epoch_of(parent_slot).saturating_add(1) {
        return Look::Done(Verdict::Ignore("bid's slot is past the parent's proposer lookahead"));
    }
    let dependent = view.chain.decision(&parent_root, clock.decision_slot(epoch));
    let wish = match view.seen.preference(slot, &dependent) {
        Some(wish) => wish,
        None => return Look::Done(Verdict::Ignore("matching proposer preferences have not been seen")),
    };
    if parts[views::BID_FEE_RECIPIENT] != wish.fee_recipient.as_slice() {
        return Look::Done(Verdict::Ignore("bid's fee recipient does not match the proposer's preference"));
    }
    let parent_gas_limit = match view.seen.payload_gas_limit(&parent_hash) {
        Some(limit) => limit,
        None => return Look::Done(Verdict::Ignore("bid's parent block hash is not a known execution payload")),
    };
    if !gas_limit_fits(parent_gas_limit, wire::number(parts[BID_GAS_LIMIT], 0), wish.gas_limit) {
        return Look::Done(Verdict::Ignore("bid's gas limit is not compatible with the proposer's target"));
    }
    if !fits_head(view, slot, &parent_root, &parent_hash) {
        return Look::Done(Verdict::Ignore("bid is not compatible with the current head branch"));
    }
    if wire::root(parts[views::BID_PREV_RANDAO], 0) != after.randao {
        return Look::Done(Verdict::Reject("bid's previous randao is incorrect"));
    }
    let builder = match live.builder(builder_index) {
        Some(builder) => builder,
        None => return Look::Done(Verdict::Reject("builder index out of range")),
    };
    if builder.version != PAYLOAD_BUILDER_VERSION {
        return Look::Done(Verdict::Reject("builder is not a payload builder"));
    }
    if builder.deposit_epoch >= live.finalized_epoch() || builder.withdrawable_epoch != FAR_FUTURE_EPOCH {
        return Look::Done(Verdict::Reject("builder is not active"));
    }
    let pending = live.builder_pending(builder_index);
    let limit = builder.balance.saturating_sub(pending) / ETH_TO_GWEI;
    if view.seen.bid_count(slot, &parent_hash, &parent_root, builder_index) >= limit {
        return Look::Done(Verdict::Ignore("builder has reached its bid limit for this slot and parent"));
    }
    let least = rules.config.preset.min_deposit_amount.saturating_add(pending);
    if builder.balance < least || builder.balance - least < value {
        return Look::Done(Verdict::Ignore("builder cannot cover bid value"));
    }
    if parent_hash == after.bid_block_hash {
        match view.chain.builder_exits(&parent_root) {
            Some(exits) => {
                if exits_hold(exits, &builder.key, &builder.address) {
                    return Look::Done(Verdict::Ignore("builder may exit"));
                }
            }
            None => return Look::Done(Verdict::Wait("bid's parent block hash is not a known execution payload", Awaited::Payload(parent_root))),
        }
    }
    let reason = "invalid bid signature";
    let key = match public_key(builder.key.as_slice()) {
        Some(point) => g1_from_affine(&point),
        None => return Look::Done(Verdict::Reject(reason)),
    };
    let form = match forms.bid {
        Some(form) => form,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let object = match forms.schema.root(form, bid.message) {
        Some(object) => object,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let domain = view.known.head.domain(&DOMAIN_BEACON_BUILDER, epoch);
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: roots::signing_root(&object, &domain), signature: wire::signature(bid.signature, 0), reason: reason });
    claimed(Claim {
        sets: sets,
        cells: None,
        after_signatures: Verdict::Accept,
        after_cells: Verdict::Accept,
        mark: Mark::Bid { slot: slot, parent_hash: parent_hash, parent_root: parent_root, builder: builder_index, value: value, limit: limit },
    })
}
