use beacon::signature::public_key;
use bls12_381::g1::G1Projective;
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
use crate::roots;
use crate::rules::DOMAIN_BEACON_BUILDER;
use crate::rules::Rules;
use crate::seen::EnvelopeSeen;
use crate::verdict::Awaited;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::view::key_of;
use crate::wire;

pub const SELF_BUILD: u64 = u64::MAX;
pub const MIN_TRANSACTION_GAS: u64 = 4096;
pub const PAYLOAD_FIELDS: usize = 19;
pub const REQUEST_FIELDS: usize = 5;
pub const REQUEST_BUILDER_EXITS: usize = 4;
pub const PAYLOAD_FEE_RECIPIENT: usize = 1;
pub const PAYLOAD_STATE_ROOT: usize = 2;
pub const PAYLOAD_RECEIPTS_ROOT: usize = 3;
pub const PAYLOAD_LOGS_BLOOM: usize = 4;
pub const PAYLOAD_BLOCK_NUMBER: usize = 6;
pub const PAYLOAD_GAS_USED: usize = 8;
pub const PAYLOAD_BASE_FEE: usize = 11;
pub const PAYLOAD_BLOB_GAS_USED: usize = 15;
pub const PAYLOAD_EXCESS_BLOB_GAS: usize = 16;
pub const PAYLOAD_SLOT_NUMBER: usize = 18;

pub struct Envelope<'a> {
    pub message: &'a [u8],
    pub signature: &'a [u8],
    pub payload_bytes: &'a [u8],
    pub payload: Vec<&'a [u8]>,
    pub requests: &'a [u8],
    pub builder_index: u64,
    pub block_root: [u8; 32],
    pub parent_root: [u8; 32],
    pub slot: u64,
}

pub fn envelope<'a>(rules: &Rules, bytes: &'a [u8]) -> Option<Envelope<'a>> {
    let forms = &rules.forms;
    let signed_form = forms.signed_envelope?;
    let form = forms.envelope?;
    let outer = match views::parts(&forms.schema, signed_form, bytes) {
        Ok(outer) => outer,
        Err(_) => return None,
    };
    if outer.len() != 2 || outer[1].len() != 96 {
        return None;
    }
    let parts = match views::parts(&forms.schema, form, outer[0]) {
        Ok(parts) => parts,
        Err(_) => return None,
    };
    if parts.len() != 5 || parts[2].len() != 8 || parts[3].len() != 32 || parts[4].len() != 32 {
        return None;
    }
    let payload = match views::parts(&forms.schema, forms.payload, parts[0]) {
        Ok(payload) => payload,
        Err(_) => return None,
    };
    if payload.len() != PAYLOAD_FIELDS {
        return None;
    }
    let slot = wire::number(payload[PAYLOAD_SLOT_NUMBER], 0);
    Some(Envelope {
        message: outer[0],
        signature: outer[1],
        payload_bytes: parts[0],
        payload: payload,
        requests: parts[1],
        builder_index: wire::number(parts[2], 0),
        block_root: wire::root(parts[3], 0),
        parent_root: wire::root(parts[4], 0),
        slot: slot,
    })
}

pub fn builder_exits<'a>(rules: &Rules, sent: &Envelope<'a>) -> Option<&'a [u8]> {
    let parts = match views::parts(&rules.forms.schema, rules.forms.requests, sent.requests) {
        Ok(parts) => parts,
        Err(_) => return None,
    };
    if parts.len() != REQUEST_FIELDS || parts[REQUEST_BUILDER_EXITS].len() % 68 != 0 {
        return None;
    }
    Some(parts[REQUEST_BUILDER_EXITS])
}

fn fixed_parts(payload: &[&[u8]]) -> bool {
    payload[views::PAYLOAD_PARENT_HASH].len() == 32
        && payload[PAYLOAD_FEE_RECIPIENT].len() == 20
        && payload[PAYLOAD_STATE_ROOT].len() == 32
        && payload[PAYLOAD_RECEIPTS_ROOT].len() == 32
        && payload[PAYLOAD_LOGS_BLOOM].len() == 256
        && payload[views::PAYLOAD_PREV_RANDAO].len() == 32
        && payload[PAYLOAD_BLOCK_NUMBER].len() == 8
        && payload[views::PAYLOAD_GAS_LIMIT].len() == 8
        && payload[PAYLOAD_GAS_USED].len() == 8
        && payload[views::PAYLOAD_TIMESTAMP].len() == 8
        && payload[PAYLOAD_BASE_FEE].len() == 32
        && payload[views::PAYLOAD_BLOCK_HASH].len() == 32
        && payload[PAYLOAD_BLOB_GAS_USED].len() == 8
        && payload[PAYLOAD_EXCESS_BLOB_GAS].len() == 8
        && payload[PAYLOAD_SLOT_NUMBER].len() == 8
}

pub fn signer<C: Chain, L: Live>(view: &View<C>, live: &L, builder_index: u64, proposer: u64) -> Option<G1Projective> {
    if builder_index == SELF_BUILD {
        return key_of(&view.known.head, proposer);
    }
    let builder = live.builder(builder_index)?;
    let point = public_key(builder.key.as_slice())?;
    Some(g1_from_affine(&point))
}

pub fn chain_checks<C: Chain, L: Live>(view: &View<C>, live: &L, sent: &Envelope) -> Result<Claim, Verdict> {
    let rules = view.rules;
    let forms = &rules.forms;
    let root = &sent.block_root;
    let payload = &sent.payload;
    if !fixed_parts(payload.as_slice()) {
        return Err(Verdict::Reject(MALFORMED));
    }
    let unseen = "envelope's block has not been seen";
    let block_slot = match view.chain.slot(root) {
        Some(slot) => slot,
        None => return Err(Verdict::Wait(unseen, Awaited::Block(*root))),
    };
    let bid = match view.chain.bid(root) {
        Some(bid) => bid,
        None => return Err(Verdict::Wait(unseen, Awaited::Import(*root))),
    };
    let after = match view.chain.after(root) {
        Some(after) => after,
        None => return Err(Verdict::Wait(unseen, Awaited::Import(*root))),
    };
    if block_slot != sent.slot {
        return Err(Verdict::Reject("block's slot does not match payload's slot number"));
    }
    if view.chain.parent(root) != Some(sent.parent_root) {
        return Err(Verdict::Reject("envelope's parent beacon block root does not match the block's"));
    }
    if sent.builder_index != bid.builder_index {
        return Err(Verdict::Reject("envelope's builder index does not match the bid's builder index"));
    }
    if wire::root(payload[views::PAYLOAD_PREV_RANDAO], 0) != bid.prev_randao {
        return Err(Verdict::Reject("payload's previous randao does not match the bid's previous randao"));
    }
    let gas_limit = wire::number(payload[views::PAYLOAD_GAS_LIMIT], 0);
    if gas_limit != bid.gas_limit {
        return Err(Verdict::Reject("payload's gas limit does not match the bid's gas limit"));
    }
    let block_hash = wire::root(payload[views::PAYLOAD_BLOCK_HASH], 0);
    if block_hash != bid.block_hash {
        return Err(Verdict::Reject("payload's block hash does not match the bid's block hash"));
    }
    if forms.schema.root(forms.requests, sent.requests) != Some(bid.execution_requests_root) {
        return Err(Verdict::Reject("envelope's execution requests root does not match the bid's"));
    }
    let most_gas = match view.chain.payload_gas_limit_before(root) {
        Some(before) => before.saturating_add((before / 1024).saturating_sub(1)),
        None => bid.gas_limit,
    };
    let transactions = match forms.schema.items(forms.transactions, payload[views::PAYLOAD_TRANSACTIONS]) {
        Some(items) => items,
        None => return Err(Verdict::Reject(MALFORMED)),
    };
    if transactions.len() as u64 > most_gas / MIN_TRANSACTION_GAS {
        return Err(Verdict::Reject("too many transactions"));
    }
    if wire::root(payload[views::PAYLOAD_PARENT_HASH], 0) != after.latest_block_hash {
        return Err(Verdict::Reject("payload's parent hash does not match the latest block hash"));
    }
    if (wire::number(payload[views::PAYLOAD_TIMESTAMP], 0) as u128) != rules.seconds_at(block_slot) {
        return Err(Verdict::Reject("incorrect execution payload timestamp"));
    }
    let mut at: usize = 0;
    while at < transactions.len() {
        if transactions[at].len() == 0 {
            return Err(Verdict::Reject("payload contains an empty transaction"));
        }
        at += 1;
    }
    if forms.schema.root(forms.withdrawals, payload[views::PAYLOAD_WITHDRAWALS]) != Some(after.withdrawals_root) {
        return Err(Verdict::Reject("payload's withdrawals do not match the expected withdrawals"));
    }
    let hashed = match &rules.execution {
        Some(types) => beacon::execution::read(types, sent.payload_bytes, sent.requests, &sent.parent_root).is_some(),
        None => false,
    };
    if !hashed {
        return Err(Verdict::Reject("payload's block hash is not computed correctly"));
    }
    let reason = "invalid envelope signature";
    let key = match signer(view, live, sent.builder_index, after.proposer) {
        Some(key) => key,
        None => return Err(Verdict::Reject(reason)),
    };
    let form = match forms.envelope {
        Some(form) => form,
        None => return Err(Verdict::Reject(MALFORMED)),
    };
    let object = match forms.schema.root(form, sent.message) {
        Some(object) => object,
        None => return Err(Verdict::Reject(MALFORMED)),
    };
    let domain = view.known.head.domain(&DOMAIN_BEACON_BUILDER, rules.clock.epoch_of(block_slot));
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: roots::signing_root(&object, &domain), signature: wire::signature(sent.signature, 0), reason: reason });
    Ok(Claim {
        sets: sets,
        cells: None,
        after_signatures: Verdict::Accept,
        after_cells: Verdict::Accept,
        mark: Mark::Envelope { sent: EnvelopeSeen { slot: sent.slot, root: *root, builder: sent.builder_index, block_hash: block_hash, gas_limit: gas_limit } },
    })
}

pub fn look_envelope<C: Chain, L: Live>(view: &View<C>, live: &L, bytes: &[u8]) -> Look {
    let sent = match envelope(view.rules, bytes) {
        Some(sent) => sent,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let root = &sent.block_root;
    if view.seen.envelope(root, sent.builder_index) {
        return Look::Done(Verdict::Ignore("already seen envelope for this block root from this builder"));
    }
    let unseen = "envelope's block has not been seen";
    match view.chain.status(root) {
        Status::Unknown => return Look::Done(Verdict::Wait(unseen, Awaited::Block(*root))),
        Status::Pending => return Look::Done(Verdict::Wait(unseen, Awaited::Import(*root))),
        Status::Failed => return Look::Done(Verdict::Reject("envelope's block failed validation")),
        Status::Imported => {}
    }
    if sent.slot < view.finalized_slot() {
        return Look::Done(Verdict::Ignore("envelope is from a slot before the latest finalized slot"));
    }
    if sent.slot < view.seen.final_slot {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    match chain_checks(view, live, &sent) {
        Ok(claim) => claimed(claim),
        Err(verdict) => Look::Done(verdict),
    }
}
