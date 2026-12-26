use beaconstate::BeaconState;
use beaconstate::Forms;
use beaconstate::place::blob;
use statetransition::access;
use statetransition::views;

use crate::block::expected_proposer;
use crate::block::lineage;
use crate::chain::After;
use crate::chain::Bid;
use crate::chain::Chain;
use crate::chain::Status;
use crate::claim::CellClaim;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::Span;
use crate::verdict::Awaited;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::wire;
use crate::wire::CELL_BYTES;
use crate::wire::KEY_BYTES;

pub const BID_GAS_LIMIT: usize = 5;
pub const BID_EXECUTION_PAYMENT: usize = 9;
pub const BID_FIELDS: usize = 12;

pub struct SignedBid<'a> {
    pub message: &'a [u8],
    pub parts: Vec<&'a [u8]>,
    pub signature: &'a [u8],
}

pub fn signed_bid<'a>(forms: &Forms, bytes: &'a [u8]) -> Option<SignedBid<'a>> {
    let bid_form = forms.bid?;
    let signed_form = forms.signed_bid?;
    let outer = match views::parts(&forms.schema, signed_form, bytes) {
        Ok(outer) => outer,
        Err(_) => return None,
    };
    if outer.len() != 2 || outer[1].len() != 96 {
        return None;
    }
    let parts = match views::parts(&forms.schema, bid_form, outer[0]) {
        Ok(parts) => parts,
        Err(_) => return None,
    };
    if parts.len() != BID_FIELDS {
        return None;
    }
    Some(SignedBid { message: outer[0], parts: parts, signature: outer[1] })
}

pub fn bid_facts(parts: &[&[u8]]) -> Option<Bid> {
    if parts.len() != BID_FIELDS {
        return None;
    }
    Some(Bid {
        parent_block_hash: wire::root(parts[views::BID_PARENT_HASH], 0),
        block_hash: wire::root(parts[views::BID_BLOCK_HASH], 0),
        prev_randao: wire::root(parts[views::BID_PREV_RANDAO], 0),
        gas_limit: wire::number(parts[BID_GAS_LIMIT], 0),
        builder_index: wire::number(parts[views::BID_BUILDER_INDEX], 0),
        execution_requests_root: wire::root(parts[views::BID_REQUESTS_ROOT], 0),
    })
}

pub fn bid_of_block<'a>(forms: &Forms, block: &views::Block<'a>) -> Option<SignedBid<'a>> {
    let body = &block.body;
    if body.parts.len() <= views::GLOAS_BODY_BID {
        return None;
    }
    signed_bid(forms, body.parts[views::GLOAS_BODY_BID].of(body.bytes))
}

pub fn parent_is_full<C: Chain>(view: &View<C>, parent: &[u8; 32], parent_block_hash: &[u8; 32]) -> bool {
    match view.chain.bid(parent) {
        Some(held) => held.block_hash == *parent_block_hash,
        None => false,
    }
}

pub fn after_block<C: Chain>(view: &View<C>, block: &views::Block) -> Verdict {
    let rules = view.rules;
    let bid = match bid_of_block(&rules.forms, block) {
        Some(bid) => bid,
        None => return Verdict::Reject(MALFORMED),
    };
    let parent = &block.parent_root;
    let parent_block_hash = wire::root(bid.parts[views::BID_PARENT_HASH], 0);
    let full = parent_is_full(view, parent, &parent_block_hash);
    if full && !view.chain.payload_seen(parent) {
        return Verdict::Wait("parent payload is not verified", Awaited::Payload(*parent));
    }
    let line = lineage(view, block.slot, parent, "block is not from a higher slot than its parent", "finalized checkpoint is not an ancestor of block");
    if !line.is_accept() {
        return line;
    }
    let commitments = (bid.parts[views::BID_COMMITMENTS].len() / KEY_BYTES) as u64;
    if commitments > rules.config.max_blobs_per_block(rules.clock.epoch_of(block.slot)) {
        return Verdict::Reject("too many blob kzg commitments");
    }
    if wire::root(bid.parts[views::BID_PARENT_ROOT], 0) != *parent {
        return Verdict::Reject("bid's parent does not equal block's parent");
    }
    let proposer = expected_proposer(view, block.slot, parent, block.proposer_index, "block proposer_index does not match expected proposer");
    if !proposer.is_accept() {
        return proposer;
    }
    if !full {
        match view.chain.after(parent) {
            Some(after) => {
                if after.latest_block_hash != parent_block_hash {
                    return Verdict::Reject("bid does not build on the parent's execution head");
                }
            }
            None => return Verdict::Wait("the parent's state is not known", Awaited::Import(*parent)),
        }
    }
    Verdict::Accept
}

pub struct BlockColumn<'a> {
    pub index: u64,
    pub cells: &'a [u8],
    pub cells_at: usize,
    pub proofs: &'a [u8],
    pub proofs_at: usize,
    pub slot: u64,
    pub block_root: [u8; 32],
}

pub const BLOCK_COLUMN_FIXED: usize = 56;

pub fn block_column(bytes: &[u8], most: usize) -> Option<BlockColumn> {
    if bytes.len() < BLOCK_COLUMN_FIXED {
        return None;
    }
    let cells = wire::offset(bytes, 8);
    let proofs = wire::offset(bytes, 12);
    if cells != BLOCK_COLUMN_FIXED || proofs < cells || proofs > bytes.len() {
        return None;
    }
    if (proofs - cells) % CELL_BYTES != 0 || (bytes.len() - proofs) % KEY_BYTES != 0 {
        return None;
    }
    if (proofs - cells) / CELL_BYTES > most || (bytes.len() - proofs) / KEY_BYTES > most {
        return None;
    }
    Some(BlockColumn {
        index: wire::number(bytes, 0),
        cells: &bytes[cells..proofs],
        cells_at: cells,
        proofs: &bytes[proofs..],
        proofs_at: proofs,
        slot: wire::number(bytes, 16),
        block_root: wire::root(bytes, 24),
    })
}

pub fn look_column<C: Chain>(view: &View<C>, bytes: &[u8], subnet: u64) -> Look {
    let rules = view.rules;
    let sidecar = match block_column(bytes, crate::column::MOST_COMMITMENTS) {
        Some(sidecar) => sidecar,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let root = &sidecar.block_root;
    if sidecar.slot < view.seen.final_slot {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    if view.seen.block_column(root, sidecar.index) {
        return Look::Done(Verdict::Ignore("already seen sidecar for this block root and index"));
    }
    if rules.column_subnets == 0 || sidecar.index % rules.column_subnets != subnet {
        return Look::Done(Verdict::Reject("sidecar is for wrong subnet"));
    }
    if rules.clock.is_future_slot(sidecar.slot, view.now_ms) {
        return Look::Done(Verdict::Wait("sidecar is from a future slot", Awaited::Slot(sidecar.slot)));
    }
    let unseen = "block for sidecar's beacon block root has not been seen";
    match view.chain.status(root) {
        Status::Unknown => return Look::Done(Verdict::Wait(unseen, Awaited::Block(*root))),
        Status::Pending => return Look::Done(Verdict::Wait(unseen, Awaited::Import(*root))),
        Status::Failed => return Look::Done(Verdict::Reject("block for sidecar's beacon block root failed validation")),
        Status::Imported => {}
    }
    if view.chain.slot(root) != Some(sidecar.slot) {
        return Look::Done(Verdict::Reject("sidecar's slot does not match block's slot"));
    }
    let commitments = match view.chain.commitments(root) {
        Some(commitments) => commitments,
        None => return Look::Done(Verdict::Wait(unseen, Awaited::Import(*root))),
    };
    let rows = sidecar.cells.len() / CELL_BYTES;
    if sidecar.index >= rules.config.preset.number_of_columns || rows == 0 || rows != commitments.len() / KEY_BYTES || rows != sidecar.proofs.len() / KEY_BYTES {
        return Look::Done(Verdict::Reject("invalid sidecar"));
    }
    let cells = match Span::of(bytes, sidecar.cells, sidecar.cells_at) {
        Some(cells) => cells,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let proofs = match Span::of(bytes, sidecar.proofs, sidecar.proofs_at) {
        Some(proofs) => proofs,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let mut held: Vec<u8> = Vec::with_capacity(commitments.len());
    held.extend_from_slice(commitments);
    claimed(Claim {
        sets: Vec::new(),
        cells: Some(CellClaim { column: sidecar.index, cells: cells, commitments: held, proofs: proofs, reason: "invalid sidecar kzg proofs" }),
        after_signatures: Verdict::Accept,
        after_cells: Verdict::Accept,
        mark: Mark::BlockColumn { slot: sidecar.slot, root: *root, index: sidecar.index },
    })
}

pub fn after_of(forms: &Forms, state: &BeaconState) -> Option<After> {
    let bid_form = forms.bid?;
    let preset = forms.preset;
    let latest = state.blob(blob::LATEST_EXECUTION);
    let header = state.blob(blob::LATEST_BLOCK_HEADER);
    if latest.len() != 32 || header.len() < 16 {
        return None;
    }
    let parts = match views::parts(&forms.schema, bid_form, state.blob(blob::LATEST_BID)) {
        Ok(parts) => parts,
        Err(_) => return None,
    };
    if parts.len() != BID_FIELDS {
        return None;
    }
    Some(After {
        latest_block_hash: wire::root(latest, 0),
        bid_block_hash: wire::root(parts[views::BID_BLOCK_HASH], 0),
        withdrawals_root: forms.schema.root(forms.withdrawals, state.blob(blob::EXPECTED_WITHDRAWALS))?,
        randao: access::randao_mix(&preset, state, access::current_epoch(&preset, state)),
        proposer: wire::number(header, 8),
    })
}
