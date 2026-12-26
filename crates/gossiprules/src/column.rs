use crate::block::expected_proposer;
use crate::block::lineage;
use crate::chain::Chain;
use crate::chain::Status;
use crate::claim::CellClaim;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::claim::Span;
use crate::roots;
use crate::rules::DOMAIN_BEACON_PROPOSER;
use crate::verdict::Awaited;
use crate::verdict::MALFORMED;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::view::View;
use crate::view::key_of;
use crate::wire;
use crate::wire::CELL_BYTES;
use crate::wire::KEY_BYTES;

pub const COMMITMENTS_FIELD: u64 = 11;
pub const MOST_COMMITMENTS: usize = 4096;

pub fn look_column<C: Chain>(view: &View<C>, bytes: &[u8], subnet: u64) -> Look {
    if view.rules.forms.fork.is_gloas() {
        return crate::gloas::look_column(view, bytes, subnet);
    }
    let rules = view.rules;
    let clock = &rules.clock;
    let preset = &rules.config.preset;
    let sidecar = match wire::column_sidecar(bytes, preset.kzg_commitments_inclusion_proof_depth as usize, MOST_COMMITMENTS) {
        Some(sidecar) => sidecar,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let header = &sidecar.header;
    let slot = header.slot;
    let epoch = clock.epoch_of(slot);
    if view.seen.final_forgotten(slot) {
        return Look::Done(Verdict::Ignore(TOO_OLD));
    }
    if view.seen.column(slot, header.proposer_index, sidecar.index) {
        return Look::Done(Verdict::Ignore("already seen sidecar from this proposer for this slot and index"));
    }
    let rows = sidecar.cells.len() / CELL_BYTES;
    let commitments = sidecar.commitments.len() / KEY_BYTES;
    if sidecar.index >= preset.number_of_columns
        || commitments == 0
        || commitments as u64 > rules.config.max_blobs_per_block(epoch)
        || rows != commitments
        || rows != sidecar.proofs.len() / KEY_BYTES
    {
        return Look::Done(Verdict::Reject("invalid sidecar"));
    }
    if rules.column_subnets == 0 || sidecar.index % rules.column_subnets != subnet {
        return Look::Done(Verdict::Reject("sidecar is for wrong subnet"));
    }
    if clock.is_future_slot(slot, view.now_ms) {
        return Look::Done(Verdict::Wait("sidecar is from a future slot", Awaited::Slot(slot)));
    }
    if slot <= view.finalized_slot() {
        return Look::Done(Verdict::Ignore("sidecar is not from a slot greater than the latest finalized slot"));
    }
    let parent = &header.parent_root;
    let unseen = "sidecar's parent has not been seen";
    match view.chain.status(parent) {
        Status::Unknown => return Look::Done(Verdict::Wait(unseen, Awaited::Block(*parent))),
        Status::Pending => return Look::Done(Verdict::Wait(unseen, Awaited::Import(*parent))),
        Status::Failed => return Look::Done(Verdict::Reject("sidecar's parent failed validation")),
        Status::Imported => {}
    }
    let head = &view.known.head;
    if header.proposer_index >= head.validator_count {
        return Look::Done(Verdict::Reject("proposer index out of range"));
    }
    let reason = "invalid proposer signature on sidecar block header";
    let key = match key_of(head, header.proposer_index) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(reason)),
    };
    let object = roots::header_root(&rules.zeros, header.bytes);
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: roots::signing_root(&object, &head.domain(&DOMAIN_BEACON_PROPOSER, epoch)), signature: wire::signature(header.signature, 0), reason: reason });
    let mut after_signatures = lineage(view, slot, parent, "sidecar is not from a higher slot than its parent", "finalized checkpoint is not an ancestor of sidecar's block");
    if after_signatures.is_accept() {
        let leaf = match rules.forms.schema.root(rules.forms.commitments, sidecar.commitments) {
            Some(leaf) => leaf,
            None => [0u8; 32],
        };
        if !roots::branch_holds(&leaf, sidecar.branch, COMMITMENTS_FIELD, &header.body_root) {
            after_signatures = Verdict::Reject("invalid sidecar inclusion proof");
        }
    }
    let mut held: Vec<u8> = Vec::with_capacity(sidecar.commitments.len());
    held.extend_from_slice(sidecar.commitments);
    let cells = match Span::of(bytes, sidecar.cells, sidecar.cells_at) {
        Some(cells) => cells,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let proofs = match Span::of(bytes, sidecar.proofs, sidecar.proofs_at) {
        Some(proofs) => proofs,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    claimed(Claim {
        sets: sets,
        cells: Some(CellClaim { column: sidecar.index, cells: cells, commitments: held, proofs: proofs, reason: "invalid sidecar kzg proofs" }),
        after_signatures: after_signatures,
        after_cells: expected_proposer(view, slot, parent, header.proposer_index, "sidecar proposer_index does not match expected proposer"),
        mark: Mark::Column { slot: slot, proposer: header.proposer_index, index: sidecar.index },
    })
}
