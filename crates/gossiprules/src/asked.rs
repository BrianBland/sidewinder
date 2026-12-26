use statetransition::views;

use crate::chain::Chain;
use crate::chain::Live;
use crate::claim::CellClaim;
use crate::claim::Claim;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::claim::Span;
use crate::column::MOST_COMMITMENTS;
use crate::envelope;
use crate::gloas;
use crate::roots;
use crate::rules::DOMAIN_BEACON_PROPOSER;
use crate::rules::Rules;
use crate::verdict::Verdict;
use crate::view::View;
use crate::view::key_of;
use crate::wire;
use crate::wire::CELL_BYTES;
use crate::wire::KEY_BYTES;

pub const REASON: &str = "invalid sidecar kzg proofs";

fn claim_of(rules: &Rules, bytes: &[u8], index: u64, cells: &[u8], cells_at: usize, proofs: &[u8], proofs_at: usize, commitments: &[u8]) -> Option<CellClaim> {
    let rows = cells.len() / CELL_BYTES;
    if index >= rules.config.preset.number_of_columns || rows == 0 || cells.len() != rows * CELL_BYTES {
        return None;
    }
    if commitments.len() != rows * KEY_BYTES || proofs.len() != rows * KEY_BYTES {
        return None;
    }
    let mut held: Vec<u8> = Vec::with_capacity(commitments.len());
    held.extend_from_slice(commitments);
    Some(CellClaim { column: index, cells: Span::of(bytes, cells, cells_at)?, commitments: held, proofs: Span::of(bytes, proofs, proofs_at)?, reason: REASON })
}

pub fn column(rules: &Rules, bytes: &[u8], root: &[u8; 32], slot: u64, commitments: &[u8]) -> Option<CellClaim> {
    if rules.clock.epoch_of(slot) >= rules.config.gloas_fork_epoch {
        let sidecar = gloas::block_column(bytes, MOST_COMMITMENTS)?;
        if sidecar.block_root != *root || sidecar.slot != slot {
            return None;
        }
        return claim_of(rules, bytes, sidecar.index, sidecar.cells, sidecar.cells_at, sidecar.proofs, sidecar.proofs_at, commitments);
    }
    let sidecar = wire::column_sidecar(bytes, rules.config.preset.kzg_commitments_inclusion_proof_depth as usize, MOST_COMMITMENTS)?;
    if sidecar.header.slot != slot || roots::header_root(&rules.zeros, sidecar.header.bytes) != *root {
        return None;
    }
    if sidecar.commitments.len() != commitments.len() {
        return None;
    }
    let mut at: usize = 0;
    while at < commitments.len() {
        if sidecar.commitments[at] != commitments[at] {
            return None;
        }
        at += 1;
    }
    claim_of(rules, bytes, sidecar.index, sidecar.cells, sidecar.cells_at, sidecar.proofs, sidecar.proofs_at, commitments)
}

pub fn block<C: Chain>(view: &View<C>, bytes: &[u8], root: &[u8; 32]) -> Option<Claim> {
    let (block, signature) = match views::parse_signed(&view.rules.forms, bytes) {
        Ok(found) => found,
        Err(_) => return None,
    };
    if block.root != *root {
        return None;
    }
    let head = &view.known.head;
    let domain = head.domain(&DOMAIN_BEACON_PROPOSER, view.rules.clock.epoch_of(block.slot));
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key_of(head, block.proposer_index)?, message: roots::signing_root(root, &domain), signature: signature, reason: "invalid proposer signature" });
    Some(Claim { sets: sets, cells: None, after_signatures: Verdict::Accept, after_cells: Verdict::Accept, mark: Mark::Nothing })
}

pub fn envelope<C: Chain, L: Live>(view: &View<C>, live: &L, bytes: &[u8], root: &[u8; 32], slot: u64) -> Option<Claim> {
    let sent = envelope::envelope(view.rules, bytes)?;
    if sent.block_root != *root || sent.slot != slot {
        return None;
    }
    match envelope::chain_checks(view, live, &sent) {
        Ok(found) => Some(Claim { sets: found.sets, cells: None, after_signatures: found.after_signatures, after_cells: found.after_cells, mark: Mark::Nothing }),
        Err(_) => None,
    }
}
