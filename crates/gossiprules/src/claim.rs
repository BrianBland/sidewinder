use bls12_381::g1::G1Projective;
use kzg::cells::Cells;

use crate::seen::EnvelopeSeen;
use crate::seen::Preference;
use crate::seen::Seen;
use crate::verdict::TOO_OLD;
use crate::verdict::Verdict;
use crate::wire::Bits;
use crate::wire::CELL_BYTES;
use crate::wire::KEY_BYTES;

pub const MOST_SETS: usize = 3;

#[derive(Clone, Copy)]
pub struct SignatureSet {
    pub key: G1Projective,
    pub message: [u8; 32],
    pub signature: [u8; 96],
    pub reason: &'static str,
}

#[derive(Clone, Copy)]
pub struct Span {
    pub at: u32,
    pub len: u32,
}

impl Span {
    pub fn of(bytes: &[u8], part: &[u8], at: usize) -> Option<Span> {
        if at > bytes.len() || part.len() > bytes.len() - at || bytes.len() > u32::MAX as usize {
            return None;
        }
        Some(Span { at: at as u32, len: part.len() as u32 })
    }

    pub fn within<'a>(&self, bytes: &'a [u8]) -> Option<&'a [u8]> {
        let at = self.at as usize;
        let len = self.len as usize;
        if at > bytes.len() || len > bytes.len() - at {
            return None;
        }
        Some(&bytes[at..at + len])
    }
}

pub struct CellClaim {
    pub column: u64,
    pub cells: Span,
    pub commitments: Vec<u8>,
    pub proofs: Span,
    pub reason: &'static str,
}

impl CellClaim {
    pub fn holds(&self, bytes: &[u8], kernel: &Cells) -> bool {
        let held = match self.cells.within(bytes) {
            Some(held) => held,
            None => return false,
        };
        let shown = match self.proofs.within(bytes) {
            Some(shown) => shown,
            None => return false,
        };
        let count = held.len() / CELL_BYTES;
        if count == 0 || held.len() != count * CELL_BYTES || self.commitments.len() != count * KEY_BYTES || shown.len() != count * KEY_BYTES {
            return false;
        }
        let mut cells: Vec<&[u8]> = Vec::with_capacity(count);
        let mut commitments: Vec<&[u8]> = Vec::with_capacity(count);
        let mut proofs: Vec<&[u8]> = Vec::with_capacity(count);
        let mut row: usize = 0;
        while row < count {
            cells.push(&held[CELL_BYTES * row..CELL_BYTES * row + CELL_BYTES]);
            commitments.push(&self.commitments[KEY_BYTES * row..KEY_BYTES * row + KEY_BYTES]);
            proofs.push(&shown[KEY_BYTES * row..KEY_BYTES * row + KEY_BYTES]);
            row += 1;
        }
        kernel.column_holds(self.column as usize, cells.as_slice(), commitments.as_slice(), proofs.as_slice())
    }
}

pub enum Mark {
    Block { slot: u64, proposer: u64 },
    Attestation { epoch: u64, validator: u64 },
    Aggregate { epoch: u64, aggregator: u64, data: [u8; 128], committee: u64, bits: Bits },
    SyncMessage { slot: u64, validator: u64, subnet: u64 },
    Contribution { slot: u64, aggregator: u64, block_root: [u8; 32], subcommittee: u64, bits: Bits },
    Exit { validator: u64 },
    ProposerSlashing { validator: u64 },
    AttesterSlashing { validators: Vec<u64> },
    BlsChange { validator: u64 },
    Column { slot: u64, proposer: u64, index: u64 },
    BlockColumn { slot: u64, root: [u8; 32], index: u64 },
    PayloadAttestation { slot: u64, validator: u64 },
    Preferences { wish: Preference },
    Envelope { sent: EnvelopeSeen },
    Bid { slot: u64, parent_hash: [u8; 32], parent_root: [u8; 32], builder: u64, value: u64, limit: u64 },
    Nothing,
}

pub struct Claim {
    pub sets: Vec<SignatureSet>,
    pub cells: Option<CellClaim>,
    pub after_signatures: Verdict,
    pub after_cells: Verdict,
    pub mark: Mark,
}

pub enum Look {
    Done(Verdict),
    Claim(Claim),
}

pub struct Outcome {
    pub signatures: [bool; MOST_SETS],
    pub cells: bool,
}

impl Outcome {
    pub fn all() -> Outcome {
        Outcome { signatures: [true; MOST_SETS], cells: true }
    }
}

pub fn claimed(claim: Claim) -> Look {
    if let Verdict::Reject(_) = claim.after_signatures {
        return Look::Done(claim.after_signatures);
    }
    if claim.after_signatures.is_accept() {
        if let Verdict::Reject(_) = claim.after_cells {
            return Look::Done(claim.after_cells);
        }
    }
    Look::Claim(claim)
}

pub fn again(seen: &Seen, mark: &Mark) -> Verdict {
    match mark {
        Mark::Block { slot, proposer } => {
            if seen.final_forgotten(*slot) {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.proposer_slot(*slot, *proposer) {
                return Verdict::Ignore("block is not the first valid block for this slot and proposer");
            }
        }
        Mark::Attestation { epoch, validator } => {
            if seen.epoch_forgotten(*epoch) {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.attester(*epoch, *validator) {
                return Verdict::Ignore("already seen attestation for this epoch and validator");
            }
        }
        Mark::Aggregate { epoch, aggregator, data, committee, bits } => {
            if seen.epoch_forgotten(*epoch) {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.aggregate_covered(*epoch, data.as_slice(), *committee, bits) {
                return Verdict::Ignore("already seen aggregate for this data");
            }
            if seen.aggregator(*epoch, *aggregator) {
                return Verdict::Ignore("already seen aggregate for this epoch and aggregator");
            }
        }
        Mark::SyncMessage { slot, validator, subnet } => {
            if seen.slot_forgotten(*slot) {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.sync_message(*slot, *validator, *subnet) {
                return Verdict::Ignore("already seen message from this validator for this slot and subnet");
            }
        }
        Mark::Contribution { slot, aggregator, block_root, subcommittee, bits } => {
            if seen.slot_forgotten(*slot) {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.contribution_covered(*slot, block_root, *subcommittee, bits) {
                return Verdict::Ignore("already seen contribution for this data");
            }
            if seen.contributor(*slot, *aggregator, *subcommittee) {
                return Verdict::Ignore("already seen contribution from this aggregator");
            }
        }
        Mark::Exit { validator } => {
            if seen.exit(*validator) {
                return Verdict::Ignore("already seen voluntary exit for this validator");
            }
        }
        Mark::ProposerSlashing { validator } => {
            if seen.proposer_slashing(*validator) {
                return Verdict::Ignore("already seen proposer slashing for this proposer");
            }
        }
        Mark::AttesterSlashing { validators } => {
            let mut fresh = false;
            let mut at: usize = 0;
            while at < validators.len() {
                if !seen.attester_slashing(validators[at]) {
                    fresh = true;
                }
                at += 1;
            }
            if !fresh {
                return Verdict::Ignore("all attester slashing indices already seen");
            }
        }
        Mark::BlsChange { validator } => {
            if seen.bls_change(*validator) {
                return Verdict::Ignore("already seen BLS to execution change for this validator");
            }
        }
        Mark::Column { slot, proposer, index } => {
            if seen.final_forgotten(*slot) {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.column(*slot, *proposer, *index) {
                return Verdict::Ignore("already seen sidecar from this proposer for this slot and index");
            }
        }
        Mark::BlockColumn { slot, root, index } => {
            if *slot < seen.final_slot {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.block_column(root, *index) {
                return Verdict::Ignore("already seen sidecar for this block root and index");
            }
        }
        Mark::PayloadAttestation { slot, validator } => {
            if seen.slot_forgotten(*slot) {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.payload_attester(*slot, *validator) {
                return Verdict::Ignore("already seen payload attestation from this validator");
            }
        }
        Mark::Preferences { wish } => {
            if seen.slot_forgotten(wish.slot) {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.preference(wish.slot, &wish.dependent).is_some() {
                return Verdict::Ignore("already seen preferences for this dependent root and proposal slot");
            }
        }
        Mark::Envelope { sent } => {
            if sent.slot < seen.final_slot {
                return Verdict::Ignore(TOO_OLD);
            }
            if seen.envelope(&sent.root, sent.builder) {
                return Verdict::Ignore("already seen envelope for this block root from this builder");
            }
        }
        Mark::Bid { slot, parent_hash, parent_root, builder, value, limit } => {
            if seen.slot_forgotten(*slot) {
                return Verdict::Ignore(TOO_OLD);
            }
            if let Some(best) = seen.best_bid(*slot, parent_hash, parent_root) {
                if *value <= best {
                    return Verdict::Ignore("bid is not the highest value bid seen for this slot and parent");
                }
            }
            if seen.bid_count(*slot, parent_hash, parent_root, *builder) >= *limit {
                return Verdict::Ignore("builder has reached its bid limit for this slot and parent");
            }
        }
        Mark::Nothing => {}
    }
    Verdict::Accept
}

fn note(seen: &mut Seen, mark: &Mark) {
    match mark {
        Mark::Block { slot, proposer } => seen.mark_proposer_slot(*slot, *proposer),
        Mark::Attestation { epoch, validator } => seen.mark_attester(*epoch, *validator),
        Mark::Aggregate { epoch, aggregator, data, committee, bits } => seen.mark_aggregate(*epoch, *aggregator, data.as_slice(), *committee, bits),
        Mark::SyncMessage { slot, validator, subnet } => seen.mark_sync_message(*slot, *validator, *subnet),
        Mark::Contribution { slot, aggregator, block_root, subcommittee, bits } => seen.mark_contribution(*slot, *aggregator, block_root, *subcommittee, bits),
        Mark::Exit { validator } => seen.mark_exit(*validator),
        Mark::ProposerSlashing { validator } => seen.mark_proposer_slashing(*validator),
        Mark::AttesterSlashing { validators } => {
            let mut at: usize = 0;
            while at < validators.len() {
                seen.mark_attester_slashing(validators[at]);
                at += 1;
            }
        }
        Mark::BlsChange { validator } => seen.mark_bls_change(*validator),
        Mark::Column { slot, proposer, index } => seen.mark_column(*slot, *proposer, *index),
        Mark::BlockColumn { slot, root, index } => seen.mark_block_column(*slot, root, *index),
        Mark::PayloadAttestation { slot, validator } => seen.mark_payload_attester(*slot, *validator),
        Mark::Preferences { wish } => seen.mark_preference(wish),
        Mark::Envelope { sent } => seen.mark_envelope(sent),
        Mark::Bid { slot, parent_hash, parent_root, builder, value, limit: _ } => seen.mark_bid(*slot, parent_hash, parent_root, *builder, *value),
        Mark::Nothing => {}
    }
}

impl Claim {
    pub fn needs_cells(&self) -> bool {
        self.cells.is_some() && self.after_signatures.is_accept()
    }
}

pub fn settle(seen: &mut Seen, claim: &Claim, outcome: &Outcome) -> Verdict {
    let first = again(seen, &claim.mark);
    if !first.is_accept() {
        return first;
    }
    let mut at: usize = 0;
    while at < claim.sets.len() && at < MOST_SETS {
        if !outcome.signatures[at] {
            return Verdict::Reject(claim.sets[at].reason);
        }
        at += 1;
    }
    if !claim.after_signatures.is_accept() {
        return claim.after_signatures;
    }
    if let Some(cells) = &claim.cells {
        if !outcome.cells {
            return Verdict::Reject(cells.reason);
        }
    }
    if !claim.after_cells.is_accept() {
        return claim.after_cells;
    }
    note(seen, &claim.mark);
    Verdict::Accept
}
