use kzg::cells::Cells;
use kzg::cells::Recovery;
use kzg::cells::BYTES_PER_CELL;
use kzg::Committer;

use crate::blocks::field_of;
use crate::config::Fork;
use crate::config::Network;
use crate::hash::array32;
use crate::hash::branch_root;
use crate::hash::same_bytes;
use crate::light::beacon_of;
use crate::light::nodes;
use crate::light::number;
use crate::schema::Span;
use crate::types::Types;
use crate::types::BID_BLOCK_HASH;
use crate::types::BID_COMMITMENTS;
use crate::types::BODY_BID;
use crate::types::BODY_COMMITMENTS;
use crate::types::COLUMNS;

pub const NEEDED: usize = COLUMNS / 2;
const COMMITMENT_BYTES: usize = 48;
const COMMITMENTS_INDEX: u64 = 27;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColumnFault {
    Undecodable,
    Index,
    Empty,
    TooMany,
    Lengths,
    OtherBlock,
    Inclusion,
    Commitments,
    Proofs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    pub index: usize,
    pub slot: u64,
    pub block_root: [u8; 32],
    pub cells: Vec<u8>,
    pub proofs: Vec<u8>,
    pub commitments: Vec<u8>,
}

fn copy(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    out.extend_from_slice(bytes);
    out
}

impl Column {
    pub fn count(&self) -> usize {
        self.cells.len() / BYTES_PER_CELL
    }

    pub fn cell(&self, row: usize) -> &[u8] {
        &self.cells[BYTES_PER_CELL * row..BYTES_PER_CELL * row + BYTES_PER_CELL]
    }

    pub fn proofs_hold(&self, cells: &Cells, commitments: &[u8]) -> bool {
        let count = self.count();
        if commitments.len() != COMMITMENT_BYTES * count || self.proofs.len() != COMMITMENT_BYTES * count {
            return false;
        }
        let mut own: Vec<&[u8]> = Vec::with_capacity(count);
        let mut points: Vec<&[u8]> = Vec::with_capacity(count);
        let mut proofs: Vec<&[u8]> = Vec::with_capacity(count);
        let mut row: usize = 0;
        while row < count {
            let at = COMMITMENT_BYTES * row;
            own.push(self.cell(row));
            points.push(&commitments[at..at + COMMITMENT_BYTES]);
            proofs.push(&self.proofs[at..at + COMMITMENT_BYTES]);
            row += 1;
        }
        cells.column_holds(self.index, own.as_slice(), points.as_slice(), proofs.as_slice())
    }
}

pub fn read(network: &Network, types: &Types, bytes: &[u8]) -> Result<Column, ColumnFault> {
    let spans = match types.schema.fields(types.column_sidecar, bytes) {
        Some(spans) => spans,
        None => return Err(ColumnFault::Undecodable),
    };
    let index = number(spans[0].of(bytes));
    if index >= COLUMNS as u64 {
        return Err(ColumnFault::Index);
    }
    let cells = spans[1].of(bytes);
    if cells.is_empty() {
        return Err(ColumnFault::Empty);
    }
    if cells.len() % BYTES_PER_CELL != 0 {
        return Err(ColumnFault::Undecodable);
    }
    let gloas = types.fork.at_least(Fork::Gloas);
    let proofs = spans[if gloas { 2 } else { 3 }].of(bytes);
    let count = cells.len() / BYTES_PER_CELL;
    if proofs.len() != COMMITMENT_BYTES * count {
        return Err(ColumnFault::Lengths);
    }
    let mut commitments: Vec<u8> = Vec::new();
    let mut slot = 0;
    let mut block_root = [0u8; 32];
    if gloas {
        slot = number(spans[3].of(bytes));
        block_root = array32(spans[4].of(bytes));
    } else {
        let given = spans[2].of(bytes);
        if given.len() != COMMITMENT_BYTES * count {
            return Err(ColumnFault::Lengths);
        }
        let signed = spans[4].of(bytes);
        let header = match beacon_of(types, &signed[0..signed.len() - 96]) {
            Some(header) => header,
            None => return Err(ColumnFault::Undecodable),
        };
        let leaf = match types.schema.root(types.commitments, given) {
            Some(root) => root,
            None => return Err(ColumnFault::Undecodable),
        };
        let branch = nodes(spans[5].of(bytes));
        if !same_bytes(branch_root(&leaf, branch.as_slice(), COMMITMENTS_INDEX).as_slice(), header.body_root.as_slice()) {
            return Err(ColumnFault::Inclusion);
        }
        slot = header.slot;
        block_root = header.root;
        commitments = copy(given);
    }
    if count as u64 > network.blob_limit_at(network.epoch_of(slot)).blobs {
        return Err(ColumnFault::TooMany);
    }
    Ok(Column { index: index as usize, slot: slot, block_root: block_root, cells: copy(cells), proofs: copy(proofs), commitments: commitments })
}

fn offered(types: &Types, body: &[u8], field: usize) -> Option<Span> {
    let whole = field_of(types, body, BODY_BID)?;
    let signed = whole.of(body);
    let offer = types.schema.fields(types.signed_bid?, signed)?[0];
    let found = types.schema.fields(types.bid?, offer.of(signed))?[field];
    let start = whole.start + offer.start;
    Some(Span { start: start + found.start, end: start + found.end })
}

pub fn offered_hash(types: &Types, body: &[u8]) -> Option<[u8; 32]> {
    if types.fork.at_least(Fork::Gloas) { Some(array32(offered(types, body, BID_BLOCK_HASH)?.of(body))) } else { None }
}

pub fn commitments_of(types: &Types, body: &[u8]) -> Option<Vec<u8>> {
    let place = if types.fork.at_least(Fork::Gloas) { offered(types, body, BID_COMMITMENTS)? } else { field_of(types, body, BODY_COMMITMENTS)? };
    let inner = place.of(body);
    if inner.len() % COMMITMENT_BYTES == 0 { Some(copy(inner)) } else { None }
}

pub fn versioned_hashes(commitments: &[u8]) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::with_capacity(commitments.len() / COMMITMENT_BYTES);
    let mut at: usize = 0;
    while at + COMMITMENT_BYTES <= commitments.len() {
        let mut one = [0u8; 48];
        let mut index: usize = 0;
        while index < COMMITMENT_BYTES {
            one[index] = commitments[at + index];
            index += 1;
        }
        out.push(kzg::kzg_to_versioned_hash(&one));
        at += COMMITMENT_BYTES;
    }
    out
}

pub fn rows_of(commitments: &[u8], versioned: &[[u8; 32]]) -> Option<Vec<usize>> {
    let known = versioned_hashes(commitments);
    let mut rows: Vec<usize> = Vec::with_capacity(versioned.len());
    let mut index: usize = 0;
    while index < versioned.len() {
        let mut row: usize = 0;
        while row < known.len() && !same_bytes(known[row].as_slice(), versioned[index].as_slice()) {
            row += 1;
        }
        if row == known.len() {
            return None;
        }
        rows.push(row);
        index += 1;
    }
    Some(rows)
}

pub struct Assembler {
    pub cells: Cells,
    pub committer: Committer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Assembled {
    Blobs(Vec<Vec<u8>>),
    Bad(Vec<usize>),
    Unusable,
}

impl Assembler {
    pub fn new() -> Assembler {
        Assembler { cells: Cells::new(), committer: Committer::new() }
    }

    fn whole(&self, columns: &[&Column], recovery: Option<&Recovery>, row: usize) -> Option<Vec<u8>> {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(NEEDED);
        let mut index: usize = 0;
        while index < NEEDED {
            parts.push(columns[index].cell(row));
            index += 1;
        }
        match recovery {
            Some(recovery) => self.cells.blob(recovery, parts.as_slice()),
            None => {
                let mut blob: Vec<u8> = Vec::with_capacity(NEEDED * BYTES_PER_CELL);
                index = 0;
                while index < NEEDED {
                    blob.extend_from_slice(parts[index]);
                    index += 1;
                }
                Some(blob)
            }
        }
    }

    pub fn assemble(&self, columns: &[&Column], commitments: &[u8], rows: &[usize]) -> Assembled {
        let count = commitments.len() / COMMITMENT_BYTES;
        if columns.len() != NEEDED || commitments.len() % COMMITMENT_BYTES != 0 {
            return Assembled::Unusable;
        }
        let mut order: Vec<usize> = Vec::with_capacity(NEEDED);
        let mut plain = true;
        let mut index: usize = 0;
        while index < NEEDED {
            if columns[index].count() != count {
                return Assembled::Bad(self.liars(columns, commitments));
            }
            plain = plain && columns[index].index == index;
            order.push(columns[index].index);
            index += 1;
        }
        let recovery = if plain { None } else { self.cells.recovery(order.as_slice()) };
        if !plain && recovery.is_none() {
            return Assembled::Unusable;
        }
        let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(rows.len());
        let mut wanted: usize = 0;
        while wanted < rows.len() {
            let row = rows[wanted];
            if row >= count {
                return Assembled::Unusable;
            }
            let at = COMMITMENT_BYTES * row;
            let blob = self.whole(columns, recovery.as_ref(), row);
            let own = match &blob {
                Some(bytes) => self.committer.commit(bytes.as_slice()),
                None => None,
            };
            match (blob, own) {
                (Some(bytes), Some(commitment)) if same_bytes(commitment.as_slice(), &commitments[at..at + COMMITMENT_BYTES]) => {
                    blobs.push(bytes);
                }
                _ => return Assembled::Bad(self.liars(columns, commitments)),
            }
            wanted += 1;
        }
        Assembled::Blobs(blobs)
    }

    fn liars(&self, columns: &[&Column], commitments: &[u8]) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        let mut index: usize = 0;
        while index < columns.len() {
            if !columns[index].proofs_hold(&self.cells, commitments) {
                out.push(columns[index].index);
            }
            index += 1;
        }
        out
    }
}
