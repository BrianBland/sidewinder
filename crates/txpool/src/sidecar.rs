use evm::B256;
use kzg::cells::BYTES_PER_CELL;
use kzg::cells::COLUMNS;
use kzg::kzg_to_versioned_hash;
use kzg::BYTES_PER_BLOB;
use rlp::decode_exact;
use rlp::Rlp;

use crate::refusal::Refusal;

pub const HALF: u128 = u64::MAX as u128;
const POINT: usize = 48;

pub struct Cells {
    pub mask: u128,
    pub cells: Vec<u8>,
}

#[derive(Debug)]
pub struct Sidecar {
    pub version: u8,
    pub hashes: Vec<B256>,
    pub commitments: Vec<u8>,
    pub proofs: Vec<u8>,
    pub columns: u128,
    pub held: Vec<Vec<u8>>,
}

pub(crate) struct Wrapped<'a> {
    pub payload: &'a [u8],
    pub version: u8,
    pub blobs: Vec<&'a [u8]>,
    pub commitments: Vec<&'a [u8]>,
    pub proofs: Vec<&'a [u8]>,
}

fn strings<'a>(list: &Rlp<'a>, most: usize, size: usize) -> Option<Vec<&'a [u8]>> {
    let mut items = list.items().ok()?;
    let mut out: Vec<&'a [u8]> = Vec::new();
    while let Some(item) = items.next() {
        let bytes = item.ok()?.as_bytes().ok()?;
        if bytes.len() != size || out.len() == most {
            return None;
        }
        out.push(bytes);
    }
    Some(out)
}

pub(crate) fn unwrap<'a>(raw: &'a [u8], most_blobs: usize) -> Result<Wrapped<'a>, Refusal> {
    let Some(body) = raw.get(1..) else { return Err(Refusal::Malformed) };
    let outer = decode_exact(body).map_err(|_| Refusal::Malformed)?;
    let mut items = outer.items().map_err(|_| Refusal::Malformed)?;
    let mut fields: Vec<Rlp<'a>> = Vec::with_capacity(5);
    while let Some(item) = items.next() {
        if fields.len() == 5 {
            return if fields[0].is_list() { Err(Refusal::Malformed) } else { Err(Refusal::NoSidecar) };
        }
        fields.push(item.map_err(|_| Refusal::Malformed)?);
    }
    if fields.is_empty() || !fields[0].is_list() {
        return Err(if fields.is_empty() { Refusal::Malformed } else { Refusal::NoSidecar });
    }
    let version = match fields.len() {
        4 => 0,
        5 => match fields[1].as_bytes() {
            Ok(bytes) if bytes.len() == 1 && bytes[0] == 1 => 1,
            _ => return Err(Refusal::SidecarShape),
        },
        _ => return Err(Refusal::Malformed),
    };
    let first = fields.len() - 3;
    let each = if version == 0 { 1 } else { COLUMNS };
    let blobs = strings(&fields[first], most_blobs, BYTES_PER_BLOB).ok_or(Refusal::SidecarShape)?;
    let commitments = strings(&fields[first + 1], most_blobs, POINT).ok_or(Refusal::SidecarShape)?;
    let proofs = strings(&fields[first + 2], most_blobs.saturating_mul(each), POINT).ok_or(Refusal::SidecarShape)?;
    Ok(Wrapped { payload: fields[0].raw(), version, blobs, commitments, proofs })
}

fn rank(columns: u128, column: usize) -> usize {
    if column >= COLUMNS {
        return columns.count_ones() as usize;
    }
    (columns & (1u128 << column).wrapping_sub(1)).count_ones() as usize
}

impl Sidecar {
    pub(crate) fn assemble(wrapped: &Wrapped, cells: Option<&Cells>, hashes: Vec<B256>, kzg: &kzg::Cells) -> Result<Sidecar, Refusal> {
        let count = hashes.len();
        let each = if wrapped.version == 0 { 1 } else { COLUMNS };
        if wrapped.commitments.len() != count || wrapped.proofs.len() != count.saturating_mul(each) {
            return Err(Refusal::SidecarShape);
        }
        for (commitment, hash) in wrapped.commitments.iter().zip(hashes.iter()) {
            let Some(bytes) = commitment.first_chunk::<POINT>() else { return Err(Refusal::SidecarShape) };
            if kzg_to_versioned_hash(bytes) != *hash {
                return Err(Refusal::SidecarShape);
            }
        }
        let mut columns = u128::MAX;
        let mut held: Vec<Vec<u8>> = Vec::with_capacity(count);
        if wrapped.blobs.len() == count {
            for blob in wrapped.blobs.iter() {
                if wrapped.version == 0 {
                    held.push(blob.to_vec());
                } else {
                    held.push(kzg.extend(blob).ok_or(Refusal::SidecarProof)?);
                }
            }
        } else {
            let given = match cells {
                Some(cells) if wrapped.blobs.is_empty() && wrapped.version == 1 && cells.mask != 0 => cells,
                _ => return Err(Refusal::SidecarShape),
            };
            let size = given.mask.count_ones() as usize * BYTES_PER_CELL;
            if given.cells.len() != count.saturating_mul(size) {
                return Err(Refusal::SidecarShape);
            }
            columns = given.mask;
            for row in given.cells.chunks(size) {
                held.push(row.to_vec());
            }
        }
        Ok(Sidecar { version: wrapped.version, hashes, commitments: wrapped.commitments.concat(), proofs: wrapped.proofs.concat(), columns, held })
    }

    pub fn count(&self) -> usize {
        self.hashes.len()
    }

    pub fn commitment(&self, index: usize) -> Option<&[u8; POINT]> {
        self.commitments.get(POINT.checked_mul(index)?..)?.first_chunk::<POINT>()
    }

    pub fn blob(&self, index: usize) -> Option<&[u8]> {
        if self.version == 1 && self.columns & HALF != HALF {
            return None;
        }
        self.held.get(index)?.get(..BYTES_PER_BLOB)
    }

    pub fn whole(&self) -> bool {
        self.version == 0 || self.columns & HALF == HALF
    }

    pub fn cell(&self, index: usize, column: usize) -> Option<&[u8]> {
        if column >= COLUMNS || self.version == 0 || self.columns >> column & 1 == 0 {
            return None;
        }
        let at = rank(self.columns, column).saturating_mul(BYTES_PER_CELL);
        self.held.get(index)?.get(at..at.saturating_add(BYTES_PER_CELL))
    }

    pub fn proof(&self, index: usize, column: usize) -> Option<&[u8; POINT]> {
        let at = if self.version == 0 { index } else { index.checked_mul(COLUMNS)?.checked_add(column)? };
        self.proofs.get(POINT.checked_mul(at)?..)?.first_chunk::<POINT>()
    }

    pub fn proofs_of(&self, index: usize) -> &[u8] {
        let each = if self.version == 0 { POINT } else { POINT * COLUMNS };
        let from = each.saturating_mul(index);
        match self.proofs.get(from..from.saturating_add(each)) {
            Some(part) => part,
            None => &self.proofs[..0],
        }
    }

    pub fn bytes(&self) -> usize {
        let mut total = self.commitments.len().saturating_add(self.proofs.len());
        for row in self.held.iter() {
            total = total.saturating_add(row.len());
        }
        total
    }

    fn restore(&mut self, kzg: &kzg::Cells) -> bool {
        if self.whole() || self.columns.count_ones() < COLUMNS as u32 / 2 {
            return true;
        }
        let mut columns: Vec<usize> = Vec::with_capacity(COLUMNS / 2);
        for column in 0..COLUMNS {
            if columns.len() < COLUMNS / 2 && self.columns >> (column & 127) & 1 == 1 {
                columns.push(column);
            }
        }
        let Some(recovery) = kzg.recovery(columns.as_slice()) else { return false };
        let mut whole: Vec<Vec<u8>> = Vec::with_capacity(self.held.len());
        for row in self.held.iter() {
            let cells: Vec<&[u8]> = row.chunks(BYTES_PER_CELL).take(COLUMNS / 2).collect();
            match kzg.blob(&recovery, cells.as_slice()).and_then(|blob| kzg.extend(blob.as_slice())) {
                Some(cells) => whole.push(cells),
                None => return false,
            }
        }
        self.held = whole;
        self.columns = u128::MAX;
        true
    }
}

fn holds(sidecars: &[&Sidecar], kzg: &kzg::Cells) -> bool {
    let mut commitments: Vec<&[u8]> = Vec::new();
    let mut places: Vec<(usize, usize)> = Vec::new();
    let mut cells: Vec<&[u8]> = Vec::new();
    let mut proofs: Vec<&[u8]> = Vec::new();
    for sidecar in sidecars.iter() {
        for index in 0..sidecar.count() {
            let Some(commitment) = sidecar.commitment(index) else { return false };
            for column in 0..COLUMNS {
                if let Some(cell) = sidecar.cell(index, column) {
                    let Some(proof) = sidecar.proof(index, column) else { return false };
                    places.push((commitments.len(), column));
                    cells.push(cell);
                    proofs.push(proof.as_slice());
                }
            }
            commitments.push(commitment.as_slice());
        }
    }
    kzg.grid_holds(commitments.as_slice(), places.as_slice(), cells.as_slice(), proofs.as_slice())
}

fn blobs_hold(sidecar: &Sidecar, kzg: &kzg::Cells) -> bool {
    for index in 0..sidecar.count() {
        let (Some(commitment), Some(proof), Some(held)) = (sidecar.commitment(index), sidecar.proof(index, 0), sidecar.held.get(index)) else { return false };
        if !kzg.blob_holds(held.as_slice(), commitment, proof) {
            return false;
        }
    }
    true
}

fn judge(sidecars: &[&Sidecar], kzg: &kzg::Cells, out: &mut Vec<bool>) {
    if sidecars.is_empty() {
        return;
    }
    if holds(sidecars, kzg) {
        out.extend(sidecars.iter().map(|_| true));
    } else if sidecars.len() == 1 {
        out.push(false);
    } else {
        let half = sidecars.len() / 2;
        judge(&sidecars[..half], kzg, out);
        judge(&sidecars[half..], kzg, out);
    }
}

pub(crate) fn verify(sidecars: &mut [&mut Sidecar], kzg: &kzg::Cells) -> Vec<bool> {
    let celled: Vec<&Sidecar> = sidecars.iter().filter(|sidecar| sidecar.version == 1).map(|sidecar| &**sidecar).collect();
    let mut judged: Vec<bool> = Vec::with_capacity(celled.len());
    judge(celled.as_slice(), kzg, &mut judged);
    let mut at = 0;
    let mut out: Vec<bool> = Vec::with_capacity(sidecars.len());
    for sidecar in sidecars.iter_mut() {
        if sidecar.version == 0 {
            out.push(blobs_hold(sidecar, kzg));
            continue;
        }
        out.push(judged.get(at).copied().unwrap_or(false) && sidecar.restore(kzg));
        at = at.wrapping_add(1);
    }
    out
}
