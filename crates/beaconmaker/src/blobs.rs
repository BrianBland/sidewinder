use std::sync::Mutex;
use std::sync::OnceLock;

use kzg::Cells;
use kzg::Committer;
use kzg::cells::BYTES_PER_CELL;
use kzg::cells::COLUMNS;

pub const MOST_BLOBS: usize = 6;
pub const PROVEN: usize = MOST_BLOBS;
const BLOB_BYTES: usize = 131_072;
const NO_QUOTIENT: [u8; 48] = {
    let mut bytes = [0u8; 48];
    bytes[0] = 0xc0;
    bytes
};

pub struct Blob {
    pub commitment: [u8; 48],
    pub cells: Vec<u8>,
    pub proofs: Vec<[u8; 48]>,
}

impl Blob {
    pub fn cell(&self, column: usize) -> &[u8] {
        &self.cells[column * BYTES_PER_CELL..(column + 1) * BYTES_PER_CELL]
    }
}

struct Pool {
    cells: Cells,
    committer: Committer,
    made: Vec<Option<&'static Blob>>,
}

fn content(number: usize) -> Vec<u8> {
    let mut blob = vec![0u8; BLOB_BYTES];
    let mut at: usize = 0;
    while at < BLOB_BYTES / 32 {
        blob[32 * at + 1] = number as u8 + 1;
        blob[32 * at + 31] = 0x5d;
        at += 1;
    }
    blob
}

fn pool() -> &'static Mutex<Pool> {
    static POOL: OnceLock<Mutex<Pool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Pool { cells: Cells::new(), committer: Committer::new(), made: Vec::new() }))
}

fn sparse() -> Vec<u8> {
    let mut blob = vec![0u8; BLOB_BYTES];
    let mut at: usize = 0;
    while at < BLOB_BYTES / 32 {
        blob[32 * at + 28..32 * at + 32].copy_from_slice(&(at as u32 % 7).wrapping_mul(2_654_435_761).to_be_bytes());
        at += 1;
    }
    blob
}

pub fn blob(number: usize) -> Option<&'static Blob> {
    if number > PROVEN {
        return None;
    }
    let mut pool = pool().lock().ok()?;
    if pool.made.len() <= PROVEN {
        pool.made.resize(PROVEN + 1, None);
    }
    if let Some(made) = pool.made[number] {
        return Some(made);
    }
    let plain = if number == PROVEN { sparse() } else { content(number) };
    let commitment = pool.committer.commit(plain.as_slice())?;
    let cells = pool.cells.extend(plain.as_slice())?;
    let proofs = if number == PROVEN { pool.cells.prove(&pool.committer, plain.as_slice())? } else { vec![NO_QUOTIENT; COLUMNS] };
    if cells.len() != COLUMNS * BYTES_PER_CELL || proofs.len() != COLUMNS {
        return None;
    }
    let made: &'static Blob = Box::leak(Box::new(Blob { commitment: commitment, cells: cells, proofs: proofs }));
    pool.made[number] = Some(made);
    Some(made)
}
