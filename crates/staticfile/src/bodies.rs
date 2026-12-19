use crate::Error;
use mdbx::{Cursor, Env};

pub const BLOCK_BODY_INDICES: &[u8] = b"BlockBodyIndices";
const SCAN_ATTEMPTS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxRange {
    pub first: u64,
    pub count: u64,
}

fn uint(bytes: &[u8], at: usize, length: usize) -> Option<u64> {
    if length > 8 || at + length > bytes.len() {
        return None;
    }
    let mut value = 0u64;
    let mut index = 0;
    while index < length {
        value = (value << 8) | bytes[at + index] as u64;
        index += 1;
    }
    Some(value)
}

pub fn decode_body_indices(value: &[u8]) -> Option<TxRange> {
    if value.len() == 0 {
        return None;
    }
    let first_length = (value[0] & 0xf) as usize;
    let count_length = (value[0] >> 4) as usize;
    if value.len() != 1 + first_length + count_length {
        return None;
    }
    let first = uint(value, 1, first_length)?;
    let count = uint(value, 1 + first_length, count_length)?;
    Some(TxRange { first, count })
}

pub struct BodyIndex {
    env: Env<'static>,
}

fn lift<T>(result: Result<T, mdbx::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Mdbx(error)),
    }
}

impl BodyIndex {
    pub fn open(database_path: &[u8]) -> Result<BodyIndex, Error> {
        let env = lift(Env::open(database_path))?;
        Ok(BodyIndex { env })
    }

    fn scan(&self, first_block: u64, count: usize, out: &mut Vec<TxRange>) -> Result<bool, Error> {
        out.clear();
        let snapshot = lift(self.env.snapshot())?;
        let mut cursor = lift(Cursor::open(&self.env, &snapshot, BLOCK_BODY_INDICES))?;
        let mut found = lift(cursor.seek_exact(&first_block.to_be_bytes()))?;
        let mut block = first_block;
        while out.len() < count {
            if !found {
                return Err(Error::OutOfRange);
            }
            let (key, value) = lift(cursor.entry())?;
            if key.len() != 8 || uint(key, 0, 8) != Some(block) {
                return Err(Error::OutOfRange);
            }
            match decode_body_indices(value) {
                Some(range) => out.push(range),
                None => return Err(Error::Compact),
            }
            block += 1;
            if out.len() < count {
                found = lift(cursor.next())?;
            }
        }
        lift(self.env.is_current(&snapshot))
    }

    pub fn ranges(&self, first_block: u64, count: usize, out: &mut Vec<TxRange>) -> Result<(), Error> {
        let mut attempt = 0;
        let mut failure = Error::UnstableSnapshot;
        while attempt < SCAN_ATTEMPTS {
            match self.scan(first_block, count, out) {
                Ok(true) => return Ok(()),
                Ok(false) => failure = Error::UnstableSnapshot,
                Err(error) => failure = error,
            }
            attempt += 1;
        }
        out.clear();
        Err(failure)
    }

    pub fn range(&self, block: u64) -> Result<TxRange, Error> {
        let mut out = Vec::with_capacity(1);
        self.ranges(block, 1, &mut out)?;
        Ok(out[0])
    }
}
