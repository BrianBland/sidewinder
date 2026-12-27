use ledger::bytes::fold;
use ledger::bytes::get_u32;
use ledger::bytes::get_u64;
use ledger::bytes::put_u32;
use ledger::bytes::put_u64;
use ledger::bytes::sum;
use ledger::bytes::word32;

pub const ENTRY: usize = 72;
pub const MOST_BYTES: usize = 1 << 28;
const COLUMNS_FROM: u32 = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Kind {
    Block,
    Envelope,
    Column(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mark {
    Kept(Kind),
    Orphaned,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub slot: u64,
    pub root: [u8; 32],
    pub at: u64,
    pub len: u32,
    pub mark: Mark,
    pub sum: u64,
}

fn number_of(mark: Mark) -> u32 {
    match mark {
        Mark::Kept(Kind::Block) => 0,
        Mark::Kept(Kind::Envelope) => 1,
        Mark::Orphaned => 2,
        Mark::Kept(Kind::Column(column)) => COLUMNS_FROM + column as u32,
    }
}

fn mark_of(number: u32) -> Option<Mark> {
    match number {
        0 => Some(Mark::Kept(Kind::Block)),
        1 => Some(Mark::Kept(Kind::Envelope)),
        2 => Some(Mark::Orphaned),
        _ => {
            if number >= COLUMNS_FROM && number < COLUMNS_FROM + 256 {
                Some(Mark::Kept(Kind::Column((number - COLUMNS_FROM) as u8)))
            } else {
                None
            }
        }
    }
}

pub fn key_of(root: &[u8; 32], kind: Kind) -> u64 {
    fold(get_u64(root.as_slice(), 0) ^ 0x9e37_79b9_7f4a_7c15, get_u64(root.as_slice(), 8) ^ (number_of(Mark::Kept(kind)) as u64 + 1).wrapping_mul(0xff51_afd7_ed55_8ccd))
}

impl Entry {
    pub fn write(&self, seed: u64) -> [u8; ENTRY] {
        let mut out = [0u8; ENTRY];
        let bytes = &mut out[..];
        put_u64(bytes, 0, self.slot);
        bytes[8..40].copy_from_slice(&self.root);
        put_u64(bytes, 40, self.at);
        put_u32(bytes, 48, self.len);
        put_u32(bytes, 52, number_of(self.mark));
        put_u64(bytes, 56, self.sum);
        let own = sum(seed, &bytes[..64]);
        put_u64(bytes, 64, own);
        out
    }

    pub fn read(bytes: &[u8], seed: u64) -> Option<Entry> {
        if bytes.len() != ENTRY || get_u64(bytes, 64) != sum(seed, &bytes[..64]) {
            return None;
        }
        let mark = mark_of(get_u32(bytes, 52))?;
        let len = get_u32(bytes, 48);
        if len as usize > MOST_BYTES {
            return None;
        }
        Some(Entry {
            slot: get_u64(bytes, 0),
            root: word32(&bytes[8..40]),
            at: get_u64(bytes, 40),
            len: len,
            mark: mark,
            sum: get_u64(bytes, 56),
        })
    }
}
