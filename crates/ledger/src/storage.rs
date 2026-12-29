use crate::bytes::{get_u32, get_u64, put_u32, put_u64, sum};
use crate::pack::{expand, Packer, PIECE};
use crate::record::{padded, span, Depth, Extent, Receipt};

pub const META: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    pub back: u32,
    pub logs: u32,
    pub body: u32,
}

impl Stored {
    pub fn empty() -> Stored {
        Stored { back: 0, logs: 0, body: 0 }
    }

    pub fn read(bytes: &[u8; META]) -> Stored {
        Stored { back: get_u32(bytes, 0), logs: get_u32(bytes, 4), body: get_u32(bytes, 8) }
    }

    pub fn hash_end(extent: &Extent) -> usize {
        (extent.header_end as usize).saturating_add(32usize.saturating_mul(extent.transactions as usize))
    }

    pub fn logs_end(&self, extent: &Extent) -> usize {
        Self::hash_end(extent).saturating_add(META).saturating_add(self.logs as usize)
    }

    pub fn end(&self, extent: &Extent) -> usize {
        self.logs_end(extent).saturating_add(self.body as usize)
    }

    pub fn span(&self, extent: &Extent, list: u32) -> usize {
        padded(self.end(extent)).saturating_add(span(extent, list).saturating_sub(padded(extent.len as usize)))
    }

    pub fn fits(&self, extent: &Extent) -> bool {
        let hashes = Self::hash_end(extent);
        hashes <= extent.logs_end as usize && extent.logs_end <= extent.len
            && self.back as usize <= PIECE
            && self.logs as usize <= (extent.logs_end as usize).saturating_sub(hashes)
            && self.body <= extent.len.saturating_sub(extent.logs_end)
    }

    pub fn unpack(&self, input: &[u8], earlier: &[u8], extent: &Extent, depth: Depth, seed: u64, output: &mut Vec<u8>) -> Option<()> {
        if !self.fits(extent) || earlier.len() != self.back as usize {
            return None;
        }
        let hashes = Self::hash_end(extent);
        let meta = input.get(hashes..)?.first_chunk::<META>()?;
        if *self != Stored::read(meta) || get_u64(meta.as_slice(), 12) != check(seed, earlier, meta.get(..12)?) {
            return None;
        }
        output.clear();
        output.reserve(extent.upto(depth));
        output.extend_from_slice(input.get(..hashes)?);
        let logs_end = self.logs_end(extent);
        crate::words::expand(input.get(hashes.saturating_add(META)..logs_end)?, earlier, (extent.logs_end as usize).checked_sub(hashes)?, extent.transactions as usize, output)?;
        if depth == Depth::Whole {
            expand(input.get(logs_end..self.end(extent))?, earlier, extent.len.checked_sub(extent.logs_end)? as usize, output)?;
        }
        Some(())
    }
}

fn check(seed: u64, earlier: &[u8], lengths: &[u8]) -> u64 {
    sum(sum(seed, earlier), lengths)
}

pub fn write(packer: &mut Packer, output: &mut Vec<u8>, raw: &[u8], extent: &Extent, receipts: &[Receipt], seed: u64) -> Stored {
    let start = output.len();
    let hashes = Stored::hash_end(extent);
    let logs_end = extent.logs_end as usize;
    let end = extent.len as usize;
    let (Some(head), Some(logs), Some(body), Some(list)) =
        (raw.get(..hashes), raw.get(hashes..logs_end), raw.get(logs_end..end), raw.get(padded(end)..))
    else { return Stored::empty() };
    if packer.starts(raw.len()) {
        packer.reset();
    }
    let back = packer.bytes.len();
    if back == 0 {
        packer.check = crate::bytes::Prefix::new(seed);
    }
    output.extend_from_slice(head);
    let meta = output.len();
    let first = meta.saturating_add(META);
    output.resize(first, 0);
    let coded = if logs.len() <= PIECE {
        packer.words.encode(output, packer.bytes.as_slice(), receipts);
        output.len().saturating_sub(first) < logs.len()
    } else { false };
    if !coded {
        output.truncate(first);
        output.extend_from_slice(logs);
    }
    let second = output.len();
    packer.encode(body, output);
    let until = output.len();
    let stored = Stored { back: back as u32, logs: second.saturating_sub(first) as u32, body: until.saturating_sub(second) as u32 };
    let mut fields = [0u8; META];
    put_u32(fields.as_mut_slice(), 0, stored.back);
    put_u32(fields.as_mut_slice(), 4, stored.logs);
    put_u32(fields.as_mut_slice(), 8, stored.body);
    let checksum = sum(packer.check.sum(), &fields[..12]);
    put_u64(fields.as_mut_slice(), 12, checksum);
    if let Some(place) = output.get_mut(meta..).and_then(|tail| tail.first_chunk_mut::<META>()) {
        *place = fields;
    }
    output.resize(start.saturating_add(padded(until.saturating_sub(start))), 0);
    output.extend_from_slice(list);
    if back.saturating_add(output.len().saturating_sub(start)) <= PIECE {
        if coded {
            packer.words.publish(back.saturating_add(first.saturating_sub(start)));
        }
        if let Some(encoded) = output.get(second..until) {
            remember(packer, encoded, body.len(), back.saturating_add(second.saturating_sub(start)));
        }
        if let Some(record) = output.get(start..) {
            packer.check.append(record);
            packer.bytes.extend_from_slice(record);
        }
        packer.blocks = packer.blocks.saturating_add(1);
    } else {
        packer.reset();
    }
    stored
}

fn remember(packer: &mut Packer, encoded: &[u8], plain: usize, offset: usize) {
    if encoded.len() == plain {
        packer.remember(encoded, offset);
    } else {
        packer.remember_stream(encoded, offset);
    }
}
