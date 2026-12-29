use crate::bytes::{push_u32, push_u64, Reader};
use crate::record::Receipt;

const SLOTS: usize = 8192;
const CUMULATIVE: u8 = 8;
const NONCE: u8 = 2;
const VERSION: u8 = 4;

pub struct Words {
    local: Vec<(u32, u32)>,
    shared: Vec<u32>,
    learned: Vec<(usize, u32)>,
    epoch: u32,
}

fn var(out: &mut Vec<u8>, value: u64) {
    let mut rest = value;
    while rest >= 128 {
        out.push((rest as u8) | 128);
        rest >>= 7;
    }
    out.push(rest as u8);
}

fn more(reader: &mut Reader<'_>, first: u8, bits: u32, limit: u32) -> Option<u64> {
    let mut value = (first as u64) & ((1u64 << (bits & 63)).wrapping_sub(1));
    let mut shift = bits;
    let mut tag = first;
    while tag & 128 != 0 {
        if shift >= limit || shift >= 64 {
            return None;
        }
        tag = reader.byte()?;
        if shift == 63 && tag > 1 {
            return None;
        }
        value |= ((tag & 127) as u64) << (shift & 63);
        shift = shift.saturating_add(7);
    }
    Some(value)
}

fn number(reader: &mut Reader<'_>) -> Option<u64> {
    let first = reader.byte()?;
    more(reader, first, 7, 64)
}

fn trimmed(input: &[u8]) -> &[u8] {
    let mut rest = input;
    while let Some((word, tail)) = rest.split_first_chunk::<8>() {
        let value = u64::from_be_bytes(*word);
        if value != 0 {
            return rest.get(value.leading_zeros() as usize / 8..).unwrap_or(rest);
        }
        rest = tail;
    }
    while let Some((&byte, tail)) = rest.split_first() {
        if byte != 0 {
            break;
        }
        rest = tail;
    }
    rest
}

fn home(value: &[u8]) -> usize {
    let tail = value.get(value.len().saturating_sub(8)..).unwrap_or(value);
    let key = if let Some(word) = tail.first_chunk::<8>() {
        u64::from_le_bytes(*word)
    } else {
        let mut key = 0u64;
        for byte in tail {
            key = (key << 8) | *byte as u64;
        }
        key
    };
    ((key ^ (key >> 32) ^ value.len() as u64).wrapping_mul(0x9e37_79b1_85eb_ca87) >> 51) as usize
}

fn literal(bytes: &[u8], index: usize) -> Option<&[u8]> {
    let (&length, tail) = bytes.get(index..)?.split_first()?;
    if length <= 32 { tail.get(..length as usize) } else { None }
}

impl Words {
    pub fn new() -> Words {
        let mut local = Vec::new();
        local.resize(SLOTS, (0, 0));
        let mut shared = Vec::new();
        shared.resize(SLOTS, u32::MAX);
        Words { local, shared, learned: Vec::new(), epoch: 0 }
    }

    pub fn reset(&mut self) {
        self.shared.fill(u32::MAX);
    }

    pub fn publish(&mut self, offset: usize) {
        for &(key, at) in self.learned.iter() {
            if let Some(existing) = self.shared.get_mut(key) {
                *existing = offset.saturating_add(at as usize) as u32;
            }
        }
    }

    fn write_word(&mut self, out: &mut Vec<u8>, start: usize, earlier: &[u8], bytes: &[u8]) {
        let value = trimmed(bytes);
        let at = out.len().saturating_sub(start);
        if value.len() >= 3 {
            let key = home(value);
            let near = self.local.get(key).and_then(|&(epoch, pos)| {
                if epoch == self.epoch { Some(pos as usize) } else { None }
            });
            let far = self.shared.get(key).copied().unwrap_or(u32::MAX) as usize;
            let reference = match near {
                Some(pos) if out.get(start..).and_then(|encoded| literal(encoded, pos)) == Some(value) => Some(at.saturating_sub(pos) << 1),
                _ if literal(earlier, far) == Some(value) => Some((far << 1) | 1),
                _ => None,
            };
            if let Some(reference) = reference {
                if reference < 64 {
                    out.push(64 | reference as u8);
                } else {
                    out.push(192 | (reference as u8 & 63));
                    var(out, (reference >> 6) as u64);
                }
                return;
            }
            if let Some(pos) = self.local.get_mut(key) {
                *pos = (self.epoch, at as u32);
            }
            self.learned.push((key, at as u32));
        }
        out.push(value.len() as u8);
        out.extend_from_slice(value);
    }

    pub fn encode(&mut self, out: &mut Vec<u8>, earlier: &[u8], receipts: &[Receipt]) {
        self.epoch = self.epoch.wrapping_add(1);
        self.learned.clear();
        let start = out.len();
        let mut cumulative = 0u64;
        for receipt in receipts {
            let reconstruct = receipt.cumulative_gas_used == cumulative.wrapping_add(receipt.gas_used);
            let flags = (receipt.success as u8) | ((receipt.deposit_nonce.is_some() as u8) << 1) | ((receipt.deposit_receipt_version.is_some() as u8) << 2) | ((reconstruct as u8) << 3);
            out.push(receipt.type_byte);
            out.push(flags);
            var(out, receipt.gas_used);
            cumulative = receipt.cumulative_gas_used;
            if !reconstruct {
                var(out, cumulative);
            }
            if let Some(nonce) = receipt.deposit_nonce {
                var(out, nonce);
            }
            if let Some(version) = receipt.deposit_receipt_version {
                var(out, version);
            }
            var(out, receipt.logs.len() as u64);
            for log in receipt.logs.iter() {
                self.write_word(out, start, earlier, log.address.as_slice());
                let topics = log.topics.get(..log.topic_count).unwrap_or(log.topics.as_slice());
                out.push(topics.len() as u8);
                for topic in topics {
                    self.write_word(out, start, earlier, topic.as_slice());
                }
                var(out, log.data.len() as u64);
                let mut body = log.data.as_slice();
                while let Some((word, tail)) = body.split_first_chunk::<32>() {
                    self.write_word(out, start, earlier, word.as_slice());
                    body = tail;
                }
                out.extend_from_slice(body);
            }
        }
    }
}

struct Receipts<'a> {
    encoded: &'a [u8],
    earlier: &'a [u8],
    reader: Reader<'a>,
    end: usize,
}

impl<'a> Receipts<'a> {
    fn word(&mut self, out: &mut Vec<u8>, width: usize) -> Option<()> {
        let at = self.encoded.len().checked_sub(self.reader.left())?;
        let tag = self.reader.byte()?;
        let value = if tag < 64 {
            self.reader.take(tag as usize)?
        } else if tag & 64 != 0 {
            let reference = more(&mut self.reader, tag, 6, 20)? as usize;
            let index = reference >> 1;
            if reference & 1 == 1 {
                literal(self.earlier, index)?
            } else {
                if index == 0 {
                    return None;
                }
                literal(self.encoded.get(..at)?, at.checked_sub(index)?)?
            }
        } else {
            return None;
        };
        let zeroes = [0u8; 32];
        let prefix = width.checked_sub(value.len())?;
        out.extend_from_slice(zeroes.get(..prefix)?);
        out.extend_from_slice(value);
        Some(())
    }

    fn log(&mut self, out: &mut Vec<u8>) -> Option<()> {
        self.word(out, 20)?;
        let topics = self.reader.byte()?;
        if topics > 4 {
            return None;
        }
        out.push(topics);
        for _ in 0..topics {
            self.word(out, 32)?;
        }
        let size = u32::try_from(number(&mut self.reader)?).ok()?;
        push_u32(out, size);
        if size as usize > self.end.checked_sub(out.len())? {
            return None;
        }
        for _ in 0..size / 32 {
            self.word(out, 32)?;
        }
        out.extend_from_slice(self.reader.take((size % 32) as usize)?);
        Some(())
    }
}

pub fn expand(bytes: &[u8], earlier: &[u8], size: usize, count: usize, out: &mut Vec<u8>) -> Option<()> {
    if bytes.len() == size {
        out.extend_from_slice(bytes);
        return Some(());
    }
    let end = out.len().checked_add(size)?;
    let mut logs = Receipts { encoded: bytes, earlier, reader: Reader::new(bytes), end };
    let mut cumulative = 0u64;
    for _ in 0..count {
        out.push(logs.reader.byte()?);
        let flags = logs.reader.byte()?;
        if flags > 15 {
            return None;
        }
        out.push(flags & 7);
        let gas = number(&mut logs.reader)?;
        push_u64(out, gas);
        cumulative = if flags & CUMULATIVE == 0 { number(&mut logs.reader)? } else { cumulative.wrapping_add(gas) };
        push_u64(out, cumulative);
        if flags & NONCE != 0 {
            push_u64(out, number(&mut logs.reader)?);
        }
        if flags & VERSION != 0 {
            push_u64(out, number(&mut logs.reader)?);
        }
        let total = u32::try_from(number(&mut logs.reader)?).ok()?;
        if (total as usize) > end.checked_sub(out.len())? / 25 {
            return None;
        }
        push_u32(out, total);
        for _ in 0..total {
            logs.log(out)?;
        }
    }
    if out.len() == end && logs.reader.left() == 0 { Some(()) } else { None }
}
