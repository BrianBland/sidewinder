use evm::Address;
use evm::Log;
use evm::B256;

use crate::bytes::{address, get_u32, get_u64, push_u32, push_u64, put_u32, put_u64, sum, word32, Reader};

pub const RECORD: usize = 64;
pub const SUM: usize = 8;
pub const MOST_HEADER: usize = 65_536;
const MOST_TRANSACTIONS: usize = 1_048_576;
const MOST_SECTION: usize = 1_073_741_824;
const MAGIC: u32 = 0x4b4c_4253;
const KIND_BLOCK: u8 = 1;
const KIND_CUT: u8 = 2;
const STAMPED: u8 = 1;
const EXTENDED: u8 = 2;
const SUCCESS: u8 = 1;
const HAS_NONCE: u8 = 2;
const HAS_VERSION: u8 = 4;
const BLOOM_AT: usize = 192;
const BLOOM: usize = 256;

#[derive(Clone)]
pub struct Receipt {
    pub type_byte: u8,
    pub success: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub logs: Vec<Log>,
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
}

pub struct Draft<'a> {
    pub number: u64,
    pub hash: &'a B256,
    pub header: &'a [u8],
    pub timestamp_millis: Option<u64>,
    pub transactions: Vec<&'a [u8]>,
    pub tx_hashes: &'a [B256],
    pub senders: &'a [Address],
    pub receipts: &'a [Receipt],
    pub withdrawals: &'a [u8],
    pub access_list: &'a [u8],
}

pub struct Block {
    pub number: u64,
    pub hash: B256,
    pub header: Vec<u8>,
    pub timestamp_millis: Option<u64>,
    pub transactions: Vec<Vec<u8>>,
    pub tx_hashes: Vec<B256>,
    pub senders: Vec<Address>,
    pub receipts: Vec<Receipt>,
    pub withdrawals: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Depth {
    Header,
    Logs,
    Whole,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Extent {
    pub header_end: u32,
    pub logs_end: u32,
    pub len: u32,
    pub transactions: u32,
}

impl Extent {
    pub fn none() -> Extent {
        Extent { header_end: 0, logs_end: 0, len: 0, transactions: 0 }
    }

    pub fn upto(&self, depth: Depth) -> usize {
        match depth {
            Depth::Header => self.header_end as usize,
            Depth::Logs => self.logs_end as usize,
            Depth::Whole => self.len as usize,
        }
    }
}

pub enum Shape {
    Block { number: u64, extent: Extent, list: u32 },
    Cut { from: u64 },
}

pub fn padded(len: usize) -> usize {
    len.wrapping_add(7) & !7
}

pub fn span(extent: &Extent, list: u32) -> usize {
    let whole = padded(extent.len as usize);
    if list == 0 { whole } else { whole + SUM + padded(list as usize) }
}

fn list_sum(record: &[u8], list: &[u8], seed: u64) -> u64 {
    sum(sum(seed, &record[RECORD..RECORD + 32]), list)
}

pub fn list_holds(record: &[u8], extent: &Extent, list: u32, seed: u64) -> bool {
    if list == 0 {
        return true;
    }
    let at = padded(extent.len as usize);
    let start = at + SUM;
    let end = start + list as usize;
    record.len() >= end && get_u64(record, at) == list_sum(record, &record[start..end], seed)
}

fn receipts_size(receipts: &[Receipt]) -> usize {
    let mut size = 0;
    for receipt in receipts {
        size += 22 + 8 * (receipt.deposit_nonce.is_some() as usize) + 8 * (receipt.deposit_receipt_version.is_some() as usize);
        for log in receipt.logs.iter() {
            size += 25 + 32 * log.topic_count + log.data.len();
        }
    }
    size
}

impl<'a> Draft<'a> {
    pub fn size(&self) -> usize {
        let mut bodies = 0;
        for raw in self.transactions.iter() {
            bodies += 4 + raw.len();
        }
        RECORD + 32 + self.header.len() + 52 * self.transactions.len() + receipts_size(self.receipts) + bodies + self.withdrawals.len()
    }

    pub fn span(&self) -> usize {
        let whole = padded(self.size());
        if self.access_list.is_empty() { whole } else { whole + SUM + padded(self.access_list.len()) }
    }

    fn is_extended(&self) -> bool {
        !self.withdrawals.is_empty() || !self.access_list.is_empty()
    }

    pub fn fits(&self) -> bool {
        let count = self.transactions.len();
        let whole = self.tx_hashes.len() == count && self.senders.len() == count && self.receipts.len() == count;
        if !whole || count > MOST_TRANSACTIONS || self.header.len() > MOST_HEADER || self.size() > MOST_SECTION || self.access_list.len() > MOST_SECTION {
            return false;
        }
        if self.is_extended() && self.timestamp_millis.is_some() {
            return false;
        }
        for receipt in self.receipts {
            for log in receipt.logs.iter() {
                if log.topic_count > 4 {
                    return false;
                }
            }
        }
        true
    }
}

fn append_receipt(out: &mut Vec<u8>, receipt: &Receipt) {
    let mut flags = 0;
    if receipt.success {
        flags |= SUCCESS;
    }
    if receipt.deposit_nonce.is_some() {
        flags |= HAS_NONCE;
    }
    if receipt.deposit_receipt_version.is_some() {
        flags |= HAS_VERSION;
    }
    out.push(receipt.type_byte);
    out.push(flags);
    push_u64(out, receipt.gas_used);
    push_u64(out, receipt.cumulative_gas_used);
    if let Some(nonce) = receipt.deposit_nonce {
        push_u64(out, nonce);
    }
    if let Some(version) = receipt.deposit_receipt_version {
        push_u64(out, version);
    }
    push_u32(out, receipt.logs.len() as u32);
    for log in receipt.logs.iter() {
        out.extend_from_slice(log.address.as_slice());
        out.push(log.topic_count as u8);
        for topic in &log.topics[..log.topic_count] {
            out.extend_from_slice(topic.as_slice());
        }
        push_u32(out, log.data.len() as u32);
        out.extend_from_slice(log.data.as_slice());
    }
}

pub fn append_block(out: &mut Vec<u8>, seed: u64, draft: &Draft) -> Extent {
    let at = out.len();
    out.resize(at + RECORD, 0);
    out.extend_from_slice(draft.hash.as_slice());
    out.extend_from_slice(draft.header);
    let header_end = out.len() - at;
    for hash in draft.tx_hashes {
        out.extend_from_slice(hash.as_slice());
    }
    let receipts_at = out.len();
    for receipt in draft.receipts {
        append_receipt(out, receipt);
    }
    let logs_end = out.len() - at;
    let receipts_len = out.len() - receipts_at;
    for sender in draft.senders {
        out.extend_from_slice(sender.as_slice());
    }
    let bodies_at = out.len();
    for raw in draft.transactions.iter() {
        push_u32(out, raw.len() as u32);
        out.extend_from_slice(raw);
    }
    let bodies_len = out.len() - bodies_at;
    out.extend_from_slice(draft.withdrawals);
    let len = out.len() - at;
    if !draft.access_list.is_empty() {
        out.resize(at + padded(len) + SUM, 0);
        out.extend_from_slice(draft.access_list);
    }
    let whole = out.len();
    let record = &mut out[at..whole];
    put_u32(record, 0, MAGIC);
    record[4] = KIND_BLOCK;
    record[5] = if draft.timestamp_millis.is_some() { STAMPED } else if draft.is_extended() { EXTENDED } else { 0 };
    put_u64(record, 8, draft.number);
    put_u32(record, 16, draft.header.len() as u32);
    put_u32(record, 20, draft.transactions.len() as u32);
    put_u32(record, 24, receipts_len as u32);
    put_u32(record, 28, bodies_len as u32);
    if record[5] == EXTENDED {
        put_u32(record, 32, draft.withdrawals.len() as u32);
        put_u32(record, 36, draft.access_list.len() as u32);
    } else {
        put_u64(record, 32, draft.timestamp_millis.unwrap_or(0));
    }
    seal(record, seed);
    out.resize(at + draft.span(), 0);
    Extent { header_end: header_end as u32, logs_end: logs_end as u32, len: len as u32, transactions: draft.transactions.len() as u32 }
}

pub fn append_cut(out: &mut Vec<u8>, seed: u64, from: u64) {
    let at = out.len();
    out.resize(at + RECORD, 0);
    let whole = out.len();
    let record = &mut out[at..whole];
    put_u32(record, 0, MAGIC);
    record[4] = KIND_CUT;
    put_u64(record, 8, from);
    seal(record, seed);
}

fn head_sum(record: &[u8], header_end: usize, seed: u64) -> u64 {
    sum(sum(seed, &record[..56]), &record[RECORD..header_end])
}

pub fn seal(record: &mut [u8], seed: u64) {
    let Some(shape) = shape_of(record) else { return };
    let header_end = match shape {
        Shape::Cut { .. } => RECORD,
        Shape::Block { extent, list, .. } => {
            if record.len() < extent.len as usize {
                return;
            }
            let logs = sum(seed, &record[extent.header_end as usize..extent.logs_end as usize]);
            let rest = sum(seed, &record[extent.logs_end as usize..extent.len as usize]);
            put_u64(record, 40, logs);
            put_u64(record, 48, rest);
            let list_at = padded(extent.len as usize);
            let list_end = list_at + SUM + list as usize;
            if list != 0 && record.len() >= list_end {
                let held = list_sum(record, &record[list_at + SUM..list_end], seed);
                put_u64(record, list_at, held);
            }
            extent.header_end as usize
        }
    };
    let head = head_sum(record, header_end, seed);
    put_u64(record, 56, head);
}

pub fn shape_of(record: &[u8]) -> Option<Shape> {
    if record.len() < RECORD || get_u32(record, 0) != MAGIC || record[6] != 0 || record[7] != 0 {
        return None;
    }
    let number = get_u64(record, 8);
    if number == u64::MAX {
        return None;
    }
    if record[4] == KIND_CUT {
        let mut at = 16;
        while at < 56 {
            if record[at] != 0 {
                return None;
            }
            at += 1;
        }
        return if record[5] == 0 { Some(Shape::Cut { from: number }) } else { None };
    }
    let stamped = record[5] == STAMPED;
    let extended = record[5] == EXTENDED;
    if record[4] != KIND_BLOCK || (!stamped && !extended && (record[5] != 0 || get_u64(record, 32) != 0)) {
        return None;
    }
    let (withdrawals, list) = if extended { (get_u32(record, 32) as usize, get_u32(record, 36)) } else { (0, 0) };
    if extended && (withdrawals > MOST_SECTION || list as usize > MOST_SECTION || (withdrawals == 0 && list == 0)) {
        return None;
    }
    let header = get_u32(record, 16) as usize;
    let count = get_u32(record, 20) as usize;
    let receipts = get_u32(record, 24) as usize;
    let bodies = get_u32(record, 28) as usize;
    if header > MOST_HEADER || count > MOST_TRANSACTIONS || receipts > MOST_SECTION || bodies > MOST_SECTION {
        return None;
    }
    let header_end = RECORD + 32 + header;
    let logs_end = header_end + 32 * count + receipts;
    let len = logs_end + 20 * count + bodies + withdrawals;
    if len > MOST_SECTION {
        return None;
    }
    Some(Shape::Block { number, extent: Extent { header_end: header_end as u32, logs_end: logs_end as u32, len: len as u32, transactions: count as u32 }, list })
}

pub fn head_holds(record: &[u8], header_end: usize, seed: u64) -> bool {
    record.len() >= header_end && header_end >= RECORD && get_u64(record, 56) == head_sum(record, header_end, seed)
}

pub fn logs_hold(record: &[u8], extent: &Extent, seed: u64) -> bool {
    get_u64(record, 40) == sum(seed, &record[extent.header_end as usize..extent.logs_end as usize])
}

pub fn rest_holds(record: &[u8], extent: &Extent, seed: u64) -> bool {
    get_u64(record, 48) == sum(seed, &record[extent.logs_end as usize..extent.len as usize])
}

pub fn hash_in(record: &[u8]) -> B256 {
    word32(&record[RECORD..RECORD + 32])
}

pub fn bloom_of(header: &[u8]) -> [u8; BLOOM] {
    let mut bloom = [0xffu8; BLOOM];
    if header.len() >= BLOOM_AT + BLOOM && header[0] == 0xf9 && header[BLOOM_AT - 3] == 0xb9 && header[BLOOM_AT - 2] == 1 && header[BLOOM_AT - 1] == 0 {
        bloom.copy_from_slice(&header[BLOOM_AT..BLOOM_AT + BLOOM]);
    }
    bloom
}

fn read_receipt(reader: &mut Reader) -> Option<Receipt> {
    let type_byte = reader.byte()?;
    let flags = reader.byte()?;
    if flags > SUCCESS + HAS_NONCE + HAS_VERSION {
        return None;
    }
    let gas_used = reader.u64()?;
    let cumulative_gas_used = reader.u64()?;
    let deposit_nonce = if flags & HAS_NONCE != 0 { Some(reader.u64()?) } else { None };
    let deposit_receipt_version = if flags & HAS_VERSION != 0 { Some(reader.u64()?) } else { None };
    let count = reader.u32()? as usize;
    if count > reader.left() / 25 {
        return None;
    }
    let mut logs: Vec<Log> = Vec::with_capacity(count);
    while logs.len() < count {
        let address = address(reader.take(20)?);
        let topic_count = reader.byte()? as usize;
        if topic_count > 4 {
            return None;
        }
        let mut topics = [[0u8; 32]; 4];
        let mut index = 0;
        while index < topic_count {
            topics[index] = word32(reader.take(32)?);
            index += 1;
        }
        let len = reader.u32()? as usize;
        logs.push(Log { address, topics, topic_count, data: reader.take(len)?.to_vec() });
    }
    Some(Receipt { type_byte, success: flags & SUCCESS != 0, gas_used, cumulative_gas_used, logs, deposit_nonce, deposit_receipt_version })
}

pub fn list_of(record: &[u8], seed: u64) -> Option<(usize, usize)> {
    let Some(Shape::Block { extent, list, .. }) = shape_of(record) else { return None };
    if record.len() < extent.header_end as usize || !head_holds(record, extent.header_end as usize, seed) {
        return None;
    }
    Some((padded(extent.len as usize), list as usize))
}

pub fn list_in(section: &[u8], hash: &B256, seed: u64) -> Option<Vec<u8>> {
    if section.len() < SUM || get_u64(section, 0) != sum(sum(seed, hash.as_slice()), &section[SUM..]) {
        return None;
    }
    Some(section[SUM..].to_vec())
}

pub fn decode(record: &[u8], seed: u64, depth: Depth) -> Option<Block> {
    let Some(Shape::Block { number, extent, .. }) = shape_of(record) else { return None };
    let header_end = extent.header_end as usize;
    let logs_end = extent.logs_end as usize;
    let len = extent.len as usize;
    let count = extent.transactions as usize;
    if record.len() < extent.upto(depth) || !head_holds(record, header_end, seed) {
        return None;
    }
    let mut block = Block {
        number,
        hash: hash_in(record),
        header: record[RECORD + 32..header_end].to_vec(),
        timestamp_millis: if record[5] == STAMPED { Some(get_u64(record, 32)) } else { None },
        transactions: Vec::new(),
        tx_hashes: Vec::new(),
        senders: Vec::new(),
        receipts: Vec::new(),
        withdrawals: Vec::new(),
    };
    if depth == Depth::Header {
        return Some(block);
    }
    if !logs_hold(record, &extent, seed) {
        return None;
    }
    let mut reader = Reader::new(&record[header_end..logs_end]);
    block.tx_hashes = Vec::with_capacity(count);
    while block.tx_hashes.len() < count {
        block.tx_hashes.push(word32(reader.take(32)?));
    }
    if count > reader.left() / 22 {
        return None;
    }
    block.receipts = Vec::with_capacity(count);
    while block.receipts.len() < count {
        block.receipts.push(read_receipt(&mut reader)?);
    }
    if reader.left() != 0 {
        return None;
    }
    if depth == Depth::Logs {
        return Some(block);
    }
    if !rest_holds(record, &extent, seed) {
        return None;
    }
    let mut reader = Reader::new(&record[logs_end..len]);
    block.senders = Vec::with_capacity(count);
    while block.senders.len() < count {
        block.senders.push(address(reader.take(20)?));
    }
    if count > reader.left() / 4 {
        return None;
    }
    block.transactions = Vec::with_capacity(count);
    while block.transactions.len() < count {
        let raw = reader.u32()? as usize;
        block.transactions.push(reader.take(raw)?.to_vec());
    }
    let withdrawals = if record[5] == EXTENDED { get_u32(record, 32) as usize } else { 0 };
    block.withdrawals = reader.take(withdrawals)?.to_vec();
    if reader.left() != 0 {
        return None;
    }
    Some(block)
}
