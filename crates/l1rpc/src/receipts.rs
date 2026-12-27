use chainspec::ChainConfig;
use derive::L1Epoch;

use crate::block::Block;
use crate::field;
use crate::field::Fault;

struct LogSpan {
    address: [u8; 20],
    topics: usize,
    topics_end: usize,
    data: usize,
    data_end: usize,
}

struct ReceiptSpan {
    type_byte: u8,
    success: bool,
    cumulative_gas_used: u64,
    logs: usize,
    logs_end: usize,
}

pub fn decode_epoch(reply: &[u8], block: &Block, config: &ChainConfig) -> Result<L1Epoch, Fault> {
    let document = field::parse(reply)?;
    let list = field::result(&document)?;
    if list.kind() != json::Kind::Array {
        return Err(Fault::Invalid("receipts"));
    }
    if list.len() != block.transactions.len() {
        return Err(Fault::ReceiptCount);
    }
    let mut data: Vec<u8> = Vec::new();
    let mut topics: Vec<[u8; 32]> = Vec::new();
    let mut log_spans: Vec<LogSpan> = Vec::new();
    let mut receipt_spans: Vec<ReceiptSpan> = Vec::with_capacity(list.len());
    let mut items = list.iter_array();
    loop {
        let item = match items.next() {
            Some(item) => item,
            None => break,
        };
        let kind = match field::optional_number(&item, "type")? {
            Some(kind) => kind,
            None => 0,
        };
        if kind > 4 {
            return Err(Fault::TransactionType(kind));
        }
        let logs_at = log_spans.len();
        let logs = field::required(&item, "logs")?;
        if logs.kind() != json::Kind::Array {
            return Err(Fault::Invalid("logs"));
        }
        let mut entries = logs.iter_array();
        loop {
            let log = match entries.next() {
                Some(log) => log,
                None => break,
            };
            let topics_at = topics.len();
            let list = field::required(&log, "topics")?;
            if list.kind() != json::Kind::Array {
                return Err(Fault::Invalid("topics"));
            }
            let mut members = list.iter_array();
            loop {
                match members.next() {
                    Some(topic) => topics.push(field::fixed_of::<32>(&topic, "topics")?),
                    None => break,
                }
            }
            let data_at = data.len();
            field::bytes(&log, "data", &mut data)?;
            log_spans.push(LogSpan {
                address: field::fixed::<20>(&log, "address")?,
                topics: topics_at,
                topics_end: topics.len(),
                data: data_at,
                data_end: data.len(),
            });
        }
        receipt_spans.push(ReceiptSpan {
            type_byte: kind as u8,
            success: field::number(&item, "status")? == 1,
            cumulative_gas_used: field::number(&item, "cumulativeGasUsed")?,
            logs: logs_at,
            logs_end: log_spans.len(),
        });
    }
    let mut logs: Vec<types::Log> = Vec::with_capacity(log_spans.len());
    let mut index: usize = 0;
    while index < log_spans.len() {
        let span = &log_spans[index];
        let log_topics = match topics.get(span.topics..span.topics_end) {
            Some(log_topics) => log_topics,
            None => return Err(Fault::Invalid("topics")),
        };
        let log_data = match data.get(span.data..span.data_end) {
            Some(log_data) => log_data,
            None => return Err(Fault::Invalid("data")),
        };
        logs.push(types::Log { address: span.address, topics: log_topics, data: log_data });
        index += 1;
    }
    let mut receipts: Vec<types::Receipt> = Vec::with_capacity(receipt_spans.len());
    let mut encoded: Vec<u8> = Vec::new();
    let mut ends: Vec<usize> = Vec::with_capacity(receipt_spans.len());
    index = 0;
    while index < receipt_spans.len() {
        let span = &receipt_spans[index];
        let receipt_logs = match logs.get(span.logs..span.logs_end) {
            Some(receipt_logs) => receipt_logs,
            None => return Err(Fault::Invalid("logs")),
        };
        let receipt = types::Receipt {
            type_byte: span.type_byte,
            success: span.success,
            cumulative_gas_used: span.cumulative_gas_used,
            logs: receipt_logs,
            deposit_nonce: None,
            deposit_receipt_version: None,
        };
        receipt.encode_for_root(&mut encoded);
        ends.push(encoded.len());
        receipts.push(receipt);
        index += 1;
    }
    let mut leaves: Vec<&[u8]> = Vec::with_capacity(ends.len());
    let mut start: usize = 0;
    index = 0;
    while index < ends.len() {
        let leaf = match encoded.get(start..ends[index]) {
            Some(leaf) => leaf,
            None => return Err(Fault::Invalid("receipts")),
        };
        leaves.push(leaf);
        start = ends[index];
        index += 1;
    }
    if types::ordered_trie_root(leaves.as_slice()) != block.receipts_root {
        return Err(Fault::ReceiptsRoot);
    }
    match L1Epoch::try_from_receipts(config, block.header, receipts.as_slice()) {
        Some(epoch) => Ok(epoch),
        None => Err(Fault::Invalid("logs")),
    }
}
