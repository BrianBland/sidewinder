use json::{Kind, Value};

use crate::params::{data, fixed, given, list, maybe, defaulted, number, object, padded, quantity, text, word, Wrong};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockTag {
    Number(u64),
    Latest,
    Pending,
    Earliest,
    Safe,
    Finalized,
    Hash([u8; 32]),
}

fn named_tag(value: Option<Value>) -> Result<BlockTag, Wrong> {
    let text = text(value)?;
    Ok(match text {
        b"latest" => BlockTag::Latest,
        b"pending" => BlockTag::Pending,
        b"earliest" => BlockTag::Earliest,
        b"safe" => BlockTag::Safe,
        b"finalized" => BlockTag::Finalized,
        _ => BlockTag::Number(quantity(value)?),
    })
}

pub fn tag(value: Option<Value>) -> Result<BlockTag, Wrong> {
    let Some(asked) = given(value) else { return Ok(BlockTag::Latest) };
    if asked.kind() != Kind::Object {
        return named_tag(value);
    }
    match asked.get(b"blockNumber") {
        Some(number) if number.is_null() => Ok(BlockTag::Latest),
        Some(number) => named_tag(Some(number)),
        None => Ok(BlockTag::Hash(fixed(asked.get(b"blockHash"))?)),
    }
}

pub fn block_id(value: Option<Value>) -> Result<BlockTag, Wrong> {
    match value.and_then(|value| value.as_str_raw()) {
        Some(text) if text.len() == 66 => Ok(BlockTag::Hash(fixed(value)?)),
        _ => tag(value),
    }
}

pub const MAX_PROOF_KEYS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProofKey {
    pub slot: [u8; 32],
    pub full: bool,
}

pub fn proof_key(value: Option<Value>) -> Result<ProofKey, Wrong> {
    let text = text(value)?;
    let digits = if hex::has_prefix(text) { &text[2..] } else { text };
    Ok(ProofKey { slot: padded(digits)?, full: digits.len() > 62 })
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CallRequest {
    pub from: Option<[u8; 20]>,
    pub to: Option<[u8; 20]>,
    pub gas: Option<u64>,
    pub gas_price: Option<[u8; 32]>,
    pub max_fee_per_gas: Option<[u8; 32]>,
    pub max_priority_fee_per_gas: Option<[u8; 32]>,
    pub value: [u8; 32],
    pub input: Vec<u8>,
}

pub fn call_object(value: Option<Value>) -> Result<CallRequest, Wrong> {
    let call = object(value)?;
    let input = given(call.get(b"input")).or(call.get(b"data"));
    Ok(CallRequest {
        from: maybe(call.get(b"from"), fixed)?,
        to: maybe(call.get(b"to"), fixed)?,
        gas: maybe(call.get(b"gas"), quantity)?,
        gas_price: maybe(call.get(b"gasPrice"), word)?,
        max_fee_per_gas: maybe(call.get(b"maxFeePerGas"), word)?,
        max_priority_fee_per_gas: maybe(call.get(b"maxPriorityFeePerGas"), word)?,
        value: defaulted(call.get(b"value"), word, [0u8; 32])?,
        input: defaulted(input, data, Vec::new())?,
    })
}

pub const MAX_FILTER_ADDRESSES: usize = 256;
pub const MAX_FILTER_TOPICS: usize = 256;
pub const MAX_FEE_HISTORY_PERCENTILES: usize = 100;
pub const PERCENTILE_SCALE: u32 = 10_000;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogFilter {
    pub block_hash: Option<[u8; 32]>,
    pub from_block: Option<BlockTag>,
    pub to_block: Option<BlockTag>,
    pub addresses: Vec<[u8; 20]>,
    pub topics: Vec<Vec<[u8; 32]>>,
}

fn one_or_more<'a, const N: usize>(value: Option<Value<'a>>, most: usize) -> Result<Vec<[u8; N]>, Wrong> {
    match given(value) {
        None => Ok(Vec::new()),
        Some(several) if several.kind() == Kind::Array => list(value, most, fixed),
        Some(_) => {
            let mut one: Vec<[u8; N]> = Vec::with_capacity(1);
            one.push(fixed(value)?);
            Ok(one)
        }
    }
}

fn topics(value: Option<Value>) -> Result<Vec<Vec<[u8; 32]>>, Wrong> {
    list(value, 4, |topic| one_or_more(topic, MAX_FILTER_TOPICS))
}

pub fn log_filter(value: Option<Value>) -> Result<LogFilter, Wrong> {
    let filter = object(value)?;
    let read = LogFilter {
        block_hash: maybe(filter.get(b"blockHash"), fixed)?,
        from_block: maybe(filter.get(b"fromBlock"), tag)?,
        to_block: maybe(filter.get(b"toBlock"), tag)?,
        addresses: one_or_more(filter.get(b"address"), MAX_FILTER_ADDRESSES)?,
        topics: defaulted(filter.get(b"topics"), topics, Vec::new())?,
    };
    if read.block_hash.is_some() && (read.from_block.is_some() || read.to_block.is_some()) { Err(Wrong::Params) } else { Ok(read) }
}

pub fn new_filter(value: Option<Value>) -> Result<LogFilter, Wrong> {
    let filter = log_filter(value)?;
    if filter.block_hash.is_some() { Err(Wrong::Params) } else { Ok(filter) }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SubscriptionKind {
    NewHeads,
    Logs(LogFilter),
    Unsupported,
}

pub fn subscription(kind: Option<Value>, wanted: Option<Value>) -> Result<SubscriptionKind, Wrong> {
    match text(kind)? {
        b"newHeads" => match given(wanted) {
            None => Ok(SubscriptionKind::NewHeads),
            Some(_) => Err(Wrong::Params),
        },
        b"logs" => {
            let (mut addresses, mut kept) = (Vec::new(), Vec::new());
            if given(wanted).is_some() {
                let wanted = object(wanted)?;
                addresses = one_or_more(wanted.get(b"address"), MAX_FILTER_ADDRESSES)?;
                kept = defaulted(wanted.get(b"topics"), topics, Vec::new())?;
            }
            Ok(SubscriptionKind::Logs(LogFilter { block_hash: None, from_block: None, to_block: None, addresses, topics: kept }))
        }
        _ => Ok(SubscriptionKind::Unsupported),
    }
}

pub fn name(value: Option<Value>) -> Result<Vec<u8>, Wrong> {
    let mut name: Vec<u8> = Vec::new();
    match value {
        Some(value) if value.unescape_into(&mut name) && !name.is_empty() && name.len() <= 128 => Ok(name),
        _ => Err(Wrong::Params),
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FeeHistoryRequest {
    pub block_count: u64,
    pub newest_block: BlockTag,
    pub percentiles: Option<Vec<u32>>,
}

fn percentile(value: Option<Value>) -> Result<u32, Wrong> {
    let raw = value.and_then(|value| value.as_number_raw()).ok_or(Wrong::Params)?;
    let mut scaled: u32 = 0;
    let mut digit_worth: u32 = 0;
    for byte in raw.iter() {
        match (*byte, digit_worth) {
            (b'0'..=b'9', 0) => {
                scaled = scaled.saturating_mul(10).saturating_add((*byte - b'0') as u32 * PERCENTILE_SCALE);
            }
            (b'0'..=b'9', worth) => {
                digit_worth = if worth > 1 { worth / 10 } else { 1 };
                scaled = scaled.saturating_add(if worth > 1 { (*byte - b'0') as u32 * digit_worth } else { 0 });
            }
            (b'.', 0) => digit_worth = PERCENTILE_SCALE,
            _ => return Err(Wrong::Params),
        }
    }
    if scaled > 100 * PERCENTILE_SCALE { Err(Wrong::Params) } else { Ok(scaled) }
}

pub fn fee_history(count: Option<Value>, newest: Option<Value>, percentiles: Option<Value>) -> Result<FeeHistoryRequest, Wrong> {
    let percentiles = maybe(percentiles, |listed| list(listed, MAX_FEE_HISTORY_PERCENTILES, percentile))?;
    if percentiles.as_ref().is_some_and(|listed| listed.iter().zip(listed.iter().skip(1)).any(|(low, high)| low > high)) {
        return Err(Wrong::Params);
    }
    Ok(FeeHistoryRequest { block_count: number(count)?, newest_block: tag(Some(given(newest).ok_or(Wrong::Params)?))?, percentiles })
}

pub struct BloomProbe {
    groups: Vec<Vec<[u16; 3]>>,
}

impl BloomProbe {
    pub fn new(filter: &LogFilter) -> BloomProbe {
        let mut groups: Vec<Vec<[u16; 3]>> = Vec::with_capacity(5);
        groups.push(filter.addresses.iter().map(|address| types::bloom_bits(address.as_slice())).collect());
        for options in filter.topics.iter() {
            groups.push(options.iter().map(|topic| types::bloom_bits(topic.as_slice())).collect());
        }
        BloomProbe { groups }
    }

    pub fn may_match(&self, bloom: &[u8; 256]) -> bool {
        self.groups.iter().all(|group| group.is_empty() || group.iter().any(|bits| types::bloom_has(bloom, bits)))
    }
}

pub fn log_matches_filter(log: &evm::Log, filter: &LogFilter) -> bool {
    let topics = log.topics();
    (filter.addresses.is_empty() || filter.addresses.contains(&log.address))
        && filter.topics.iter().enumerate().all(|(at, options)| options.is_empty() || topics.get(at).is_some_and(|topic| options.contains(topic)))
}

pub type AccessList = Vec<([u8; 20], Vec<[u8; 32]>)>;

const MOST_LISTED: usize = 4096;

fn listed_account(value: Option<Value>) -> Result<([u8; 20], Vec<[u8; 32]>), Wrong> {
    let account = object(value)?;
    let keys = match account.get(b"storageKeys") {
        Some(keys) => list(Some(keys), MOST_LISTED, word)?,
        None => Vec::new(),
    };
    Ok((fixed(account.get(b"address"))?, keys))
}

pub fn access_list(call: Option<Value>) -> Result<AccessList, Wrong> {
    let accounts = defaulted(call.and_then(|call| call.get(b"accessList")), |accounts| list(accounts, MOST_LISTED, listed_account), Vec::new())?;
    let mut size = accounts.len();
    for (_, keys) in accounts.iter() {
        size = size.saturating_add(keys.len());
    }
    if size > MOST_LISTED { Err(Wrong::Params) } else { Ok(accounts) }
}

pub fn options(value: Option<Value>) -> Result<Vec<u8>, Wrong> {
    match given(value) {
        None => Ok(b"null".to_vec()),
        Some(_) => Ok(object(value)?.raw().to_vec()),
    }
}
