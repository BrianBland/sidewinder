use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard};

use keyed::HashMap;

use evm::Address;
use evm::B256;
use json::Writer;
use ledger::{Depth, Ledger, Place};

pub const SERVER_ERROR: i32 = -32000;
pub const LIMIT_EXCEEDED: i32 = -32005;
pub const NOT_FOUND: i32 = -32001;
pub const PRUNED: i32 = 4444;
const MAX_FEE_BLOCKS: u64 = 1024;
const MOST_LOOKS: usize = 4;
const MOST_COMPLAINTS: u64 = 20;

pub use ledger::Receipt;

pub fn receipt_from_summary(summary: node::ReceiptSummary) -> Receipt {
    Receipt {
        type_byte: summary.type_byte,
        success: summary.success,
        gas_used: summary.gas_used,
        cumulative_gas_used: summary.cumulative_gas_used,
        logs: summary.logs,
        deposit_nonce: summary.deposit_nonce,
        deposit_receipt_version: summary.deposit_receipt_version,
    }
}

pub fn receipt_from_executed(receipt: &executor::ExecutedReceipt) -> Receipt {
    Receipt {
        type_byte: receipt.type_byte,
        success: receipt.success,
        gas_used: receipt.gas_used,
        cumulative_gas_used: receipt.cumulative_gas_used,
        logs: receipt.logs.clone(),
        deposit_nonce: receipt.deposit_nonce,
        deposit_receipt_version: receipt.deposit_receipt_version,
    }
}

pub struct Entry {
    hash: B256,
    header: Vec<u8>,
    transactions: Vec<Vec<u8>>,
    receipts: Vec<Receipt>,
    tx_hashes: Vec<B256>,
    senders: OnceLock<Vec<Address>>,
    whole: bool,
    timestamp_millis: Option<u64>,
}

const ENTRY_OVERHEAD: usize = 512;
const TRANSACTION_OVERHEAD: usize = 256;
const LOG_OVERHEAD: usize = 184;

impl Entry {
    fn from_disk(block: ledger::Block) -> Entry {
        let known = OnceLock::new();
        let _ = known.set(block.senders);
        Entry {
            hash: block.hash,
            header: block.header,
            transactions: block.transactions,
            receipts: block.receipts,
            tx_hashes: block.tx_hashes,
            senders: known,
            whole: true,
            timestamp_millis: block.timestamp_millis,
        }
    }

    pub fn is_whole(&self) -> bool {
        self.whole
    }

    pub fn draft(&self) -> ledger::Draft<'_> {
        ledger::Draft {
            number: self.number(),
            hash: &self.hash,
            header: self.header.as_slice(),
            timestamp_millis: self.timestamp_millis,
            transactions: self.transactions.as_slice(),
            tx_hashes: self.tx_hashes.as_slice(),
            senders: self.senders(),
            receipts: self.receipts.as_slice(),
        }
    }

    pub fn hash(&self) -> B256 {
        self.hash
    }

    pub fn number(&self) -> u64 {
        self.header().number
    }

    pub fn bytes_weight(&self) -> usize {
        self.weight()
    }

    pub fn render_header(&self, out: &mut Writer) {
        let header = self.header();
        rpc::write_header(out, &header, &self.hash, self.timestamp_millis);
    }

    pub fn bloom_may_match(&self, probe: &rpc::BloomProbe) -> bool {
        let header = self.header();
        probe.may_match(&header.logs_bloom)
    }

    pub fn total_logs(&self) -> usize {
        self.receipts.iter().map(|receipt| receipt.logs.len()).sum()
    }

    pub fn log_locations(&self) -> Vec<(u32, u32)> {
        let mut out = Vec::with_capacity(self.total_logs());
        for (tx_index, receipt) in self.receipts.iter().enumerate() {
            for log_in_tx in 0..receipt.logs.len() {
                out.push((tx_index as u32, log_in_tx as u32));
            }
        }
        out
    }

    pub fn log_matches_at(&self, tx_index: usize, log_in_tx: usize, filter: &rpc::LogFilter) -> bool {
        rpc::log_matches_filter(&self.receipts[tx_index].logs[log_in_tx], filter)
    }

    pub fn render_log_at(&self, tx_index: usize, log_in_tx: usize, log_index: u64, removed: bool) -> Vec<u8> {
        let header = self.header();
        let placement = self.placement(&header, tx_index);
        let mut out = Writer::new();
        rpc::write_log_with_removed(&mut out, &self.receipts[tx_index].logs[log_in_tx], &placement, &self.tx_hashes[tx_index], log_index, removed);
        out.into_bytes()
    }

    pub fn write_matching_logs(
        &self,
        filter: &rpc::LogFilter,
        probe: &rpc::BloomProbe,
        removed: bool,
        emitted: &mut usize,
        most_logs: usize,
        most_bytes: usize,
        out: &mut Writer,
    ) -> Result<(), Refusal> {
        let header = self.header();
        if !probe.may_match(&header.logs_bloom) {
            return Ok(());
        }
        let mut log_index: u64 = 0;
        for (index, receipt) in self.receipts.iter().enumerate() {
            let placement = self.placement(&header, index);
            for log in receipt.logs.iter() {
                if rpc::log_matches_filter(log, filter) {
                    *emitted += 1;
                    if *emitted > most_logs {
                        return refuse(LIMIT_EXCEEDED, format!("query returned more than {} results", most_logs));
                    }
                    rpc::write_log_with_removed(out, log, &placement, &self.tx_hashes[index], log_index, removed);
                    if out.as_slice().len() > most_bytes {
                        return refuse(LIMIT_EXCEEDED, format!("query returned more than {} bytes", most_bytes));
                    }
                }
                log_index += 1;
            }
        }
        Ok(())
    }

    fn weight(&self) -> usize {
        let transactions: usize = self.transactions.iter().map(|raw| raw.len() + TRANSACTION_OVERHEAD).sum();
        let logs: usize = self.receipts.iter().flat_map(|receipt| receipt.logs.iter()).map(|log| log.data.len() + LOG_OVERHEAD).sum();
        ENTRY_OVERHEAD + self.header.len() + transactions + logs
    }

    fn header(&self) -> types::Header<'_> {
        types::decode_header(self.header.as_slice()).expect("stored header")
    }

    fn views(&self) -> Vec<&[u8]> {
        self.transactions.iter().map(|raw| raw.as_slice()).collect()
    }

    fn senders(&self) -> &[Address] {
        self.senders.get_or_init(|| executor::recover_senders(self.views().as_slice()).into_iter().map(|sender| sender.unwrap_or([0u8; 20])).collect())
    }

    fn placement(&self, header: &types::Header, index: usize) -> rpc::Placement {
        rpc::Placement {
            block_hash: self.hash,
            block_number: header.number,
            index: index as u64,
            timestamp: header.timestamp,
            timestamp_millis: self.timestamp_millis,
            base_fee: header.base_fee.map(|fee| fee.low_u64()).unwrap_or(0),
        }
    }

    fn write_transaction(&self, header: &types::Header, index: usize, out: &mut Writer) {
        let placement = self.placement(header, index);
        let facts = self.receipts.get(index).and_then(|receipt| receipt.deposit_nonce.map(|nonce| rpc::DepositFacts { nonce, receipt_version: receipt.deposit_receipt_version }));
        rpc::write_transaction(out, self.transactions[index].as_slice(), &self.senders()[index], Some(&placement), facts.as_ref());
    }

    fn render_block(&self, full: bool, out: &mut Writer) {
        let header = self.header();
        let size = rpc::block_size(self.header.as_slice(), self.views().as_slice(), header.withdrawals_root.is_some());
        let mut rendered = Writer::new();
        if full {
            rendered.begin_array();
            for index in 0..self.transactions.len() {
                self.write_transaction(&header, index, &mut rendered);
            }
            rendered.end_array();
        }
        let body = if full { rpc::Body::Full(rendered.as_slice()) } else { rpc::Body::Hashes(self.tx_hashes.as_slice()) };
        rpc::write_block(out, &header, &self.hash, size, self.timestamp_millis, body);
    }

    fn render_transaction(&self, index: usize, out: &mut Writer) {
        self.write_transaction(&self.header(), index, out);
    }

    fn l1_info(&self) -> Option<l1fee::L1BlockInfo> {
        let first = self.transactions.first()?;
        let tx = types::decode(first.as_slice()).ok()?;
        l1fee::parse_l1_info(tx.input()).ok()
    }

    fn write_receipt(&self, chain: &chainspec::ChainConfig, header: &types::Header, info: Option<&l1fee::L1BlockInfo>, index: usize, first_log_index: usize, out: &mut Writer) -> bool {
        let raw = self.transactions[index].as_slice();
        let Ok(tx) = types::decode(raw) else { return false };
        let receipt = &self.receipts[index];
        let sender = self.senders()[index];
        let placement = self.placement(header, index);
        let nonce = if tx.is_deposit() { receipt.deposit_nonce.unwrap_or(0) } else { tx.nonce };
        let (blob_gas_used, op) = match info {
            Some(info) => {
                let (blob_gas_used, op) = rpc::op_receipt_facts(info, raw, chain.fork_at(header.timestamp));
                (blob_gas_used, Some(op))
            }
            None => (None, None),
        };
        let bloom = executor::bloom_of(receipt.logs.as_slice());
        let facts = rpc::ReceiptFacts {
            type_byte: receipt.type_byte,
            success: receipt.success,
            gas_used: receipt.gas_used,
            cumulative_gas_used: receipt.cumulative_gas_used,
            logs: receipt.logs.as_slice(),
            first_log_index: first_log_index as u64,
            bloom: &bloom,
            deposit_nonce: receipt.deposit_nonce,
            deposit_receipt_version: receipt.deposit_receipt_version,
            effective_gas_price: rpc::effective_gas_price(raw, placement.base_fee).unwrap_or(u256::U256::ZERO),
            blob_gas_used,
            from: sender,
            to: tx.to,
            contract_address: if tx.is_create() { Some(rpc::create_address(&sender, nonce)) } else { None },
            transaction_hash: self.tx_hashes[index],
            op,
        };
        rpc::write_receipt(out, &facts, &placement);
        true
    }

    fn render_receipt(&self, chain: &chainspec::ChainConfig, index: usize, out: &mut Writer) -> bool {
        let first_log_index = self.receipts[..index].iter().map(|earlier| earlier.logs.len()).sum();
        self.write_receipt(chain, &self.header(), self.l1_info().as_ref(), index, first_log_index, out)
    }

    fn render_receipts(&self, chain: &chainspec::ChainConfig, out: &mut Writer) -> bool {
        let header = self.header();
        let info = self.l1_info();
        out.begin_array();
        let mut first_log_index: usize = 0;
        for index in 0..self.receipts.len() {
            if !self.write_receipt(chain, &header, info.as_ref(), index, first_log_index, out) {
                return false;
            }
            first_log_index += self.receipts[index].logs.len();
        }
        out.end_array();
        true
    }
}

struct Kept {
    ticket: u64,
    entry: Arc<Entry>,
}

pub struct History {
    blocks: BTreeMap<u64, Kept>,
    numbers: HashMap<B256, u64>,
    located: HashMap<B256, (u64, u32)>,
    capacity: usize,
    budget: usize,
    held: usize,
    tickets: u64,
    settled: Option<Arc<AtomicU64>>,
    ceiling: u64,
    cuts: u64,
}

pub struct Inserted {
    pub removed: Vec<Arc<Entry>>,
    pub added: Option<Arc<Entry>>,
    pub ticket: u64,
}

#[derive(Debug)]
pub struct Refusal {
    pub code: i32,
    pub message: String,
}

fn refuse<T>(code: i32, message: String) -> Result<T, Refusal> {
    Err(Refusal { code, message })
}

impl History {
    pub fn new(capacity: usize, budget: usize) -> History {
        History {
            blocks: BTreeMap::new(),
            numbers: HashMap::default(),
            located: HashMap::default(),
            capacity,
            budget,
            held: 0,
            tickets: 0,
            settled: None,
            ceiling: 0,
            cuts: 0,
        }
    }

    pub fn above_disk(&mut self, settled: Arc<AtomicU64>, head: u64) {
        self.settled = Some(settled);
        self.ceiling = head;
    }

    pub fn skip(&mut self) -> u64 {
        self.tickets += 1;
        self.tickets
    }

    pub fn insert(&mut self, number: u64, hash: B256, header: Vec<u8>, transactions: Vec<Vec<u8>>, tx_hashes: Vec<B256>, receipts: Vec<Receipt>, senders: Option<Vec<Address>>) -> Inserted {
        let removed = self.truncate_from(number);
        self.tickets += 1;
        let ticket = self.tickets;
        let known = OnceLock::new();
        if let Some(senders) = senders.filter(|senders| senders.len() == transactions.len()) {
            let _ = known.set(senders);
        }
        let mut entry = Entry { hash, header, transactions, receipts, tx_hashes, senders: known, whole: false, timestamp_millis: None };
        let (rootless, timestamp) = match types::decode_header(entry.header.as_slice()) {
            Ok(fields) => (fields.transactions_root == coil::EMPTY_STORAGE_ROOT, fields.timestamp),
            Err(_) => return Inserted { removed, added: None, ticket },
        };
        entry.whole = entry.transactions.len() == entry.tx_hashes.len() && entry.transactions.len() == entry.receipts.len() && rootless == entry.transactions.is_empty();
        entry.timestamp_millis = rpc::timestamp_millis(timestamp, &entry.transactions.iter().take(2).map(|raw| raw.as_slice()).collect::<Vec<&[u8]>>());
        for (index, tx_hash) in entry.tx_hashes.iter().enumerate() {
            self.located.insert(*tx_hash, (number, index as u32));
        }
        self.numbers.insert(hash, number);
        self.held += entry.weight();
        let added = Arc::new(entry);
        self.blocks.insert(number, Kept { ticket, entry: Arc::clone(&added) });
        while self.blocks.len() > 1 && (self.blocks.len() > self.capacity || self.held > self.budget) {
            let Some((oldest, kept)) = self.blocks.first_key_value() else { break };
            let oldest = *oldest;
            if self.settled.as_ref().is_some_and(|settled| kept.ticket > settled.load(Ordering::Acquire)) {
                break;
            }
            let _ = self.forget(oldest);
            self.ceiling = oldest;
        }
        Inserted { removed, added: Some(added), ticket }
    }

    fn forget(&mut self, number: u64) -> Option<Arc<Entry>> {
        if let Some(Kept { entry, .. }) = self.blocks.remove(&number) {
            self.held -= entry.weight();
            self.numbers.remove(&entry.hash);
            for hash in entry.tx_hashes.iter() {
                if self.located.get(hash).map(|at| at.0) == Some(number) {
                    self.located.remove(hash);
                }
            }
            return Some(entry);
        }
        None
    }

    pub fn truncate_from(&mut self, number: u64) -> Vec<Arc<Entry>> {
        self.cuts += 1;
        self.ceiling = self.ceiling.min(number.saturating_sub(1));
        let doomed: Vec<u64> = self.blocks.range(number..).map(|(key, _)| *key).collect();
        let mut removed: Vec<Arc<Entry>> = Vec::with_capacity(doomed.len());
        for key in doomed.into_iter().rev() {
            if let Some(entry) = self.forget(key) {
                removed.push(entry);
            }
        }
        removed
    }

    fn latest(&self) -> Option<u64> {
        self.blocks.keys().next_back().copied()
    }

    fn earliest(&self) -> Option<u64> {
        self.blocks.keys().next().copied()
    }

    fn at(&self, number: u64) -> Option<Held> {
        self.blocks.get(&number).map(|kept| Held::Memory(Arc::clone(&kept.entry)))
    }

    fn named(&self, hash: &B256) -> Option<Held> {
        self.at(*self.numbers.get(hash)?)
    }

    fn located(&self, hash: &B256) -> Option<(Held, usize)> {
        let (number, index) = *self.located.get(hash)?;
        Some((self.at(number)?, index as usize))
    }
}

pub enum Held {
    Memory(Arc<Entry>),
    Disk(Place),
}

impl Held {
    pub fn number(&self) -> u64 {
        match self {
            Held::Memory(entry) => entry.number(),
            Held::Disk(place) => place.number,
        }
    }

    fn transactions(&self) -> usize {
        match self {
            Held::Memory(entry) => entry.transactions.len(),
            Held::Disk(place) => place.transactions(),
        }
    }

    fn is_whole(&self) -> bool {
        match self {
            Held::Memory(entry) => entry.whole,
            Held::Disk(_) => true,
        }
    }
}

pub fn pruned<T>() -> Result<T, Refusal> {
    refuse(PRUNED, String::from("pruned history unavailable"))
}

fn unreadable(number: Option<u64>, error: ledger::Error) -> Refusal {
    static SAID: AtomicU64 = AtomicU64::new(0);
    if error == ledger::Error::Gone {
        return Refusal { code: PRUNED, message: String::from("pruned history unavailable") };
    }
    if SAID.fetch_add(1, Ordering::Relaxed) < MOST_COMPLAINTS {
        let place = number.map_or_else(|| String::from("a block"), |number| format!("block {}", number));
        eprintln!("E\trpc_history\t{} cannot be read back from the disk: {:?}", place, error);
    }
    Refusal { code: SERVER_ERROR, message: String::from("stored block cannot be read") }
}

pub struct Chronicle<'a> {
    pub history: &'a RwLock<History>,
    pub disk: Option<&'a Ledger>,
    pub marks: Marks,
}

impl<'a> Chronicle<'a> {
    fn memory(&self) -> RwLockReadGuard<'a, History> {
        self.history.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn look<T>(&self, near: impl Fn(&History) -> Option<T>, far: impl Fn(&Ledger, u64) -> Result<Option<T>, ledger::Error>) -> Result<Option<T>, Refusal> {
        for _ in 0..MOST_LOOKS {
            let (ceiling, cuts) = {
                let history = self.memory();
                if let Some(found) = near(&history) {
                    return Ok(Some(found));
                }
                (history.ceiling, history.cuts)
            };
            let Some(disk) = self.disk else { return Ok(None) };
            match far(disk, ceiling) {
                Ok(Some(found)) => return Ok(Some(found)),
                Ok(None) | Err(ledger::Error::Gone) => {}
                Err(error) => return Err(unreadable(None, error)),
            }
            if self.memory().cuts == cuts {
                return Ok(None);
            }
        }
        Ok(None)
    }

    fn at(&self, number: u64) -> Result<Option<Held>, Refusal> {
        self.look(|history| history.at(number), |disk, ceiling| if number > ceiling { Ok(None) } else { Ok(disk.by_number(number)?.map(Held::Disk)) })
    }

    fn named(&self, hash: &B256) -> Result<Option<Held>, Refusal> {
        self.look(|history| history.named(hash), |disk, ceiling| Ok(disk.by_hash(hash, ceiling)?.filter(|found| found.1.is_none()).map(|found| Held::Disk(found.0))))
    }

    fn located(&self, hash: &B256) -> Result<Option<(Held, usize)>, Refusal> {
        self.look(|history| history.located(hash), |disk, ceiling| Ok(disk.by_hash(hash, ceiling)?.and_then(|(place, index)| Some((Held::Disk(place), index?)))))
    }

    pub fn hash_of(&self, number: u64) -> Result<Option<B256>, Refusal> {
        Ok(self.at(number)?.map(|held| match held {
            Held::Memory(entry) => entry.hash,
            Held::Disk(place) => place.hash,
        }))
    }

    pub fn header_of(&self, number: u64) -> Result<Option<(B256, node::ExecHeader)>, Refusal> {
        let (hash, header) = match (self.at(number)?, self.disk) {
            (Some(Held::Memory(entry)), _) => (entry.hash, node::parse_header(entry.header.as_slice())),
            (Some(Held::Disk(place)), Some(disk)) => {
                let block = disk.read(&place, Depth::Header).map_err(|error| unreadable(Some(number), error))?;
                (place.hash, node::parse_header(block.header.as_slice()))
            }
            _ => return Ok(None),
        };
        Ok(header.map(|header| (hash, header)))
    }

    fn latest(&self) -> Option<u64> {
        self.memory().latest().or(self.disk.map(|_| self.marks.head))
    }

    fn earliest(&self) -> Option<u64> {
        let (near, ceiling) = {
            let history = self.memory();
            (history.earliest(), history.ceiling)
        };
        self.disk.and_then(|disk| disk.oldest()).filter(|oldest| *oldest <= ceiling).or(near)
    }

    pub fn number(&self, tag: rpc::BlockTag) -> Result<Option<u64>, Refusal> {
        Ok(match tag {
            rpc::BlockTag::Number(number) => Some(number),
            rpc::BlockTag::Latest | rpc::BlockTag::Pending => self.latest(),
            rpc::BlockTag::Earliest => self.earliest(),
            rpc::BlockTag::Safe => self.marks.safe,
            rpc::BlockTag::Finalized => self.marks.finalized,
            rpc::BlockTag::Hash(hash) => self.named(&hash)?.map(|held| held.number()),
        })
    }

    fn find(&self, tag: rpc::BlockTag) -> Result<Option<Held>, Refusal> {
        if let rpc::BlockTag::Hash(hash) = tag {
            return self.named(&hash);
        }
        let Some(number) = self.number(tag)? else { return Ok(None) };
        match self.at(number)? {
            Some(held) => Ok(Some(held)),
            None if number > self.latest().unwrap_or(0).max(self.marks.head) => Ok(None),
            None => pruned(),
        }
    }

    fn find_whole(&self, tag: rpc::BlockTag) -> Result<Option<Held>, Refusal> {
        match self.find(tag)? {
            Some(held) if !held.is_whole() => pruned(),
            found => Ok(found),
        }
    }

    fn range(&self, from: u64, to: u64, most: u64, keep: impl Fn(&[u8; 256]) -> bool) -> Result<Vec<Held>, Refusal> {
        if from > to {
            return refuse(jsonrpc::INVALID_PARAMS, String::from("fromBlock is greater than toBlock"));
        }
        if to > self.latest().unwrap_or(0).max(self.marks.head) {
            return refuse(jsonrpc::INVALID_PARAMS, String::from("block range extends beyond current head block"));
        }
        if to - from >= most {
            return refuse(LIMIT_EXCEEDED, format!("block range exceeds limit of {} blocks", most));
        }
        for _ in 0..MOST_LOOKS {
            let (near, ceiling, cuts) = {
                let history = self.memory();
                let near: Vec<Arc<Entry>> = history.blocks.range(from..=to).map(|(_, kept)| Arc::clone(&kept.entry)).collect();
                (near, history.ceiling, history.cuts)
            };
            if near.iter().any(|entry| !entry.whole) {
                return pruned();
            }
            let mut present = near.len() as u64;
            let mut found: Vec<Held> = Vec::new();
            if let Some(disk) = self.disk.filter(|_| present <= to - from && from <= ceiling) {
                match disk.survey(from, to.min(ceiling), &keep) {
                    Ok((count, places)) => {
                        present += count;
                        found.extend(places.into_iter().map(Held::Disk));
                    }
                    Err(ledger::Error::Gone) => {}
                    Err(error) => return Err(unreadable(None, error)),
                }
            }
            if present == to - from + 1 {
                found.extend(near.into_iter().map(Held::Memory));
                return Ok(found);
            }
            if self.memory().cuts == cuts {
                break;
            }
        }
        pruned()
    }

    fn placed(&self, tag: rpc::BlockTag, index: u64) -> Result<Gathered, Refusal> {
        Ok(match self.find_whole(tag)? {
            Some(held) if index < held.transactions() as u64 => Gathered::Transaction(held, index as usize),
            _ => Gathered::Nothing,
        })
    }

    fn count(&self, tag: rpc::BlockTag) -> Result<Gathered, Refusal> {
        Ok(self.find_whole(tag)?.map_or(Gathered::Nothing, |held| Gathered::Count(held.transactions() as u64)))
    }

    pub fn gather(&self, request: &rpc::Request, most_blocks: u64) -> Option<Result<Gathered, Refusal>> {
        let block = |tag: rpc::BlockTag| Ok(self.find(tag)?.map_or(Gathered::Nothing, Gathered::Block));
        Some(match request {
            rpc::Request::BlockByNumber { tag, .. } => block(*tag),
            rpc::Request::BlockByHash { hash, .. } => block(rpc::BlockTag::Hash(*hash)),
            rpc::Request::BlockReceipts(tag) => self.find_whole(*tag).map(|found| found.map_or(Gathered::Nothing, Gathered::Block)),
            rpc::Request::BlockTransactionCountByNumber(tag) => self.count(*tag),
            rpc::Request::BlockTransactionCountByHash(hash) => self.count(rpc::BlockTag::Hash(*hash)),
            rpc::Request::TransactionByBlockNumberAndIndex { tag, index } => self.placed(*tag, *index),
            rpc::Request::TransactionByBlockHashAndIndex { hash, index } => self.placed(rpc::BlockTag::Hash(*hash), *index),
            rpc::Request::TransactionByHash(hash) | rpc::Request::TransactionReceipt(hash) => {
                self.located(hash).map(|found| found.map_or(Gathered::Nothing, |(held, index)| Gathered::Transaction(held, index)))
            }
            rpc::Request::GetLogs(filter) => self.logs(filter, most_blocks),
            rpc::Request::FeeHistory(asked) => self.fees(asked),
            _ => return None,
        })
    }

    fn logs(&self, filter: &rpc::LogFilter, most_blocks: u64) -> Result<Gathered, Refusal> {
        let probe = rpc::BloomProbe::new(filter);
        if let Some(hash) = filter.block_hash {
            return match self.find_whole(rpc::BlockTag::Hash(hash))? {
                Some(held) => Ok(Gathered::Range(vec![held])),
                None => refuse(NOT_FOUND, String::from("block not found")),
            };
        }
        let from = self.number(filter.from_block.unwrap_or(rpc::BlockTag::Latest))?;
        let to = self.number(filter.to_block.unwrap_or(rpc::BlockTag::Latest))?;
        match (from, to) {
            (Some(from), Some(to)) => self.range(from, to, most_blocks, |bloom| probe.may_match(bloom)).map(Gathered::Range),
            _ => refuse(NOT_FOUND, String::from("block not found")),
        }
    }

    fn fees(&self, asked: &rpc::FeeHistoryRequest) -> Result<Gathered, Refusal> {
        match self.number(asked.newest_block)? {
            Some(_) if asked.block_count == 0 => Ok(Gathered::Range(Vec::new())),
            Some(newest) => {
                let count = asked.block_count.min(MAX_FEE_BLOCKS);
                self.range(newest.saturating_sub(count - 1), newest, MAX_FEE_BLOCKS, |_| true).map(Gathered::Range)
            }
            None => refuse(NOT_FOUND, String::from("block not found")),
        }
    }
}

pub struct Marks {
    pub head: u64,
    pub safe: Option<u64>,
    pub finalized: Option<u64>,
}

pub enum Gathered {
    Nothing,
    Count(u64),
    Block(Held),
    Transaction(Held, usize),
    Range(Vec<Held>),
}

pub enum Found {
    Nothing,
    Count(u64),
    Json(Vec<u8>),
}

pub struct Pages<'a> {
    pub disk: Option<&'a Ledger>,
    pub rest: &'a mut dyn FnMut(),
}

impl<'a> Pages<'a> {
    fn fetch(&mut self, held: &Held, depth: Depth) -> Result<Arc<Entry>, Refusal> {
        let place = match held {
            Held::Memory(entry) => return Ok(Arc::clone(entry)),
            Held::Disk(place) => place,
        };
        (self.rest)();
        let Some(disk) = self.disk else { return pruned() };
        disk.read(place, depth).map(|block| Arc::new(Entry::from_disk(block))).map_err(|error| unreadable(Some(place.number), error))
    }
}

pub fn render(chain: &chainspec::ChainConfig, request: &rpc::Request, gathered: Gathered, most_logs: usize, most_bytes: usize, pages: &mut Pages) -> Result<Found, Refusal> {
    let mut out = Writer::new();
    let complete = match (gathered, request) {
        (Gathered::Nothing, _) => return Ok(Found::Nothing),
        (Gathered::Count(count), _) => return Ok(Found::Count(count)),
        (Gathered::Block(held), rpc::Request::BlockReceipts(_)) => pages.fetch(&held, Depth::Whole)?.render_receipts(chain, &mut out),
        (Gathered::Block(held), rpc::Request::BlockByNumber { full, .. } | rpc::Request::BlockByHash { full, .. }) => {
            pages.fetch(&held, Depth::Whole)?.render_block(*full, &mut out);
            true
        }
        (Gathered::Transaction(held, index), rpc::Request::TransactionReceipt(_)) => pages.fetch(&held, Depth::Whole)?.render_receipt(chain, index, &mut out),
        (Gathered::Transaction(held, index), _) => {
            pages.fetch(&held, Depth::Whole)?.render_transaction(index, &mut out);
            true
        }
        (Gathered::Range(blocks), rpc::Request::GetLogs(filter)) => {
            render_logs(blocks.as_slice(), filter, most_logs, most_bytes, pages, &mut out)?;
            true
        }
        (Gathered::Range(blocks), rpc::Request::FeeHistory(asked)) => {
            render_fee_history(chain, blocks.as_slice(), asked, pages, &mut out)?;
            true
        }
        _ => false,
    };
    if !complete {
        return refuse(SERVER_ERROR, String::from("stored block cannot be read"));
    }
    Ok(Found::Json(out.into_bytes()))
}

fn render_logs(blocks: &[Held], filter: &rpc::LogFilter, most_logs: usize, most_bytes: usize, pages: &mut Pages, out: &mut Writer) -> Result<(), Refusal> {
    let probe = rpc::BloomProbe::new(filter);
    let mut emitted: usize = 0;
    out.begin_array();
    for held in blocks {
        pages.fetch(held, Depth::Logs)?.write_matching_logs(filter, &probe, false, &mut emitted, most_logs, most_bytes, out)?;
    }
    out.end_array();
    Ok(())
}

fn render_fee_history(chain: &chainspec::ChainConfig, blocks: &[Held], req: &rpc::FeeHistoryRequest, pages: &mut Pages, out: &mut Writer) -> Result<(), Refusal> {
    if blocks.is_empty() {
        out.raw(b"{\"oldestBlock\":\"0x0\",\"gasUsedRatio\":[]}");
        return Ok(());
    }
    let depth = if req.reward_percentiles.is_empty() { Depth::Header } else { Depth::Whole };
    let mut base_fees: Vec<u256::U256> = Vec::with_capacity(blocks.len() + 1);
    let mut gas_ratios: Vec<f64> = Vec::with_capacity(blocks.len());
    let mut blob_base_fees: Vec<u64> = Vec::with_capacity(blocks.len() + 1);
    let mut blob_ratios: Vec<f64> = Vec::with_capacity(blocks.len());
    let mut rewards: Vec<Vec<u128>> = Vec::new();
    let mut last_next_base_fee = u256::U256::ZERO;
    let mut last_blob_base_fee = 0u64;
    for (position, held) in blocks.iter().enumerate() {
        let entry = pages.fetch(held, depth)?;
        let header = entry.header();
        let base_fee = header.base_fee.unwrap_or(u256::U256::ZERO);
        let base_fee_u64 = base_fee.low_u64();
        base_fees.push(base_fee);
        let ratio = if header.gas_limit == 0 { 0.0 } else { header.gas_used as f64 / header.gas_limit as f64 };
        gas_ratios.push(ratio);
        let is_ecotone = chain.is_active(chainspec::Fork::Ecotone, header.timestamp);
        let is_isthmus = chain.is_active(chainspec::Fork::Isthmus, header.timestamp);
        let blob_base = if is_ecotone { 1 } else { 0 };
        blob_base_fees.push(blob_base);
        let max_blob_gas = if is_isthmus { 1_179_648.0 } else { 786_432.0 };
        let blob_ratio = if is_ecotone { header.blob_gas_used.unwrap_or(0) as f64 / max_blob_gas } else { 0.0 };
        blob_ratios.push(blob_ratio);
        if position + 1 == blocks.len() {
            let fields = chainspec::HeaderFields {
                timestamp: header.timestamp,
                gas_limit: header.gas_limit,
                gas_used: header.gas_used,
                base_fee_per_gas: header.base_fee.map(|fee| fee.low_u64()),
                blob_gas_used: header.blob_gas_used,
                extra_data: header.extra_data,
            };
            let next_ts = header.timestamp.saturating_add(chain.block_time.max(1));
            let next_fee = chain.next_base_fee(&fields, next_ts).unwrap_or(base_fee_u64);
            last_next_base_fee = u256::U256::from_u64(next_fee);
            last_blob_base_fee = if chain.is_active(chainspec::Fork::Ecotone, next_ts) { 1 } else { 0 };
        }
        if !req.reward_percentiles.is_empty() {
            let mut tips: Vec<(u128, u64)> = Vec::with_capacity(entry.transactions.len());
            for (tx_idx, raw) in entry.transactions.iter().enumerate() {
                let gas_used = entry.receipts.get(tx_idx).map(|r| r.gas_used).unwrap_or(0);
                let tip = match types::decode(raw.as_slice()) {
                    Ok(tx) if tx.tx_type == types::TxType::Deposit => 0u128,
                    Ok(tx) => {
                        let effective = rpc::effective_gas_price(raw.as_slice(), base_fee_u64).unwrap_or(u256::U256::ZERO);
                        if effective.lt(base_fee) { 0u128 } else { effective.sub(base_fee).low_u128() }
                    }
                    Err(_) => 0u128,
                };
                tips.push((tip, gas_used));
            }
            tips.sort_unstable_by_key(|item| item.0);
            let mut block_rewards: Vec<u128> = Vec::with_capacity(req.reward_percentiles.len());
            let total_gas = header.gas_used as u128;
            for &p_scaled in req.reward_percentiles.iter() {
                if tips.is_empty() || total_gas == 0 {
                    block_rewards.push(0);
                    continue;
                }
                let threshold = total_gas.saturating_mul(p_scaled as u128) / (100 * rpc::PERCENTILE_SCALE as u128);
                let mut cumulative: u128 = 0;
                let mut chosen = tips[tips.len() - 1].0;
                for &(tip, gas_used) in tips.iter() {
                    cumulative += gas_used as u128;
                    if cumulative >= threshold {
                        chosen = tip;
                        break;
                    }
                }
                block_rewards.push(chosen);
            }
            rewards.push(block_rewards);
        }
    }
    base_fees.push(last_next_base_fee);
    blob_base_fees.push(last_blob_base_fee);
    out.begin_object();
    out.key(b"oldestBlock");
    out.quantity_u64(blocks.first().map_or(0, |held| held.number()));
    out.key(b"baseFeePerGas");
    out.begin_array();
    for fee in base_fees.iter() {
        rpc::write_quantity_word(out, &fee.to_be_bytes());
    }
    out.end_array();
    out.key(b"gasUsedRatio");
    out.begin_array();
    for ratio in gas_ratios.iter() {
        let formatted = format!("{}", ratio);
        out.raw(formatted.as_bytes());
    }
    out.end_array();
    out.key(b"baseFeePerBlobGas");
    out.begin_array();
    for fee in blob_base_fees.iter() {
        out.quantity_u64(*fee);
    }
    out.end_array();
    out.key(b"blobGasUsedRatio");
    out.begin_array();
    for ratio in blob_ratios.iter() {
        let formatted = format!("{}", ratio);
        out.raw(formatted.as_bytes());
    }
    out.end_array();
    if req.has_percentiles {
        out.key(b"reward");
        out.begin_array();
        for row in rewards.iter() {
            out.begin_array();
            for &tip in row.iter() {
                let mut word = [0u8; 32];
                word[16..32].copy_from_slice(&tip.to_be_bytes());
                rpc::write_quantity_word(out, &word);
            }
            out.end_array();
        }
        out.end_array();
    }
    out.end_object();
    Ok(())
}
