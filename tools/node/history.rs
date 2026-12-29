use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard};

use keyed::HashMap;

use evm::Address;
use evm::B256;
use json::Writer;
use ledger::{Depth, Ledger, Place};

use crate::fees::render_fee_history;
use crate::network::Network;

pub const SERVER_ERROR: i32 = -32000;
pub const LIMIT_EXCEEDED: i32 = -32005;
pub const NOT_FOUND: i32 = -32001;
pub const PRUNED: i32 = 4444;
const MAX_FEE_BLOCKS: u64 = 1024;
const LOG_WORK: u64 = 256 << 20;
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

pub fn withdrawals_of(body: &[u8]) -> Vec<u8> {
    let Ok(mut parts) = rlp::decode_exact(body).and_then(|list| list.items()) else { return Vec::new() };
    let _ = parts.next();
    let _ = parts.next();
    match parts.next() {
        Some(Ok(list)) if list.is_list() && list.raw().len() > 1 => list.raw().to_vec(),
        _ => Vec::new(),
    }
}

pub struct Entry {
    hash: B256,
    header: Vec<u8>,
    transactions: types::Bundle,
    receipts: Vec<Receipt>,
    tx_hashes: Vec<B256>,
    senders: OnceLock<Vec<Address>>,
    bodied: bool,
    whole: bool,
    timestamp_millis: Option<u64>,
    beyond: Beyond,
}

#[derive(Default)]
pub struct Beyond {
    pub withdrawals: Vec<u8>,
    pub access_list: Vec<u8>,
}

const NO_HEADER: types::Header<'static> = types::Header {
    parent_hash: [0; 32],
    ommers_hash: [0; 32],
    beneficiary: [0; 20],
    state_root: [0; 32],
    transactions_root: [0; 32],
    receipts_root: [0; 32],
    logs_bloom: [0; 256],
    difficulty: u256::U256::ZERO,
    number: 0,
    gas_limit: 0,
    gas_used: 0,
    timestamp: 0,
    extra_data: &[],
    mix_hash: [0; 32],
    nonce: [0; 8],
    base_fee: None,
    withdrawals_root: None,
    blob_gas_used: None,
    excess_blob_gas: None,
    parent_beacon_block_root: None,
    requests_hash: None,
    block_access_list_hash: None,
    slot_number: None,
};
const ENTRY_OVERHEAD: usize = 512;
const TRANSACTION_OVERHEAD: usize = 256;
const LOG_OVERHEAD: usize = 184;

impl Entry {
    fn from_disk(block: ledger::Block) -> Result<Entry, ledger::Error> {
        types::decode_header(block.header.as_slice()).map_err(|_| ledger::Error::Damaged)?;
        let known = OnceLock::new();
        let _ = known.set(block.senders);
        Ok(Entry {
            hash: block.hash,
            header: block.header,
            transactions: types::Bundle::gather(block.transactions.iter().map(|raw| raw.as_slice())),
            receipts: block.receipts,
            tx_hashes: block.tx_hashes,
            senders: known,
            bodied: true,
            whole: true,
            timestamp_millis: block.timestamp_millis,
            beyond: Beyond { withdrawals: block.withdrawals, access_list: Vec::new() },
        })
    }

    fn log(&self, tx_index: usize, log_in_tx: usize) -> Option<&evm::Log> {
        self.receipts.get(tx_index).and_then(|receipt| receipt.logs.get(log_in_tx))
    }

    fn tx_hash(&self, index: usize) -> &B256 {
        self.tx_hashes.get(index).unwrap_or(&[0; 32])
    }

    fn sender(&self, index: usize) -> &Address {
        self.senders().get(index).unwrap_or(&[0; 20])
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
            transactions: self.views(),
            tx_hashes: self.tx_hashes.as_slice(),
            senders: self.senders(),
            receipts: self.receipts.as_slice(),
            withdrawals: self.beyond.withdrawals.as_slice(),
            access_list: self.beyond.access_list.as_slice(),
        }
    }

    pub fn raw_header(&self) -> &[u8] {
        &self.header
    }

    pub fn raw_transactions(&self) -> &types::Bundle {
        &self.transactions
    }

    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    pub fn raw_withdrawals(&self) -> &[u8] {
        &self.beyond.withdrawals
    }

    pub fn raw_access_list(&self) -> &[u8] {
        &self.beyond.access_list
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
        self.log(tx_index, log_in_tx).is_some_and(|log| rpc::log_matches_filter(log, filter))
    }

    pub fn render_log_at(&self, tx_index: usize, log_in_tx: usize, log_index: u64, removed: bool) -> Vec<u8> {
        let header = self.header();
        let placement = self.placement(&header, tx_index);
        let mut out = Writer::new();
        match self.log(tx_index, log_in_tx) {
            Some(log) => rpc::write_log_with_removed(&mut out, log, &placement, self.tx_hash(tx_index), log_index, removed),
            None => out.null(),
        }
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
                    rpc::write_log_with_removed(out, log, &placement, self.tx_hash(index), log_index, removed);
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
        let transactions = self.transactions.weight() + self.transactions.len() * TRANSACTION_OVERHEAD;
        let logs: usize = self.receipts.iter().flat_map(|receipt| receipt.logs.iter()).map(|log| log.data.len() + LOG_OVERHEAD).sum();
        ENTRY_OVERHEAD + self.header.len() + self.beyond.withdrawals.len() + self.beyond.access_list.len() + transactions + logs
    }

    pub fn header(&self) -> types::Header<'_> {
        types::decode_header(self.header.as_slice()).unwrap_or(NO_HEADER)
    }

    fn views(&self) -> Vec<&[u8]> {
        self.transactions.iter().collect()
    }

    pub fn senders(&self) -> &[Address] {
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
        rpc::write_transaction_named(out, self.transactions.raw(index), self.tx_hash(index), self.sender(index), Some(&placement), facts.as_ref());
    }

    fn render_block(&self, full: bool, out: &mut Writer) {
        let header = self.header();
        let withdrawals = match header.withdrawals_root {
            Some(_) => self.beyond.withdrawals.len().max(1),
            None => 0,
        };
        let size = rpc::block_size(self.header.as_slice(), self.views().as_slice(), withdrawals);
        let mut rendered = Writer::new();
        if full {
            rendered.begin_array();
            for index in 0..self.transactions.len() {
                self.write_transaction(&header, index, &mut rendered);
            }
            rendered.end_array();
        }
        let body = if full { rpc::Body::Full(rendered.as_slice()) } else { rpc::Body::Hashes(self.tx_hashes.as_slice()) };
        rpc::write_block(out, &header, &self.hash, size, self.timestamp_millis, body, self.beyond.withdrawals.as_slice());
    }

    fn render_transaction(&self, index: usize, out: &mut Writer) {
        self.write_transaction(&self.header(), index, out);
    }

    fn l1_info(&self) -> Option<l1fee::L1BlockInfo> {
        let tx = types::decode(self.transactions.iter().next()?).ok()?;
        l1fee::parse_l1_info(tx.input()).ok()
    }

    fn write_receipt(&self, network: &Network, blob_price: Option<u256::U256>, header: &types::Header, info: Option<&l1fee::L1BlockInfo>, index: usize, first_log_index: usize, out: &mut Writer) -> bool {
        let raw = self.transactions.raw(index);
        let Ok(tx) = types::decode(raw) else { return false };
        let Some(receipt) = self.receipts.get(index) else { return false };
        let sender = *self.sender(index);
        let placement = self.placement(header, index);
        let nonce = if tx.is_deposit() { receipt.deposit_nonce.unwrap_or(0) } else { tx.nonce };
        let (blob_gas_used, op) = match (network, info) {
            (Network::Ethereum(_), _) => (Some(executor::blob_gas_of(&tx)).filter(|gas| *gas > 0), None),
            (Network::Base(chain), Some(info)) => {
                let (blob_gas_used, op) = rpc::op_receipt_facts(info, raw, chain.fork_at(header.timestamp));
                (blob_gas_used, Some(op))
            }
            (Network::Base(_), None) => (None, None),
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
            blob_gas_price: blob_price.filter(|_| blob_gas_used.is_some()),
            from: sender,
            to: tx.to,
            contract_address: if tx.is_create() { Some(rpc::create_address(&sender, nonce)) } else { None },
            transaction_hash: *self.tx_hash(index),
            op,
        };
        rpc::write_receipt(out, &facts, &placement);
        true
    }

    fn blob_price(&self, network: &Network, header: &types::Header) -> Option<u256::U256> {
        if network.is_ethereum() { network.blob_fees(header).map(|fees| fees.price) } else { None }
    }

    fn render_receipt(&self, network: &Network, index: usize, out: &mut Writer) -> bool {
        let first_log_index = self.receipts.iter().take(index).map(|earlier| earlier.logs.len()).sum();
        let header = self.header();
        let info = if network.is_ethereum() { None } else { self.l1_info() };
        self.write_receipt(network, self.blob_price(network, &header), &header, info.as_ref(), index, first_log_index, out)
    }

    fn render_receipts(&self, network: &Network, out: &mut Writer) -> bool {
        let header = self.header();
        let info = if network.is_ethereum() { None } else { self.l1_info() };
        let blob_price = self.blob_price(network, &header);
        out.begin_array();
        let mut first_log_index: usize = 0;
        for (index, receipt) in self.receipts.iter().enumerate() {
            if !self.write_receipt(network, blob_price, &header, info.as_ref(), index, first_log_index, out) {
                return false;
            }
            first_log_index += receipt.logs.len();
        }
        out.end_array();
        true
    }

    pub fn tips(&self, base_fee: u256::U256) -> Vec<(u128, u64)> {
        let mut tips: Vec<(u128, u64)> = Vec::with_capacity(self.transactions.len());
        for (index, raw) in self.transactions.iter().enumerate() {
            let gas_used = self.receipts.get(index).map_or(0, |receipt| receipt.gas_used);
            let tip = match types::decode(raw) {
                Ok(tx) if tx.tx_type != types::TxType::Deposit => {
                    let effective = rpc::effective_gas_price(raw, base_fee.low_u64()).unwrap_or(u256::U256::ZERO);
                    if effective.lt(base_fee) { 0u128 } else { effective.sub(base_fee).low_u128() }
                }
                _ => 0u128,
            };
            tips.push((tip, gas_used));
        }
        tips.sort_unstable_by_key(|item| item.0);
        tips
    }

    fn render_raw_receipts(&self, out: &mut Writer) {
        let mut encoded: Vec<u8> = Vec::new();
        out.begin_array();
        for receipt in self.receipts.iter() {
            let logs: Vec<types::Log> = receipt.logs.iter().map(|log| types::Log { address: log.address, topics: log.topics(), data: log.data.as_slice() }).collect();
            let plain = types::Receipt {
                type_byte: receipt.type_byte,
                success: receipt.success,
                cumulative_gas_used: receipt.cumulative_gas_used,
                logs: logs.as_slice(),
                deposit_nonce: receipt.deposit_nonce,
                deposit_receipt_version: receipt.deposit_receipt_version,
            };
            encoded.clear();
            plain.encode_for_root_with_bloom(&executor::bloom_of(receipt.logs.as_slice()), &mut encoded);
            out.hex_bytes(encoded.as_slice());
        }
        out.end_array();
    }

    fn render_raw_block(&self, out: &mut Writer) {
        let withdrawals = self.header().withdrawals_root.map(|_| self.withdrawals());
        out.hex_bytes(rpc::encode_block(self.header.as_slice(), self.views().as_slice(), withdrawals).as_slice());
    }

    pub fn encoded_block(&self) -> Vec<u8> {
        rpc::encode_block(self.header.as_slice(), self.views().as_slice(), Some(self.withdrawals()))
    }

    pub fn first_logs(&self) -> Vec<u64> {
        let mut firsts = Vec::with_capacity(self.receipts.len() + 1);
        let mut logs = 0;
        firsts.push(logs);
        for receipt in self.receipts.iter() {
            logs += receipt.logs.len() as u64;
            firsts.push(logs);
        }
        firsts
    }

    fn withdrawals(&self) -> &[u8] {
        if self.beyond.withdrawals.is_empty() { &[0xc0] } else { self.beyond.withdrawals.as_slice() }
    }

    fn render_body(&self, access_list: Option<Option<&[u8]>>, out: &mut Writer) {
        out.begin_object();
        out.key(b"transactions");
        out.begin_array();
        for raw in self.transactions.iter() {
            out.hex_bytes(raw);
        }
        out.end_array();
        out.key(b"withdrawals");
        match self.header().withdrawals_root {
            Some(_) => {
                rpc::write_withdrawals(out, self.beyond.withdrawals.as_slice());
            }
            None => out.null(),
        }
        if let Some(list) = access_list {
            out.key(b"blockAccessList");
            match list {
                Some(list) => out.hex_bytes(list),
                None => out.null(),
            }
        }
        out.end_object();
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

    pub fn insert(&mut self, number: u64, hash: B256, header: Vec<u8>, transactions: types::Bundle, tx_hashes: Vec<B256>, receipts: Vec<Receipt>, senders: Option<Vec<Address>>, beyond: Beyond) -> Inserted {
        let removed = self.truncate_from(number);
        self.tickets += 1;
        let ticket = self.tickets;
        let known = OnceLock::new();
        if let Some(senders) = senders.filter(|senders| senders.len() == transactions.len()) {
            let _ = known.set(senders);
        }
        let mut entry = Entry { hash, header, transactions, receipts, tx_hashes, senders: known, bodied: false, whole: false, timestamp_millis: None, beyond };
        let (rootless, timestamp) = match types::decode_header(entry.header.as_slice()) {
            Ok(fields) => (fields.transactions_root == coil::EMPTY_STORAGE_ROOT, fields.timestamp),
            Err(_) => return Inserted { removed, added: None, ticket },
        };
        entry.bodied = entry.transactions.len() == entry.tx_hashes.len() && rootless == entry.transactions.is_empty();
        entry.whole = entry.bodied && entry.transactions.len() == entry.receipts.len();
        entry.timestamp_millis = rpc::timestamp_millis(timestamp, &entry.transactions.iter().take(2).collect::<Vec<&[u8]>>());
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

    fn has_body(&self) -> bool {
        match self {
            Held::Memory(entry) => entry.bodied,
            Held::Disk(_) => true,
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

    pub fn at(&self, number: u64) -> Result<Option<Held>, Refusal> {
        self.look(|history| history.at(number), |disk, ceiling| if number > ceiling { Ok(None) } else { Ok(disk.by_number(number)?.map(Held::Disk)) })
    }

    pub fn named(&self, hash: &B256) -> Result<Option<Held>, Refusal> {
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

    pub fn with_header<T>(&self, number: u64, look: impl Fn(&types::Header) -> T) -> Result<Option<T>, Refusal> {
        let held = self.at(number)?;
        let raw = match (&held, self.disk) {
            (Some(Held::Memory(entry)), _) => return Ok(Some(look(&entry.header()))),
            (Some(Held::Disk(place)), Some(disk)) => disk.read(place, Depth::Header).map_err(|error| unreadable(Some(number), error))?.header,
            _ => return Ok(None),
        };
        Ok(types::decode_header(raw.as_slice()).ok().map(|header| look(&header)))
    }

    fn latest(&self) -> Option<u64> {
        self.memory().latest().or(self.disk.map(|_| self.marks.head))
    }

    pub fn earliest(&self) -> Option<u64> {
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

    fn find_body(&self, tag: rpc::BlockTag) -> Result<Option<Held>, Refusal> {
        match self.find(tag)? {
            Some(held) if !held.has_body() => pruned(),
            found => Ok(found),
        }
    }

    fn find_whole(&self, tag: rpc::BlockTag) -> Result<Option<Held>, Refusal> {
        match self.find(tag)? {
            Some(held) if !held.is_whole() => pruned(),
            found => Ok(found),
        }
    }

    fn range(&self, from: u64, to: u64, most: u64, groups: &[Vec<u64>], keep: impl Fn(&[u8; 256]) -> bool) -> Result<Vec<Held>, Refusal> {
        if from > to {
            return refuse(jsonrpc::INVALID_PARAMS, String::from("fromBlock is greater than toBlock"));
        }
        if to > self.latest().unwrap_or(0).max(self.marks.head) {
            return refuse(jsonrpc::INVALID_PARAMS, String::from("block range extends beyond current head block"));
        }
        if groups.is_empty() && to - from >= most {
            return refuse(LIMIT_EXCEEDED, format!("block range exceeds limit of {} blocks", most));
        }
        let mut work = ledger::Work::new(LOG_WORK);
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
                let last = to.min(ceiling);
                let surveyed = if groups.is_empty() {
                    disk.survey(from, last, &keep).map_err(ledger::SearchError::Storage)
                } else {
                    disk.survey_logs(from, last, groups, &mut work, &keep)
                };
                match surveyed {
                    Ok((count, places)) => {
                        present += count;
                        found.extend(places.into_iter().map(Held::Disk));
                    }
                    Err(ledger::SearchError::Storage(ledger::Error::Gone)) => {}
                    Err(ledger::SearchError::Storage(error)) => return Err(unreadable(None, error)),
                    Err(ledger::SearchError::Limit) => return refuse(LIMIT_EXCEEDED, String::from("log search exceeds work limit")),
                }
            }
            let unchanged = self.memory().cuts == cuts;
            if unchanged && present == (to - from).saturating_add(1) {
                if !groups.is_empty() {
                    for entry in &near {
                        if work.spend(entry.bytes_weight() as u64).is_err() {
                            return refuse(LIMIT_EXCEEDED, String::from("log search exceeds work limit"));
                        }
                    }
                }
                found.extend(near.into_iter().map(Held::Memory));
                return Ok(found);
            }
            if unchanged {
                break;
            }
        }
        pruned()
    }

    fn placed(&self, tag: rpc::BlockTag, index: u64) -> Result<Gathered, Refusal> {
        Ok(match self.find_body(tag)? {
            Some(held) if index < held.transactions() as u64 => Gathered::Transaction(held, index as usize),
            _ => Gathered::Nothing,
        })
    }

    fn count(&self, tag: rpc::BlockTag) -> Result<Gathered, Refusal> {
        Ok(self.find_body(tag)?.map_or(Gathered::Nothing, |held| Gathered::Count(held.transactions() as u64)))
    }

    pub fn gather(&self, request: &rpc::Request, most_blocks: u64) -> Option<Result<Gathered, Refusal>> {
        let block = |tag: rpc::BlockTag| Ok(self.find(tag)?.map_or(Gathered::Nothing, Gathered::Block));
        let body = |tag: rpc::BlockTag| Ok(self.find_body(tag)?.map_or(Gathered::Nothing, Gathered::Block));
        let whole = |tag: rpc::BlockTag| Ok(self.find_whole(tag)?.map_or(Gathered::Nothing, Gathered::Block));
        Some(match request {
            rpc::Request::BlockByNumber { tag, .. } | rpc::Request::RawBlock(tag) => body(*tag),
            rpc::Request::BlockByHash { hash, .. } => body(rpc::BlockTag::Hash(*hash)),
            rpc::Request::BlockTransactionCountByNumber(tag) => self.count(*tag),
            rpc::Request::BlockTransactionCountByHash(hash) => self.count(rpc::BlockTag::Hash(*hash)),
            rpc::Request::TransactionByBlockNumberAndIndex { tag, index } => self.placed(*tag, *index),
            rpc::Request::TransactionByBlockHashAndIndex { hash, index } => self.placed(rpc::BlockTag::Hash(*hash), *index),
            rpc::Request::TransactionReceipt(hash) => match self.located(hash) {
                Ok(Some((held, _))) if !held.is_whole() => pruned(),
                found => found.map(|found| found.map_or(Gathered::Nothing, |(held, index)| Gathered::Transaction(held, index))),
            },
            rpc::Request::GetLogs(filter) => self.logs(filter, most_blocks),
            rpc::Request::FeeHistory(asked) => self.fees(asked),
            rpc::Request::HeaderByNumber(tag) | rpc::Request::RawHeader(tag) => block(*tag),
            rpc::Request::HeaderByHash(hash) => block(rpc::BlockTag::Hash(*hash)),
            rpc::Request::UncleCount(tag) => self.find(*tag).map(|found| found.map_or(Gathered::Nothing, |_| Gathered::Count(0))),
            rpc::Request::BaseFee | rpc::Request::BlobBaseFee => block(rpc::BlockTag::Latest),
            rpc::Request::BlockAccessList(rpc::BlockTag::Pending) => Ok(Gathered::Nothing),
            rpc::Request::BlockReceipts(tag) | rpc::Request::RawReceipts(tag) | rpc::Request::BlockAccessList(tag) | rpc::Request::RawBlockAccessList(tag) => whole(*tag),
            rpc::Request::TransactionByHash(hash) | rpc::Request::RawTransaction(hash) => {
                self.located(hash).map(|found| found.map_or(Gathered::Nothing, |(held, index)| Gathered::Transaction(held, index)))
            }
            _ => return None,
        })
    }

    pub fn bodies(&self, start: u64, count: u64) -> Result<Vec<Option<Held>>, Refusal> {
        let last = start.saturating_add(count.saturating_sub(1)).min(self.latest().unwrap_or(0));
        (start..=last).map(|number| Ok(self.at(number)?.filter(|held| held.is_whole()))).collect()
    }

    pub fn number_by_hash(&self, hash: &B256) -> Option<u64> {
        match self.named(hash).ok()?? {
            Held::Memory(entry) => Some(entry.header().number),
            Held::Disk(place) => Some(place.number),
        }
    }

    pub fn entry_at(&self, number: u64, depth: Depth) -> Option<Arc<Entry>> {
        match (self.at(number).ok()??, self.disk) {
            (Held::Memory(entry), _) => Some(entry),
            (Held::Disk(place), Some(disk)) => Some(Arc::new(disk.read(&place, depth).and_then(Entry::from_disk).ok()?)),
            _ => None,
        }
    }

    pub fn header_bytes(&self, number: u64, hash: &B256) -> Option<Vec<u8>> {
        let raw = match (self.at(number).ok()??, self.disk) {
            (Held::Memory(entry), _) => entry.header.clone(),
            (Held::Disk(place), Some(disk)) => disk.read(&place, Depth::Header).ok()?.header.to_vec(),
            _ => return None,
        };
        Some(raw).filter(|raw| keccak::keccak256(raw) == *hash)
    }

    pub fn body_of(&self, hash: &B256) -> Result<Option<Held>, Refusal> {
        Ok(self.named(hash)?.filter(|held| held.is_whole()))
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
        let mut groups: Vec<Vec<u64>> = Vec::new();
        if !filter.addresses.is_empty() {
            groups.push(filter.addresses.iter().map(ledger::address_tag).collect());
        }
        for (position, topics) in filter.topics.iter().enumerate() {
            if !topics.is_empty() {
                groups.push(topics.iter().map(|topic| ledger::topic_tag(position, topic)).collect());
            }
        }
        groups.reverse();
        for group in &mut groups {
            group.sort_unstable();
            group.dedup();
        }
        match (from, to) {
            (Some(from), Some(to)) => self.range(from, to, most_blocks, groups.as_slice(), |bloom| probe.may_match(bloom)).map(Gathered::Range),
            _ => refuse(NOT_FOUND, String::from("block not found")),
        }
    }

    fn fees(&self, asked: &rpc::FeeHistoryRequest) -> Result<Gathered, Refusal> {
        match self.number(asked.newest_block)? {
            Some(_) if asked.block_count == 0 => Ok(Gathered::Range(Vec::new())),
            Some(newest) => {
                let count = asked.block_count.min(MAX_FEE_BLOCKS);
                self.range(newest.saturating_sub(count - 1), newest, MAX_FEE_BLOCKS, &[], |_| true).map(Gathered::Range)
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
    pub fn access_list(&mut self, held: &Held) -> Result<Option<Vec<u8>>, Refusal> {
        let place = match held {
            Held::Memory(entry) => return Ok(Some(entry.beyond.access_list.clone()).filter(|list| !list.is_empty())),
            Held::Disk(place) => place,
        };
        (self.rest)();
        let Some(disk) = self.disk else { return pruned() };
        disk.access_list(place).map_err(|error| unreadable(Some(place.number), error))
    }

    pub fn fetch(&mut self, held: &Held, depth: Depth) -> Result<Arc<Entry>, Refusal> {
        let place = match held {
            Held::Memory(entry) => return Ok(Arc::clone(entry)),
            Held::Disk(place) => place,
        };
        (self.rest)();
        let Some(disk) = self.disk else { return pruned() };
        disk.read(place, depth).and_then(Entry::from_disk).map(Arc::new).map_err(|error| unreadable(Some(place.number), error))
    }
}

pub fn render(network: &Network, request: &rpc::Request, gathered: Gathered, most_logs: usize, most_bytes: usize, pages: &mut Pages) -> Result<Found, Refusal> {
    let mut out = Writer::new();
    let complete = match (gathered, request) {
        (Gathered::Nothing, rpc::Request::RawBlockAccessList(_)) => return refuse(NOT_FOUND, String::from("Resource not found")),
        (Gathered::Nothing, _) => return Ok(Found::Nothing),
        (Gathered::Count(count), _) => return Ok(Found::Count(count)),
        (Gathered::Block(held), rpc::Request::BlockReceipts(_)) => pages.fetch(&held, Depth::Whole)?.render_receipts(network, &mut out),
        (Gathered::Block(held), rpc::Request::BlockByNumber { full, .. } | rpc::Request::BlockByHash { full, .. }) => {
            pages.fetch(&held, Depth::Whole)?.render_block(*full, &mut out);
            true
        }
        (Gathered::Block(held), rpc::Request::HeaderByNumber(_) | rpc::Request::HeaderByHash(_)) => {
            pages.fetch(&held, Depth::Header)?.render_header(&mut out);
            true
        }
        (Gathered::Block(held), rpc::Request::BaseFee | rpc::Request::BlobBaseFee) => {
            let entry = pages.fetch(&held, Depth::Header)?;
            let price = if matches!(request, rpc::Request::BaseFee) { network.next_base_fee(&entry.header()) } else { network.next_blob_price(&entry.header()) };
            rpc::write_quantity_word(&mut out, &price.to_be_bytes());
            true
        }
        (Gathered::Block(held), rpc::Request::RawHeader(_)) => {
            out.hex_bytes(pages.fetch(&held, Depth::Header)?.header.as_slice());
            true
        }
        (Gathered::Block(held), rpc::Request::RawBlock(_)) => {
            pages.fetch(&held, Depth::Whole)?.render_raw_block(&mut out);
            true
        }
        (Gathered::Block(held), rpc::Request::RawReceipts(_)) => {
            pages.fetch(&held, Depth::Whole)?.render_raw_receipts(&mut out);
            true
        }
        (Gathered::Block(held), rpc::Request::BlockAccessList(_) | rpc::Request::RawBlockAccessList(_)) => {
            if !network.has_access_lists(pages.fetch(&held, Depth::Header)?.header().timestamp) {
                return refuse(NOT_FOUND, String::from("Resource not found"));
            }
            let Some(list) = pages.access_list(&held)? else { return pruned() };
            if matches!(request, rpc::Request::RawBlockAccessList(_)) {
                out.hex_bytes(list.as_slice());
                true
            } else {
                rpc::write_block_access_list(&mut out, list.as_slice())
            }
        }
        (Gathered::Transaction(held, index), rpc::Request::RawTransaction(_)) => {
            out.hex_bytes(pages.fetch(&held, Depth::Whole)?.transactions.raw(index));
            true
        }
        (Gathered::Transaction(held, index), rpc::Request::TransactionReceipt(_)) => pages.fetch(&held, Depth::Whole)?.render_receipt(network, index, &mut out),
        (Gathered::Transaction(held, index), _) => {
            pages.fetch(&held, Depth::Whole)?.render_transaction(index, &mut out);
            true
        }
        (Gathered::Range(blocks), rpc::Request::GetLogs(filter)) => {
            render_logs(blocks.as_slice(), filter, most_logs, most_bytes, pages, &mut out)?;
            true
        }
        (Gathered::Range(blocks), rpc::Request::FeeHistory(asked)) => {
            render_fee_history(network, blocks.as_slice(), asked, pages, &mut out)?;
            true
        }
        _ => false,
    };
    if !complete {
        return refuse(SERVER_ERROR, String::from("stored block cannot be read"));
    }
    Ok(Found::Json(out.into_bytes()))
}

pub fn render_bodies(found: &[Option<Held>], lists: bool, most_bytes: usize, pages: &mut Pages) -> Result<Vec<u8>, Refusal> {
    let mut out = Writer::new();
    out.begin_array();
    for held in found {
        let Some(held) = held else {
            out.null();
            continue;
        };
        let access_list = if lists { Some(pages.access_list(held)?) } else { None };
        let entry = pages.fetch(held, Depth::Whole)?;
        entry.render_body(access_list.as_ref().map(|list| list.as_deref()), &mut out);
        if out.as_slice().len() > most_bytes {
            return refuse(LIMIT_EXCEEDED, String::from("response too large"));
        }
    }
    out.end_array();
    Ok(out.into_bytes())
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
