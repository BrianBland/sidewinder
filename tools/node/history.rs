use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard};

use keyed::HashMap;

use evm::Address;
use evm::B256;
use json::Writer;
use ledger::{Depth, Ledger, Place};

use rpc::{Answer, BlockRequest, BlockTag, Refusal, INVALID_PARAMS, LIMIT_EXCEEDED, NOT_FOUND, PRUNED, SERVER_ERROR};

use crate::fees::render_fee_history;
use crate::network::Network;

pub const MOST_LOG_BLOCKS: u64 = 10_000;
pub const MOST_LOGS: usize = 10_000;
const MAX_FEE_BLOCKS: u64 = 1024;
const LOG_WORK: u64 = 256 << 20;
const MOST_LOOKS: usize = 4;
const MOST_COMPLAINTS: u64 = 20;

use crate::recent::Deposit;
pub use ledger::Receipt;

pub fn receipt_from_executed(receipt: executor::ExecutedReceipt) -> Receipt {
    Receipt {
        type_byte: receipt.type_byte,
        success: receipt.success,
        gas_used: receipt.gas_used,
        cumulative_gas_used: receipt.cumulative_gas_used,
        logs: receipt.logs,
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
    pub deposits: Vec<Deposit>,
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

fn blob_price(network: &Network, header: &types::Header) -> Option<u256::U256> {
    if network.is_ethereum() { network.blob_fees(header).map(|fees| fees.price) } else { None }
}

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
            beyond: Beyond { withdrawals: block.withdrawals, ..Beyond::default() },
        })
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

    pub fn next_log(&self, filter: &rpc::LogFilter, from: LogSpot, removed: bool) -> Option<(LogSpot, Vec<u8>)> {
        let first = |receipt: usize| if receipt == from.receipt { from.log } else { 0 };
        let logs = self.receipts.iter().enumerate().skip(from.receipt).flat_map(|(at, receipt)| receipt.logs.iter().enumerate().skip(first(at)).map(move |(log, held)| (at, log, held)));
        let (index, (receipt, log, held)) = (from.index..).zip(logs).find(|(_, (_, _, held))| rpc::log_matches_filter(held, filter))?;
        let mut out = Writer::new();
        rpc::write_log(&mut out, held, &self.placement(&self.header(), receipt), self.tx_hash(receipt), index, removed);
        Some((LogSpot { receipt, log: log + 1, index: index + 1 }, out.into_bytes()))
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
        let known = match self.receipts.get(index) {
            Some(receipt) => receipt.deposit_nonce.map(|nonce| (nonce, receipt.deposit_receipt_version)),
            None => self.beyond.deposits.get(index).copied(),
        };
        let facts = known.map(|(nonce, receipt_version)| rpc::DepositFacts { nonce, receipt_version });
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
            contract_address: if tx.is_create() { Some(evm::create_address(&sender, nonce)) } else { None },
            transaction_hash: *self.tx_hash(index),
            op,
        };
        rpc::write_receipt(out, &facts, &placement);
        true
    }

    fn render_receipt(&self, network: &Network, index: usize, out: &mut Writer) -> bool {
        let first_log_index = self.receipts.iter().take(index).map(|earlier| earlier.logs.len()).sum();
        let header = self.header();
        let info = if network.is_ethereum() { None } else { self.l1_info() };
        self.write_receipt(network, blob_price(network, &header), &header, info.as_ref(), index, first_log_index, out)
    }

    fn render_receipts(&self, network: &Network, out: &mut Writer) -> bool {
        let header = self.header();
        let info = if network.is_ethereum() { None } else { self.l1_info() };
        let blob_price = blob_price(network, &header);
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

#[derive(Clone, Copy, Default)]
pub struct LogSpot {
    receipt: usize,
    log: usize,
    index: u64,
}

pub struct FoundLogs<'a> {
    filter: &'a rpc::LogFilter,
    probe: rpc::BloomProbe,
    count: usize,
    most_bytes: usize,
    out: Writer,
}

impl<'a> FoundLogs<'a> {
    pub fn new(filter: &'a rpc::LogFilter, most_bytes: usize) -> FoundLogs<'a> {
        let mut out = Writer::new();
        out.begin_array();
        FoundLogs { filter, probe: rpc::BloomProbe::new(filter), count: 0, most_bytes, out }
    }

    pub fn of_block(&mut self, entry: &Entry, removed: bool) -> Result<(), Refusal> {
        let header = entry.header();
        if !self.probe.may_match(&header.logs_bloom) {
            return Ok(());
        }
        let mut log_index: u64 = 0;
        for (index, receipt) in entry.receipts.iter().enumerate() {
            let placement = entry.placement(&header, index);
            for log in receipt.logs.iter() {
                if rpc::log_matches_filter(log, self.filter) {
                    self.count += 1;
                    if self.count > MOST_LOGS {
                        return refuse(LIMIT_EXCEEDED, &format!("query returned more than {} results", MOST_LOGS));
                    }
                    rpc::write_log(&mut self.out, log, &placement, entry.tx_hash(index), log_index, removed);
                    if self.out.as_slice().len() > self.most_bytes {
                        return refuse(LIMIT_EXCEEDED, &format!("query returned more than {} bytes", self.most_bytes));
                    }
                }
                log_index += 1;
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> Answer {
        self.out.end_array();
        Answer::Json(self.out.into_bytes())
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

fn refuse<T>(code: i32, message: &str) -> Result<T, Refusal> {
    Err(Refusal::new(code, message))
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

    pub fn insert(&mut self, number: u64, hash: B256, header: Vec<u8>, transactions: types::Bundle, tx_hashes: Vec<B256>, receipts: Option<Vec<Receipt>>, senders: Option<Vec<Address>>, beyond: Beyond) -> Inserted {
        let removed = self.truncate_from(number);
        self.tickets += 1;
        let ticket = self.tickets;
        let known = OnceLock::new();
        if let Some(senders) = senders.filter(|senders| senders.len() == transactions.len()) {
            let _ = known.set(senders);
        }
        let mut entry = Entry { hash, header, transactions, whole: receipts.is_some(), receipts: receipts.unwrap_or_default(), tx_hashes, senders: known, bodied: false, timestamp_millis: None, beyond };
        let (rootless, timestamp) = match types::decode_header(entry.header.as_slice()) {
            Ok(fields) => (fields.transactions_root == coil::EMPTY_STORAGE_ROOT, fields.timestamp),
            Err(_) => return Inserted { removed, added: None, ticket },
        };
        let listed = entry.transactions.len() == entry.tx_hashes.len() && rootless == entry.transactions.is_empty();
        let deposits = entry.transactions.iter().take_while(|raw| raw.first() == Some(&types::DEPOSIT_TX_TYPE)).count();
        entry.whole &= listed && entry.transactions.len() == entry.receipts.len();
        entry.bodied = entry.whole || listed && !rootless && deposits == entry.beyond.deposits.len();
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
    Err(Refusal::of(PRUNED))
}

fn unreadable(number: Option<u64>, error: ledger::Error) -> Refusal {
    static SAID: AtomicU64 = AtomicU64::new(0);
    if error == ledger::Error::Gone {
        return Refusal::of(PRUNED);
    }
    if SAID.fetch_add(1, Ordering::Relaxed) < MOST_COMPLAINTS {
        let place = number.map_or_else(|| String::from("a block"), |number| format!("block {}", number));
        crate::say::alarm(&format!("E\trpc_history\t{} cannot be read back from the disk: {:?}", place, error));
    }
    Refusal::new(SERVER_ERROR, "stored block cannot be read")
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

    fn header_entry(&self, number: u64) -> Result<Option<Arc<Entry>>, Refusal> {
        self.at(number)?.map(|held| self.fetch(&held, Depth::Header)).transpose()
    }

    pub fn header_of(&self, number: u64) -> Result<Option<(B256, node::ExecHeader)>, Refusal> {
        Ok(self.header_entry(number)?.and_then(|entry| Some((entry.hash, node::parse_header(entry.header.as_slice())?))))
    }

    pub fn with_header<T>(&self, number: u64, look: impl Fn(&types::Header) -> T) -> Result<Option<T>, Refusal> {
        Ok(self.header_entry(number)?.map(|entry| look(&entry.header())))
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

    pub fn number(&self, tag: BlockTag) -> Result<Option<u64>, Refusal> {
        Ok(match tag {
            BlockTag::Number(number) => Some(number),
            BlockTag::Latest | BlockTag::Pending => self.latest(),
            BlockTag::Earliest => self.earliest(),
            BlockTag::Safe => self.marks.safe,
            BlockTag::Finalized => self.marks.finalized,
            BlockTag::Hash(hash) => self.named(&hash)?.map(|held| held.number()),
        })
    }

    fn find(&self, tag: BlockTag) -> Result<Option<Held>, Refusal> {
        if let BlockTag::Hash(hash) = tag {
            return self.named(&hash);
        }
        let Some(number) = self.number(tag)? else { return Ok(None) };
        match self.at(number)? {
            Some(held) => Ok(Some(held)),
            None if number > self.latest().unwrap_or(0).max(self.marks.head) => Ok(None),
            None => pruned(),
        }
    }

    fn find_body(&self, tag: BlockTag) -> Result<Option<Held>, Refusal> {
        match self.find(tag)? {
            Some(held) if !held.has_body() => pruned(),
            found => Ok(found),
        }
    }

    pub fn find_whole(&self, tag: BlockTag) -> Result<Option<Held>, Refusal> {
        match self.find(tag)? {
            Some(held) if !held.is_whole() => pruned(),
            found => Ok(found),
        }
    }

    fn range(&self, from: u64, to: u64, most: u64, groups: &[Vec<u64>]) -> Result<Vec<Held>, Refusal> {
        if from > to {
            return refuse(INVALID_PARAMS, "fromBlock is greater than toBlock");
        }
        if to > self.latest().unwrap_or(0).max(self.marks.head) {
            return refuse(INVALID_PARAMS, "block range extends beyond current head block");
        }
        if groups.is_empty() && to - from >= most {
            return refuse(LIMIT_EXCEEDED, &format!("block range exceeds limit of {} blocks", most));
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
                    disk.survey(from, last).map_err(ledger::SearchError::Storage)
                } else {
                    disk.survey_logs(from, last, groups, &mut work)
                };
                match surveyed {
                    Ok((count, places)) => {
                        present += count;
                        found.extend(places.into_iter().map(Held::Disk));
                    }
                    Err(ledger::SearchError::Storage(ledger::Error::Gone)) => {}
                    Err(ledger::SearchError::Storage(error)) => return Err(unreadable(None, error)),
                    Err(ledger::SearchError::Limit) => return refuse(LIMIT_EXCEEDED, "log search exceeds work limit"),
                }
            }
            let unchanged = self.memory().cuts == cuts;
            if unchanged && present == (to - from).saturating_add(1) {
                if !groups.is_empty() {
                    for entry in &near {
                        if work.spend(entry.bytes_weight() as u64).is_err() {
                            return refuse(LIMIT_EXCEEDED, "log search exceeds work limit");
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

    pub fn number_by_hash(&self, hash: &B256) -> Option<u64> {
        Some(self.named(hash).ok()??.number())
    }

    pub fn entry_at(&self, number: u64, depth: Depth) -> Option<Arc<Entry>> {
        self.fetch(&self.at(number).ok()??, depth).ok()
    }

    pub fn header_bytes(&self, number: u64, hash: &B256) -> Option<Vec<u8>> {
        self.entry_at(number, Depth::Header).map(|entry| entry.header.clone()).filter(|raw| keccak::keccak256(raw) == *hash)
    }

    pub fn logs(&self, filter: &rpc::LogFilter) -> Result<Vec<Held>, Refusal> {
        if let Some(hash) = filter.block_hash {
            return match self.find_whole(BlockTag::Hash(hash))? {
                Some(held) => Ok(vec![held]),
                None => refuse(NOT_FOUND, "block not found"),
            };
        }
        let from = self.number(filter.from_block.unwrap_or(BlockTag::Latest))?;
        let to = self.number(filter.to_block.unwrap_or(BlockTag::Latest))?;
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
            (Some(from), Some(to)) => self.range(from, to, MOST_LOG_BLOCKS, groups.as_slice()),
            _ => refuse(NOT_FOUND, "block not found"),
        }
    }

    pub fn whole_transaction(&self, hash: &B256) -> Result<Option<(Held, usize)>, Refusal> {
        match self.located(hash)? {
            Some((held, _)) if !held.is_whole() => pruned(),
            found => Ok(found),
        }
    }

    pub fn access_list(&self, held: &Held) -> Result<Option<Vec<u8>>, Refusal> {
        match (held, self.disk) {
            (Held::Memory(entry), _) => Ok(Some(entry.beyond.access_list.clone()).filter(|list| !list.is_empty())),
            (Held::Disk(place), Some(disk)) => disk.access_list(place).map_err(|error| unreadable(Some(place.number), error)),
            (Held::Disk(_), None) => pruned(),
        }
    }

    pub fn fetch(&self, held: &Held, depth: Depth) -> Result<Arc<Entry>, Refusal> {
        match (held, self.disk) {
            (Held::Memory(entry), _) if depth != Depth::Header && !entry.bodied => pruned(),
            (Held::Memory(entry), _) => Ok(Arc::clone(entry)),
            (Held::Disk(place), Some(disk)) => disk.read(place, depth).and_then(Entry::from_disk).map(Arc::new).map_err(|error| unreadable(Some(place.number), error)),
            (Held::Disk(_), None) => pruned(),
        }
    }

    fn fees(&self, asked: &rpc::FeeHistoryRequest) -> Result<Vec<Held>, Refusal> {
        match self.number(asked.newest_block)? {
            Some(_) if asked.block_count == 0 => Ok(Vec::new()),
            Some(newest) => {
                let count = asked.block_count.min(MAX_FEE_BLOCKS);
                self.range(newest.saturating_sub(count - 1), newest, MAX_FEE_BLOCKS, &[])
            }
            None => refuse(NOT_FOUND, "block not found"),
        }
    }
}

pub struct Marks {
    pub head: u64,
    pub safe: Option<u64>,
    pub finalized: Option<u64>,
}

pub struct Reader<'a> {
    pub blocks: Chronicle<'a>,
    pub network: &'a Network,
    pub most_bytes: usize,
    pub rest: &'a mut dyn FnMut(),
}

fn unknown<T>() -> Result<T, Refusal> {
    refuse(NOT_FOUND, "Resource not found")
}

impl Reader<'_> {
    pub fn fetch(&mut self, held: &Held, depth: Depth) -> Result<Arc<Entry>, Refusal> {
        if matches!(held, Held::Disk(_)) {
            (self.rest)();
        }
        self.blocks.fetch(held, depth)
    }

    fn shown(&mut self, held: Option<Held>, depth: Depth, write: impl FnOnce(&Entry, &mut Writer) -> bool) -> Result<Answer, Refusal> {
        let Some(held) = held else { return Ok(Answer::Null) };
        let entry = self.fetch(&held, depth)?;
        let mut out = Writer::new();
        if write(&entry, &mut out) { Ok(Answer::Json(out.into_bytes())) } else { refuse(SERVER_ERROR, "stored block cannot be read") }
    }

    fn transaction(&mut self, found: Option<(Held, usize)>, write: impl FnOnce(&Entry, usize, &mut Writer) -> bool) -> Result<Answer, Refusal> {
        let (held, index) = found.map_or((None, 0), |(held, index)| (Some(held), index));
        self.shown(held, Depth::Whole, |entry, out| write(entry, index, out))
    }

    fn price(&mut self, next: impl Fn(&Network, &types::Header) -> u256::U256) -> Result<Answer, Refusal> {
        let network = self.network;
        self.shown(self.blocks.find(BlockTag::Latest)?, Depth::Header, |entry, out| {
            out.quantity_word(&next(network, &entry.header()).to_be_bytes());
            true
        })
    }

    fn access_list(&mut self, held: &Held) -> Result<Vec<u8>, Refusal> {
        if !self.network.has_access_lists(self.fetch(held, Depth::Header)?.header().timestamp) {
            return unknown();
        }
        self.blocks.access_list(held)?.map_or_else(pruned, Ok)
    }

    pub fn answer(&mut self, request: &BlockRequest) -> Result<Answer, Refusal> {
        let network = self.network;
        match request {
            BlockRequest::Block { tag, full } => self.shown(self.blocks.find_body(*tag)?, Depth::Whole, |entry, out| {
                entry.render_block(*full, out);
                true
            }),
            BlockRequest::BlockTransactionCount(tag) => Ok(self.blocks.find_body(*tag)?.map_or(Answer::Null, |held| Answer::Quantity(held.transactions() as u64))),
            BlockRequest::TransactionByIndex { tag, index } => {
                let held = self.blocks.find_body(*tag)?.filter(|held| *index < held.transactions() as u64);
                self.transaction(held.map(|held| (held, *index as usize)), |entry, index, out| {
                    entry.render_transaction(index, out);
                    true
                })
            }
            BlockRequest::TransactionByHash(hash) => self.transaction(self.blocks.located(hash)?, |entry, index, out| {
                entry.render_transaction(index, out);
                true
            }),
            BlockRequest::RawTransaction(hash) => self.transaction(self.blocks.located(hash)?, |entry, index, out| {
                out.hex_bytes(entry.transactions.raw(index));
                true
            }),
            BlockRequest::TransactionReceipt(hash) => self.transaction(self.blocks.whole_transaction(hash)?, |entry, index, out| entry.render_receipt(network, index, out)),
            BlockRequest::BlockReceipts(tag) => self.shown(self.blocks.find_whole(*tag)?, Depth::Whole, |entry, out| entry.render_receipts(network, out)),
            BlockRequest::Header(tag) => self.shown(self.blocks.find(*tag)?, Depth::Header, |entry, out| {
                entry.render_header(out);
                true
            }),
            BlockRequest::UncleCount(tag) => Ok(self.blocks.find(*tag)?.map_or(Answer::Null, |_| Answer::Quantity(0))),
            BlockRequest::BaseFee => self.price(Network::next_base_fee),
            BlockRequest::BlobBaseFee => self.price(Network::next_blob_price),
            BlockRequest::RawHeader(tag) => self.shown(self.blocks.find(*tag)?, Depth::Header, |entry, out| {
                out.hex_bytes(entry.header.as_slice());
                true
            }),
            BlockRequest::RawBlock(tag) => self.shown(self.blocks.find_body(*tag)?, Depth::Whole, |entry, out| {
                entry.render_raw_block(out);
                true
            }),
            BlockRequest::RawReceipts(tag) => self.shown(self.blocks.find_whole(*tag)?, Depth::Whole, |entry, out| {
                entry.render_raw_receipts(out);
                true
            }),
            BlockRequest::BlockAccessList(BlockTag::Pending) => Ok(Answer::Null),
            BlockRequest::BlockAccessList(tag) => {
                let Some(held) = self.blocks.find_whole(*tag)? else { return Ok(Answer::Null) };
                let list = self.access_list(&held)?;
                self.shown(Some(held), Depth::Header, |_, out| rpc::write_block_access_list(out, list.as_slice()))
            }
            BlockRequest::RawBlockAccessList(tag) => match self.blocks.find_whole(*tag)? {
                Some(held) => self.access_list(&held).map(Answer::Data),
                None => unknown(),
            },
            BlockRequest::GetLogs(filter) => self.logs(filter),
            BlockRequest::FeeHistory(asked) => {
                let blocks = self.blocks.fees(asked)?;
                render_fee_history(blocks.as_slice(), asked, self).map(Answer::Json)
            }
            BlockRequest::PayloadBodiesByHash { hashes: None, .. } => Err(Refusal::of(rpc::TOO_LARGE_REQUEST)),
            BlockRequest::PayloadBodiesByRange { count, .. } if *count > rpc::engine::MOST_BODIES as u64 => Err(Refusal::of(rpc::TOO_LARGE_REQUEST)),
            BlockRequest::PayloadBodiesByHash { hashes: Some(hashes), lists } => {
                let found = hashes.iter().map(|hash| self.blocks.named(hash)).collect::<Result<Vec<_>, Refusal>>()?;
                self.bodies(found, *lists)
            }
            BlockRequest::PayloadBodiesByRange { start, count, lists } => {
                let last = start.saturating_add(count.saturating_sub(1)).min(self.blocks.latest().unwrap_or(0));
                let found = (*start..=last).map(|number| self.blocks.at(number)).collect::<Result<Vec<_>, Refusal>>()?;
                self.bodies(found, *lists)
            }
        }
    }

    fn bodies(&mut self, found: Vec<Option<Held>>, lists: bool) -> Result<Answer, Refusal> {
        let mut out = Writer::new();
        out.begin_array();
        for held in found {
            let Some(held) = held.filter(|held| held.is_whole()) else {
                out.null();
                continue;
            };
            let access_list = if lists { Some(self.blocks.access_list(&held)?) } else { None };
            self.fetch(&held, Depth::Whole)?.render_body(access_list.as_ref().map(|list| list.as_deref()), &mut out);
            if out.as_slice().len() > self.most_bytes {
                return refuse(LIMIT_EXCEEDED, "response too large");
            }
        }
        out.end_array();
        Ok(Answer::Json(out.into_bytes()))
    }

    pub fn logs(&mut self, filter: &rpc::LogFilter) -> Result<Answer, Refusal> {
        let blocks = self.blocks.logs(filter)?;
        let mut found = FoundLogs::new(filter, self.most_bytes);
        for held in blocks.iter() {
            found.of_block(&*self.fetch(held, Depth::Logs)?, false)?;
        }
        Ok(found.finish())
    }
}
