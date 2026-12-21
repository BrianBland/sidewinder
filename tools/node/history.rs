use std::collections::BTreeMap;
use std::collections::HashMap;

use evm::Address;
use evm::B256;
use json::Writer;

pub struct Receipt {
    pub type_byte: u8,
    pub success: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub logs: Vec<evm::Log>,
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
}

impl Receipt {
    pub fn from_summary(summary: &node::ReceiptSummary) -> Receipt {
        Receipt {
            type_byte: summary.type_byte,
            success: summary.success,
            gas_used: summary.gas_used,
            cumulative_gas_used: summary.cumulative_gas_used,
            logs: summary.logs.clone(),
            deposit_nonce: summary.deposit_nonce,
            deposit_receipt_version: summary.deposit_receipt_version,
        }
    }

    pub fn from_executed(receipt: &executor::ExecutedReceipt) -> Receipt {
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
}

pub struct Entry {
    pub hash: B256,
    pub header: Vec<u8>,
    pub transactions: Vec<Vec<u8>>,
    pub receipts: Vec<Receipt>,
    senders: Vec<Address>,
}

pub struct History {
    blocks: BTreeMap<u64, Entry>,
    numbers: HashMap<B256, u64>,
    located: HashMap<B256, (u64, u32)>,
    capacity: usize,
    out: Writer,
}

fn header_of(entry: &Entry) -> types::Header<'_> {
    types::decode_header(entry.header.as_slice()).expect("stored header")
}

impl History {
    pub fn new(capacity: usize) -> History {
        History { blocks: BTreeMap::new(), numbers: HashMap::new(), located: HashMap::new(), capacity, out: Writer::new() }
    }

    pub fn insert(&mut self, number: u64, hash: B256, header: Vec<u8>, transactions: Vec<Vec<u8>>, receipts: Vec<Receipt>) {
        self.truncate_from(number);
        for (index, raw) in transactions.iter().enumerate() {
            self.located.insert(keccak::keccak256(raw), (number, index as u32));
        }
        self.numbers.insert(hash, number);
        self.blocks.insert(number, Entry { hash, header, transactions, receipts, senders: Vec::new() });
        while self.blocks.len() > self.capacity {
            let oldest = *self.blocks.keys().next().unwrap();
            self.forget(oldest);
        }
    }

    fn forget(&mut self, number: u64) {
        if let Some(entry) = self.blocks.remove(&number) {
            self.numbers.remove(&entry.hash);
            for raw in entry.transactions.iter() {
                let hash = keccak::keccak256(raw);
                if self.located.get(&hash).map(|at| at.0) == Some(number) {
                    self.located.remove(&hash);
                }
            }
        }
    }

    pub fn truncate_from(&mut self, number: u64) {
        let doomed: Vec<u64> = self.blocks.range(number..).map(|(key, _)| *key).collect();
        for key in doomed {
            self.forget(key);
        }
    }

    pub fn number_of(&self, hash: &B256) -> Option<u64> {
        self.numbers.get(hash).copied()
    }

    pub fn has(&self, number: u64) -> bool {
        self.blocks.contains_key(&number)
    }

    pub fn latest(&self) -> Option<u64> {
        self.blocks.keys().next_back().copied()
    }

    pub fn earliest(&self) -> Option<u64> {
        self.blocks.keys().next().copied()
    }

    fn senders(&mut self, number: u64) -> &[Address] {
        let entry = self.blocks.get_mut(&number).expect("block");
        if entry.senders.len() != entry.transactions.len() {
            let raws: Vec<&[u8]> = entry.transactions.iter().map(|raw| raw.as_slice()).collect();
            let recovered = executor::recover_senders(raws.as_slice());
            entry.senders = recovered.into_iter().map(|sender| sender.unwrap_or([0u8; 20])).collect();
        }
        entry.senders.as_slice()
    }

    fn placement(entry: &Entry, header: &types::Header, index: usize) -> rpc::Placement {
        rpc::Placement {
            block_hash: entry.hash,
            block_number: header.number,
            index: index as u64,
            timestamp: header.timestamp,
            base_fee: header.base_fee.map(|fee| fee.low_u64()).unwrap_or(0),
        }
    }

    pub fn block_json(&mut self, number: u64, full: bool) -> Option<&[u8]> {
        if !self.blocks.contains_key(&number) {
            return None;
        }
        if full {
            self.senders(number);
        }
        let entry = self.blocks.get(&number).unwrap();
        let header = header_of(entry);
        let views: Vec<&[u8]> = entry.transactions.iter().map(|raw| raw.as_slice()).collect();
        let size = rpc::block_size(entry.header.as_slice(), views.as_slice(), header.withdrawals_root.is_some());
        let mut rendered = Writer::new();
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        if full {
            rendered.begin_array();
            for (index, raw) in entry.transactions.iter().enumerate() {
                let placement = History::placement(entry, &header, index);
                let facts = entry.receipts.get(index).and_then(|receipt| receipt.deposit_nonce.map(|nonce| rpc::DepositFacts { nonce, receipt_version: receipt.deposit_receipt_version }));
                rpc::write_transaction(&mut rendered, raw.as_slice(), &entry.senders[index], Some(&placement), facts.as_ref());
            }
            rendered.end_array();
        } else {
            for raw in entry.transactions.iter() {
                hashes.push(keccak::keccak256(raw));
            }
        }
        self.out.clear();
        let body = if full { rpc::Body::Full(rendered.as_slice()) } else { rpc::Body::Hashes(hashes.as_slice()) };
        rpc::write_block(&mut self.out, &header, &entry.hash, size, body);
        Some(self.out.as_slice())
    }

    pub fn transaction_json(&mut self, hash: &B256) -> Option<&[u8]> {
        let (number, index) = *self.located.get(hash)?;
        self.senders(number);
        let entry = self.blocks.get(&number)?;
        let header = header_of(entry);
        let index = index as usize;
        let placement = History::placement(entry, &header, index);
        let facts = entry.receipts.get(index).and_then(|receipt| receipt.deposit_nonce.map(|nonce| rpc::DepositFacts { nonce, receipt_version: receipt.deposit_receipt_version }));
        self.out.clear();
        rpc::write_transaction(&mut self.out, entry.transactions[index].as_slice(), &entry.senders[index], Some(&placement), facts.as_ref());
        Some(self.out.as_slice())
    }

    pub fn receipt_json(&mut self, hash: &B256) -> Option<&[u8]> {
        let (number, index) = *self.located.get(hash)?;
        self.senders(number);
        let entry = self.blocks.get(&number)?;
        let index = index as usize;
        let receipt = entry.receipts.get(index)?;
        let header = header_of(entry);
        let raw = entry.transactions[index].as_slice();
        let tx = types::decode(raw).ok()?;
        let placement = History::placement(entry, &header, index);
        let first_log_index: usize = entry.receipts[..index].iter().map(|earlier| earlier.logs.len()).sum();
        let bloom = executor::bloom_of(receipt.logs.as_slice());
        let sender = entry.senders[index];
        let nonce = if tx.is_deposit() { receipt.deposit_nonce.unwrap_or(0) } else { tx.nonce };
        let contract_address = if tx.is_create() { Some(rpc::create_address(&sender, nonce)) } else { None };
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
            from: sender,
            to: tx.to,
            contract_address,
            transaction_hash: *hash,
        };
        self.out.clear();
        rpc::write_receipt(&mut self.out, &facts, &placement);
        Some(self.out.as_slice())
    }
}
