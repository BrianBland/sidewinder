use evm::StateDiff;
use evm::B256;
use executor::ExecutedReceipt;
use executor::GasUse;
use executor::Room;
use executor::Speculation;
use executor::TxError;
use executor::TxOutcome;
use types::Header;
use types::OrderedRoot;

use crate::fault::BlockError;
use crate::header::Rules;
use crate::requests::add_deposits;
use crate::requests::requests_hash;
use crate::requests::typed;
use crate::requests::DEPOSITS;

pub struct EthOutput {
    pub receipts: Vec<ExecutedReceipt>,
    pub receipts_trie: OrderedRoot,
    pub receipts_root: B256,
    pub logs_bloom: [u8; 256],
    pub gas_used: u64,
    pub blob_gas_used: u64,
    pub requests: Vec<Vec<u8>>,
    pub state: Option<StateDiff>,
    pub list: Option<Vec<u8>>,
}

impl EthOutput {
    pub fn agrees_with(&self, header: &Header) -> Result<(), BlockError> {
        if self.gas_used != header.gas_used {
            return Err(BlockError::GasUsed);
        }
        if header.blob_gas_used != Some(self.blob_gas_used) {
            return Err(BlockError::BlobGasUsed);
        }
        if self.receipts_root != header.receipts_root {
            return Err(BlockError::ReceiptsRoot);
        }
        if self.logs_bloom != header.logs_bloom {
            return Err(BlockError::LogsBloom);
        }
        if header.requests_hash != Some(requests_hash(self.requests.as_slice())) {
            return Err(BlockError::RequestsHash);
        }
        if let Some(list) = &self.list {
            if header.block_access_list_hash != Some(bal::Bal::hash(list.as_slice())) {
                return Err(BlockError::ListHash);
            }
        }
        Ok(())
    }
}

pub(crate) struct Ran {
    pub(crate) outcome: TxOutcome,
    type_byte: u8,
    gas_limit: u64,
    bloom: Option<Box<[u8; 256]>>,
    encoded_logs: Vec<u8>,
    pub(crate) gas: GasUse,
    blob_gas: u64,
}

impl Ran {
    pub(crate) fn of(speculation: Speculation) -> Result<Ran, TxError> {
        let Speculation { result, type_byte, gas_limit, bloom, encoded_logs, gas, blob_gas, .. } = speculation;
        Ok(Ran { outcome: result?, type_byte, gas_limit, bloom, encoded_logs, gas, blob_gas })
    }
}

pub(crate) struct Tally<'r> {
    rules: &'r Rules,
    whole: Room,
    spent: GasUse,
    blob_gas: u64,
    receipts: Vec<ExecutedReceipt>,
    receipts_trie: OrderedRoot,
    logs_bloom: [u8; 256],
    deposits: Vec<u8>,
    encoded: Vec<u8>,
}

impl<'r> Tally<'r> {
    pub(crate) fn new(rules: &'r Rules, gas_limit: u64) -> Tally<'r> {
        Tally {
            rules,
            whole: Room { execution: gas_limit, state: gas_limit, blobs: rules.most_blob_gas() },
            spent: GasUse::default(),
            blob_gas: 0,
            receipts: Vec::new(),
            receipts_trie: OrderedRoot::new(),
            logs_bloom: [0u8; 256],
            deposits: Vec::new(),
            encoded: Vec::new(),
        }
    }

    pub(crate) fn admits(&self, gas_limit: u64, blob_gas: u64) -> Result<(), BlockError> {
        let index = self.receipts.len() as u32;
        let room = self.whole.less(self.spent, self.blob_gas);
        room.admits(&self.rules.spec, gas_limit, blob_gas).map_err(|error| BlockError::Transaction { index, error })
    }

    pub(crate) fn add(&mut self, ran: Ran) -> Result<(), BlockError> {
        let Ran { outcome, type_byte, gas_limit, bloom, encoded_logs, gas, blob_gas } = ran;
        self.admits(gas_limit, blob_gas)?;
        self.spent = self.spent.with(gas);
        self.blob_gas = self.blob_gas.saturating_add(blob_gas);
        if !add_deposits(&self.rules.deposit_contract, outcome.logs.as_slice(), &mut self.deposits) {
            return Err(BlockError::Deposit);
        }
        if let Some(bloom) = &bloom {
            types::bloom_union(&mut self.logs_bloom, bloom);
        }
        let receipt = ExecutedReceipt {
            type_byte,
            success: outcome.success,
            gas_used: outcome.gas_used,
            cumulative_gas_used: self.spent.charged,
            logs: outcome.logs,
            bloom,
            deposit_nonce: None,
            deposit_receipt_version: None,
        };
        self.encoded.clear();
        if receipt.success && receipt.logs.is_empty() {
            types::encode_transfer_receipt(type_byte, receipt.cumulative_gas_used, &mut self.encoded);
        } else {
            types::encode_receipt_with_encoded_logs(
                type_byte,
                receipt.success,
                receipt.cumulative_gas_used,
                receipt.logs_bloom(),
                encoded_logs.as_slice(),
                None,
                None,
                &mut self.encoded,
            );
        }
        self.receipts_trie.push(self.encoded.as_slice());
        self.receipts.push(receipt);
        Ok(())
    }

    pub(crate) fn finish(self, called: Vec<Vec<u8>>, list: Option<Vec<u8>>) -> EthOutput {
        let mut requests: Vec<Vec<u8>> = Vec::with_capacity(called.len().saturating_add(1));
        requests.extend(typed(DEPOSITS, self.deposits.as_slice()));
        requests.extend(called);
        EthOutput {
            receipts_root: executor::receipts_root(&self.receipts_trie, self.receipts.as_slice()),
            receipts: self.receipts,
            receipts_trie: self.receipts_trie,
            logs_bloom: self.logs_bloom,
            gas_used: self.spent.of_block(),
            blob_gas_used: self.blob_gas,
            requests,
            state: None,
            list,
        }
    }
}
