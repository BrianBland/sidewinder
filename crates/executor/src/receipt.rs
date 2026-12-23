use evm::Log;

pub struct ExecutedReceipt {
    pub type_byte: u8,
    pub success: bool,
    pub gas_used: u64,
    pub cumulative_gas_used: u64,
    pub logs: Vec<Log>,
    pub bloom: Option<Box<[u8; 256]>>,
    pub deposit_nonce: Option<u64>,
    pub deposit_receipt_version: Option<u64>,
}

pub fn encode_logs(logs: &[Log], out: &mut Vec<u8>) {
    if logs.is_empty() {
        return;
    }
    let mut mapped: Vec<types::Log> = Vec::with_capacity(logs.len());
    let mut index: usize = 0;
    while index < logs.len() {
        mapped.push(types::Log {
            address: logs[index].address,
            topics: logs[index].topics(),
            data: logs[index].data.as_slice(),
        });
        index += 1;
    }
    types::encode_logs_list(mapped.as_slice(), out);
}

pub fn bloom_of(logs: &[Log]) -> [u8; 256] {
    let mut members: Vec<&[u8]> = Vec::new();
    let mut index: usize = 0;
    while index < logs.len() {
        members.push(logs[index].address.as_slice());
        let topics = logs[index].topics();
        let mut at: usize = 0;
        while at < topics.len() {
            members.push(topics[at].as_slice());
            at += 1;
        }
        index += 1;
    }
    let mut bloom = [0u8; 256];
    types::bloom_add_many(&mut bloom, members.as_slice());
    bloom
}

const NO_LOGS: [u8; 256] = [0u8; 256];

pub fn receipts_root(trie: &types::OrderedRoot, receipts: &[ExecutedReceipt]) -> evm::B256 {
    trie.root_with(|index, out| receipts[index].encode_for_root(out))
}

impl ExecutedReceipt {
    pub fn logs_bloom(&self) -> &[u8; 256] {
        match &self.bloom {
            Some(bloom) => bloom,
            None => &NO_LOGS,
        }
    }

    pub fn encode_for_root(&self, out: &mut Vec<u8>) {
        let mut logs: Vec<types::Log> = Vec::with_capacity(self.logs.len());
        let mut index: usize = 0;
        while index < self.logs.len() {
            logs.push(types::Log {
                address: self.logs[index].address,
                topics: self.logs[index].topics(),
                data: self.logs[index].data.as_slice(),
            });
            index += 1;
        }
        let receipt = types::Receipt {
            type_byte: self.type_byte,
            success: self.success,
            cumulative_gas_used: self.cumulative_gas_used,
            logs: logs.as_slice(),
            deposit_nonce: self.deposit_nonce,
            deposit_receipt_version: self.deposit_receipt_version,
        };
        receipt.encode_for_root_with_bloom(self.logs_bloom(), out);
    }
}

