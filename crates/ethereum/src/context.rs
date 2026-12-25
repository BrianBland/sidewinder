use evm::BlockEnv;
use executor::BlockContext;
use types::Header;
use u256::U256;

use crate::fees::blob_base_fee;
use crate::header::Rules;

impl Rules {
    pub fn context(&self, header: &Header) -> BlockContext {
        BlockContext::ethereum(
            self.chain_id,
            self.spec,
            BlockEnv {
                number: header.number,
                coinbase: header.beneficiary,
                timestamp: header.timestamp,
                gas_limit: header.gas_limit,
                basefee: header.base_fee.unwrap_or(U256::ZERO),
                prevrandao: header.mix_hash,
                blob_basefee: blob_base_fee(header.excess_blob_gas.unwrap_or(0), self.blobs.fraction),
                slot_number: header.slot_number.unwrap_or(0),
            },
        )
    }
}
