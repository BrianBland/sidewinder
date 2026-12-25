use bal::BalError;
use evm::Address;
use executor::TxError;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlockError {
    Encoding,
    UnsupportedFork,
    TooLarge,
    Ommers,
    Shape,
    ParentHash,
    Number,
    Timestamp,
    GasLimit,
    GasAboveLimit,
    BaseFee,
    ExtraData,
    Difficulty,
    Nonce,
    ExcessBlobGas,
    BlobGasUsed,
    TransactionsRoot,
    WithdrawalsRoot,
    ListHash,
    List(BalError),
    ListIndices,
    ListMismatch { index: u32 },
    ListIncomplete,
    Transaction { index: u32, error: TxError },
    SystemCall { target: Address, error: TxError },
    Withdrawal,
    Deposit,
    GasUsed,
    ReceiptsRoot,
    LogsBloom,
    RequestsHash,
    StateUnavailable,
}

impl BlockError {
    pub fn is_verdict(&self) -> bool {
        !matches!(self, BlockError::StateUnavailable | BlockError::UnsupportedFork)
    }
}
