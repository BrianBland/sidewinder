#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Namespace {
    Web3,
    Net,
    Eth,
    Engine,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Web3ClientVersion,
    EthChainId,
    EthBlockNumber,
    EthSendRawTransaction,
    EthGetBlockByNumber,
    EthGetBlockByHash,
    EthGetBalance,
    EthGetTransactionCount,
    EthGetCode,
    EthGetStorageAt,
    EthGetProof,
    EthCall,
    EthEstimateGas,
    EthGetTransactionReceipt,
    EthGetTransactionByHash,
    EthGetLogs,
    EthFeeHistory,
    EthGetBlockTransactionCountByNumber,
    EthGetBlockTransactionCountByHash,
    EthGetTransactionByBlockNumberAndIndex,
    EthGetTransactionByBlockHashAndIndex,
    EthGetBlockReceipts,
    EthGasPrice,
    EthMaxPriorityFeePerGas,
    EthSyncing,
    EthSubscribe,
    EthUnsubscribe,
    EthNewFilter,
    EthNewBlockFilter,
    EthGetFilterChanges,
    EthGetFilterLogs,
    EthUninstallFilter,
    NetVersion,
    EngineExchangeCapabilities,
    EngineGetClientVersionV1,
    EngineForkchoiceUpdatedV3,
    EngineGetPayloadV3,
    EngineGetPayloadV4,
    EngineGetPayloadV5,
    EngineNewPayloadV3,
    EngineNewPayloadV4,
}

pub const METHODS: [Method; 41] = [
    Method::Web3ClientVersion,
    Method::EthChainId,
    Method::EthBlockNumber,
    Method::EthSendRawTransaction,
    Method::EthGetBlockByNumber,
    Method::EthGetBlockByHash,
    Method::EthGetBalance,
    Method::EthGetTransactionCount,
    Method::EthGetCode,
    Method::EthGetStorageAt,
    Method::EthGetProof,
    Method::EthCall,
    Method::EthEstimateGas,
    Method::EthGetTransactionReceipt,
    Method::EthGetTransactionByHash,
    Method::EthGetLogs,
    Method::EthFeeHistory,
    Method::EthGetBlockTransactionCountByNumber,
    Method::EthGetBlockTransactionCountByHash,
    Method::EthGetTransactionByBlockNumberAndIndex,
    Method::EthGetTransactionByBlockHashAndIndex,
    Method::EthGetBlockReceipts,
    Method::EthGasPrice,
    Method::EthMaxPriorityFeePerGas,
    Method::EthSyncing,
    Method::EthSubscribe,
    Method::EthUnsubscribe,
    Method::EthNewFilter,
    Method::EthNewBlockFilter,
    Method::EthGetFilterChanges,
    Method::EthGetFilterLogs,
    Method::EthUninstallFilter,
    Method::NetVersion,
    Method::EngineExchangeCapabilities,
    Method::EngineGetClientVersionV1,
    Method::EngineForkchoiceUpdatedV3,
    Method::EngineGetPayloadV3,
    Method::EngineGetPayloadV4,
    Method::EngineGetPayloadV5,
    Method::EngineNewPayloadV3,
    Method::EngineNewPayloadV4,
];

fn same(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

impl Method {
    pub fn name(self) -> &'static [u8] {
        match self {
            Method::Web3ClientVersion => b"web3_clientVersion",
            Method::EthChainId => b"eth_chainId",
            Method::EthBlockNumber => b"eth_blockNumber",
            Method::EthSendRawTransaction => b"eth_sendRawTransaction",
            Method::EthGetBlockByNumber => b"eth_getBlockByNumber",
            Method::EthGetBlockByHash => b"eth_getBlockByHash",
            Method::EthGetBalance => b"eth_getBalance",
            Method::EthGetTransactionCount => b"eth_getTransactionCount",
            Method::EthGetCode => b"eth_getCode",
            Method::EthGetStorageAt => b"eth_getStorageAt",
            Method::EthGetProof => b"eth_getProof",
            Method::EthCall => b"eth_call",
            Method::EthEstimateGas => b"eth_estimateGas",
            Method::EthGetTransactionReceipt => b"eth_getTransactionReceipt",
            Method::EthGetTransactionByHash => b"eth_getTransactionByHash",
            Method::EthGetLogs => b"eth_getLogs",
            Method::EthFeeHistory => b"eth_feeHistory",
            Method::EthGetBlockTransactionCountByNumber => b"eth_getBlockTransactionCountByNumber",
            Method::EthGetBlockTransactionCountByHash => b"eth_getBlockTransactionCountByHash",
            Method::EthGetTransactionByBlockNumberAndIndex => b"eth_getTransactionByBlockNumberAndIndex",
            Method::EthGetTransactionByBlockHashAndIndex => b"eth_getTransactionByBlockHashAndIndex",
            Method::EthGetBlockReceipts => b"eth_getBlockReceipts",
            Method::EthGasPrice => b"eth_gasPrice",
            Method::EthMaxPriorityFeePerGas => b"eth_maxPriorityFeePerGas",
            Method::EthSyncing => b"eth_syncing",
            Method::EthSubscribe => b"eth_subscribe",
            Method::EthUnsubscribe => b"eth_unsubscribe",
            Method::EthNewFilter => b"eth_newFilter",
            Method::EthNewBlockFilter => b"eth_newBlockFilter",
            Method::EthGetFilterChanges => b"eth_getFilterChanges",
            Method::EthGetFilterLogs => b"eth_getFilterLogs",
            Method::EthUninstallFilter => b"eth_uninstallFilter",
            Method::NetVersion => b"net_version",
            Method::EngineExchangeCapabilities => b"engine_exchangeCapabilities",
            Method::EngineGetClientVersionV1 => b"engine_getClientVersionV1",
            Method::EngineForkchoiceUpdatedV3 => b"engine_forkchoiceUpdatedV3",
            Method::EngineGetPayloadV3 => b"engine_getPayloadV3",
            Method::EngineGetPayloadV4 => b"engine_getPayloadV4",
            Method::EngineGetPayloadV5 => b"engine_getPayloadV5",
            Method::EngineNewPayloadV3 => b"engine_newPayloadV3",
            Method::EngineNewPayloadV4 => b"engine_newPayloadV4",
        }
    }

    pub fn namespace(self) -> Namespace {
        match self {
            Method::Web3ClientVersion => Namespace::Web3,
            Method::EthChainId => Namespace::Eth,
            Method::EthBlockNumber => Namespace::Eth,
            Method::EthSendRawTransaction => Namespace::Eth,
            Method::EthGetBlockByNumber => Namespace::Eth,
            Method::EthGetBlockByHash => Namespace::Eth,
            Method::EthGetBalance => Namespace::Eth,
            Method::EthGetTransactionCount => Namespace::Eth,
            Method::EthGetCode => Namespace::Eth,
            Method::EthGetStorageAt => Namespace::Eth,
            Method::EthGetProof => Namespace::Eth,
            Method::EthCall => Namespace::Eth,
            Method::EthEstimateGas => Namespace::Eth,
            Method::EthGetTransactionReceipt => Namespace::Eth,
            Method::EthGetTransactionByHash => Namespace::Eth,
            Method::EthGetLogs => Namespace::Eth,
            Method::EthFeeHistory => Namespace::Eth,
            Method::EthGetBlockTransactionCountByNumber => Namespace::Eth,
            Method::EthGetBlockTransactionCountByHash => Namespace::Eth,
            Method::EthGetTransactionByBlockNumberAndIndex => Namespace::Eth,
            Method::EthGetTransactionByBlockHashAndIndex => Namespace::Eth,
            Method::EthGetBlockReceipts => Namespace::Eth,
            Method::EthGasPrice => Namespace::Eth,
            Method::EthMaxPriorityFeePerGas => Namespace::Eth,
            Method::EthSyncing => Namespace::Eth,
            Method::EthSubscribe => Namespace::Eth,
            Method::EthUnsubscribe => Namespace::Eth,
            Method::EthNewFilter => Namespace::Eth,
            Method::EthNewBlockFilter => Namespace::Eth,
            Method::EthGetFilterChanges => Namespace::Eth,
            Method::EthGetFilterLogs => Namespace::Eth,
            Method::EthUninstallFilter => Namespace::Eth,
            Method::NetVersion => Namespace::Net,
            _ => Namespace::Engine,
        }
    }

    pub fn from_name(name: &[u8]) -> Option<Method> {
        let mut index: usize = 0;
        while index < METHODS.len() {
            if same(METHODS[index].name(), name) {
                return Some(METHODS[index]);
            }
            index += 1;
        }
        None
    }

    pub fn from_value(name: json::Value) -> Option<Method> {
        let mut index: usize = 0;
        while index < METHODS.len() {
            if name.str_equals(METHODS[index].name()) {
                return Some(METHODS[index]);
            }
            index += 1;
        }
        None
    }
}
