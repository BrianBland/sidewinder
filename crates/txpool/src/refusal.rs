use executor::TxError;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Malformed,
    Signature,
    Sidecar,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    Malformed,
    TooLarge,
    Signature,
    Rule(TxError),
    AboveBlockGas,
    FeeTooHigh,
    NoSidecar,
    SidecarShape,
    SidecarVersion,
    SidecarProof,
    Known,
    NonceTooLow,
    NonceTooHigh,
    NonceGap,
    SenderHasCode,
    Funds,
    TipTooLow,
    ReplacementTooCheap,
    PoolFull,
    OtherKind,
    InFlight,
    AuthorityInFlight,
    StateMissing,
    Syncing,
}

impl Refusal {
    pub fn fault(self) -> Option<Fault> {
        match self {
            Refusal::Malformed | Refusal::TooLarge | Refusal::NoSidecar | Refusal::SidecarShape => Some(Fault::Malformed),
            Refusal::Signature => Some(Fault::Signature),
            Refusal::SidecarProof => Some(Fault::Sidecar),
            _ => None,
        }
    }

    pub fn lasting(self) -> bool {
        match self {
            Refusal::Malformed | Refusal::TooLarge | Refusal::Signature | Refusal::Rule(_) | Refusal::FeeTooHigh | Refusal::NonceTooLow => true,
            _ => false,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Refusal::Malformed => "transaction cannot be decoded",
            Refusal::TooLarge => "oversized data",
            Refusal::Signature => "invalid sender",
            Refusal::Rule(fault) => rule_text(fault),
            Refusal::AboveBlockGas => "exceeds block gas limit",
            Refusal::FeeTooHigh => "max fee per gas is absurdly high",
            Refusal::NoSidecar => "missing sidecar in blob transaction",
            Refusal::SidecarShape => "blob sidecar does not fit the transaction",
            Refusal::SidecarVersion => "blob sidecar version does not fit the current fork",
            Refusal::SidecarProof => "invalid blob proof",
            Refusal::Known => "already known",
            Refusal::NonceTooLow => "nonce too low",
            Refusal::NonceTooHigh => "nonce too high",
            Refusal::NonceGap => "nonce gap: blob and delegated accounts need the next nonce",
            Refusal::SenderHasCode => "sender not an eoa",
            Refusal::Funds => "insufficient funds for gas * price + value",
            Refusal::TipTooLow => "transaction underpriced",
            Refusal::ReplacementTooCheap => "replacement transaction underpriced",
            Refusal::PoolFull => "txpool is full",
            Refusal::OtherKind => "address holds transactions of the other kind (blob or not)",
            Refusal::InFlight => "in-flight transaction limit reached for delegated accounts",
            Refusal::AuthorityInFlight => "authority already has several transactions in flight",
            Refusal::StateMissing => "state is not available yet",
            Refusal::Syncing => "the node is syncing",
        }
    }
}

fn rule_text(fault: TxError) -> &'static str {
    match fault {
        TxError::UnsupportedType => "transaction type not supported",
        TxError::ChainIdMismatch => "invalid chain id for signer",
        TxError::GasLimitAboveCap => "transaction gas limit too high",
        TxError::IntrinsicGasAboveLimit => "intrinsic gas too low",
        TxError::FloorGasAboveLimit => "gas limit is below the floor of the calldata",
        TxError::IntrinsicGasAboveCap => "intrinsic gas above the cap of a transaction",
        TxError::TipAboveFeeCap => "max priority fee per gas higher than max fee per gas",
        TxError::InitcodeTooLarge => "max initcode size exceeded",
        TxError::EmptyAuthorizationList => "set code transaction with empty auth list",
        TxError::AuthorizationCreate => "set code transaction must not be a create transaction",
        TxError::BlobCreate => "blob transaction of type create",
        TxError::NoBlobs => "blob transaction without blob hashes",
        TxError::TooManyBlobs => "too many blobs in transaction",
        TxError::BlobVersion => "blob transaction with an invalid versioned hash",
        TxError::InsufficientFunds => "insufficient funds for gas * price + value",
        _ => "transaction is not valid",
    }
}
