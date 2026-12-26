#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RejectReason {
    Cached,
    NonceTooLow,
    NonceGap,
    ChainDropped,
    ChainIdMismatch,
    GasLimitAboveCap,
    TipAboveFeeCap,
    FeeCapBelowBaseFee,
    BlockGasLimit,
    DaFootprintLimit,
    UncompressedSizeLimit,
    NonceMismatch,
    InsufficientFunds,
    SenderHasCode,
    IntrinsicGas,
    InitcodeTooLarge,
    Invalid,
    Unexecutable,
    NativeUnsupported,
    StateUnavailable,
    DaSizeLimit,
}

pub const REJECT_REASON_COUNT: usize = 21;

impl RejectReason {
    pub fn ordinal(self) -> usize {
        match self {
            RejectReason::Cached => 0,
            RejectReason::NonceTooLow => 1,
            RejectReason::NonceGap => 2,
            RejectReason::ChainDropped => 3,
            RejectReason::ChainIdMismatch => 4,
            RejectReason::GasLimitAboveCap => 5,
            RejectReason::TipAboveFeeCap => 6,
            RejectReason::FeeCapBelowBaseFee => 7,
            RejectReason::BlockGasLimit => 8,
            RejectReason::DaFootprintLimit => 9,
            RejectReason::UncompressedSizeLimit => 10,
            RejectReason::NonceMismatch => 11,
            RejectReason::InsufficientFunds => 12,
            RejectReason::SenderHasCode => 13,
            RejectReason::IntrinsicGas => 14,
            RejectReason::InitcodeTooLarge => 15,
            RejectReason::Invalid => 16,
            RejectReason::Unexecutable => 17,
            RejectReason::NativeUnsupported => 18,
            RejectReason::StateUnavailable => 19,
            RejectReason::DaSizeLimit => 20,
        }
    }

    pub fn from_ordinal(ordinal: usize) -> Option<RejectReason> {
        match ordinal {
            0 => Some(RejectReason::Cached),
            1 => Some(RejectReason::NonceTooLow),
            2 => Some(RejectReason::NonceGap),
            3 => Some(RejectReason::ChainDropped),
            4 => Some(RejectReason::ChainIdMismatch),
            5 => Some(RejectReason::GasLimitAboveCap),
            6 => Some(RejectReason::TipAboveFeeCap),
            7 => Some(RejectReason::FeeCapBelowBaseFee),
            8 => Some(RejectReason::BlockGasLimit),
            9 => Some(RejectReason::DaFootprintLimit),
            10 => Some(RejectReason::UncompressedSizeLimit),
            11 => Some(RejectReason::NonceMismatch),
            12 => Some(RejectReason::InsufficientFunds),
            13 => Some(RejectReason::SenderHasCode),
            14 => Some(RejectReason::IntrinsicGas),
            15 => Some(RejectReason::InitcodeTooLarge),
            16 => Some(RejectReason::Invalid),
            17 => Some(RejectReason::Unexecutable),
            18 => Some(RejectReason::NativeUnsupported),
            19 => Some(RejectReason::StateUnavailable),
            20 => Some(RejectReason::DaSizeLimit),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            RejectReason::Cached => "cached",
            RejectReason::NonceTooLow => "nonce_too_low",
            RejectReason::NonceGap => "nonce_gap",
            RejectReason::ChainDropped => "chain_dropped",
            RejectReason::ChainIdMismatch => "chain_id_mismatch",
            RejectReason::GasLimitAboveCap => "gas_limit_above_cap",
            RejectReason::TipAboveFeeCap => "tip_above_fee_cap",
            RejectReason::FeeCapBelowBaseFee => "fee_cap_below_base_fee",
            RejectReason::BlockGasLimit => "block_gas_limit",
            RejectReason::DaFootprintLimit => "da_footprint_limit",
            RejectReason::UncompressedSizeLimit => "uncompressed_size_limit",
            RejectReason::NonceMismatch => "nonce_mismatch",
            RejectReason::InsufficientFunds => "insufficient_funds",
            RejectReason::SenderHasCode => "sender_has_code",
            RejectReason::IntrinsicGas => "intrinsic_gas",
            RejectReason::InitcodeTooLarge => "initcode_too_large",
            RejectReason::Invalid => "invalid",
            RejectReason::Unexecutable => "unexecutable",
            RejectReason::NativeUnsupported => "native_unsupported",
            RejectReason::StateUnavailable => "state_unavailable",
            RejectReason::DaSizeLimit => "da_size_limit",
        }
    }

    pub fn is_permanent(self) -> bool {
        match self {
            RejectReason::NonceTooLow => true,
            RejectReason::ChainIdMismatch => true,
            RejectReason::GasLimitAboveCap => true,
            RejectReason::TipAboveFeeCap => true,
            RejectReason::IntrinsicGas => true,
            RejectReason::InitcodeTooLarge => true,
            RejectReason::Invalid => true,
            RejectReason::NativeUnsupported => true,
            RejectReason::StateUnavailable => true,
            _ => false,
        }
    }
}

const INITIAL_SLOTS: usize = 1024;
const EMPTY_SLOT: u8 = 0;

pub struct RejectionCache {
    keys: Vec<[u8; 32]>,
    tags: Vec<u8>,
    occupied: usize,
}

fn slot_of(hash: &[u8; 32], slots: usize) -> usize {
    let mut word: u64 = 0;
    let mut index: usize = 0;
    while index < 8 {
        word = (word << 8) | (hash[index] as u64);
        index += 1;
    }
    (word as usize) & (slots - 1)
}

fn empty_table(slots: usize) -> (Vec<[u8; 32]>, Vec<u8>) {
    let mut keys: Vec<[u8; 32]> = Vec::with_capacity(slots);
    let mut tags: Vec<u8> = Vec::with_capacity(slots);
    let mut index: usize = 0;
    while index < slots {
        keys.push([0u8; 32]);
        tags.push(EMPTY_SLOT);
        index += 1;
    }
    (keys, tags)
}

impl RejectionCache {
    pub fn new() -> RejectionCache {
        let (keys, tags) = empty_table(INITIAL_SLOTS);
        RejectionCache { keys, tags, occupied: 0 }
    }

    pub fn len(&self) -> usize {
        self.occupied
    }

    pub fn reason(&self, hash: &[u8; 32]) -> Option<RejectReason> {
        let slots = self.keys.len();
        let mut at = slot_of(hash, slots);
        loop {
            let tag = self.tags[at];
            if tag == EMPTY_SLOT {
                return None;
            }
            if self.keys[at] == *hash {
                return RejectReason::from_ordinal((tag - 1) as usize);
            }
            at = (at + 1) & (slots - 1);
        }
    }

    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.reason(hash).is_some()
    }

    fn place(&mut self, hash: &[u8; 32], tag: u8) -> bool {
        let slots = self.keys.len();
        let mut at = slot_of(hash, slots);
        loop {
            if self.tags[at] == EMPTY_SLOT {
                self.keys[at] = *hash;
                self.tags[at] = tag;
                return true;
            }
            if self.keys[at] == *hash {
                self.tags[at] = tag;
                return false;
            }
            at = (at + 1) & (slots - 1);
        }
    }

    fn grow(&mut self) {
        let (keys, tags) = empty_table(self.keys.len() * 2);
        let old_keys = core::mem::replace(&mut self.keys, keys);
        let old_tags = core::mem::replace(&mut self.tags, tags);
        let mut index: usize = 0;
        while index < old_keys.len() {
            if old_tags[index] != EMPTY_SLOT {
                let _ = self.place(&old_keys[index], old_tags[index]);
            }
            index += 1;
        }
    }

    pub fn insert(&mut self, hash: &[u8; 32], reason: RejectReason) {
        if (self.occupied + 1) * 2 > self.keys.len() {
            self.grow();
        }
        if self.place(hash, (reason.ordinal() + 1) as u8) {
            self.occupied += 1;
        }
    }

    pub fn clear(&mut self) {
        let mut index: usize = 0;
        while index < self.tags.len() {
            self.tags[index] = EMPTY_SLOT;
            index += 1;
        }
        self.occupied = 0;
    }
}
