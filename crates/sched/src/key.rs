#[cfg(feature = "rattle")]
use std::lang::rust::native::{Eq, Hash, PartialEq};

use evm::Address;
use evm::B256;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Key {
    Account(Address),
    Slot(Address, [u64; 4]),
    Code(B256),
    Hash(u64),
}
