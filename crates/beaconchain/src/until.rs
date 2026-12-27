#[cfg(feature = "rattle")]
use std::lang::rust::native::{Eq, Hash, PartialEq};

use crate::Root;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Until {
    Block(Root),
    Payload(Root),
    Data(Root),
    Slot(u64),
}
