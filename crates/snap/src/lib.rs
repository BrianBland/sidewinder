pub mod account;
mod fields;
pub mod header;
pub mod keys;
pub mod leaves;
pub mod message;
pub mod mock;
mod progress;
pub mod range;
pub mod stream;
pub mod sync;
pub mod work;

#[cfg(test)]
mod tests;

pub use account::Account;
pub use range::Cell;
pub use range::Leaves;
pub use range::Outcome;
pub use range::Verifier;
pub use range::NO_CELLS;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Rlp(rlp::Error),
    MissingField,
    TrailingField,
    HashLength,
    Order,
    BeforeOrigin,
    EmptyValue,
    TooManyNodes,
    BadNode,
    MissingNode,
    Stray,
    Root,
}
