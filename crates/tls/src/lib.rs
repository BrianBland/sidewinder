mod client;
mod hello;
mod record;
mod schedule;

pub use client::Client;
pub use record::MAX_PLAIN_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Alert(u8),
    AuthenticationFailed,
    Malformed,
    NothingInCommon,
    TooLong,
    Unexpected,
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
