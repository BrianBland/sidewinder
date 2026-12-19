pub mod ecies;
pub mod frame;
pub mod handshake;
pub mod mac;
pub mod p2p;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use frame::FrameCodec;
pub use handshake::Secrets;
pub use mac::KeccakState;
pub use p2p::Session;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    NeedMore(usize),
    InvalidKey,
    InvalidSecret,
    MacMismatch,
    MalformedCiphertext,
    Rlp(rlp::Error),
    MissingField,
    InvalidSignature,
    EphemeralKeyMismatch,
    FrameTooLarge,
    InvalidFrameHeader,
    InvalidMessageId,
    Snappy(snappy::SnappyError),
    MessageTooLarge,
    InvalidDisconnect,
}
