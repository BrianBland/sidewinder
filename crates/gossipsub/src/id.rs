#[cfg(feature = "rattle")]
use std::lang::rust::native::{Eq, Hash, PartialEq};

pub const MAX_MESSAGE_ID_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MessageId {
    length: u8,
    bytes: [u8; MAX_MESSAGE_ID_BYTES],
}

impl MessageId {
    pub fn new(bytes: &[u8]) -> Option<MessageId> {
        if bytes.is_empty() || bytes.len() > MAX_MESSAGE_ID_BYTES {
            return None;
        }
        let mut stored = [0u8; MAX_MESSAGE_ID_BYTES];
        for index in 0..bytes.len() {
            stored[index] = bytes[index];
        }
        Some(MessageId { length: bytes.len() as u8, bytes: stored })
    }

    pub fn truncated(bytes: &[u8]) -> MessageId {
        let length = if bytes.len() < MAX_MESSAGE_ID_BYTES { bytes.len() } else { MAX_MESSAGE_ID_BYTES };
        let mut stored = [0u8; MAX_MESSAGE_ID_BYTES];
        for index in 0..length {
            stored[index] = bytes[index];
        }
        MessageId { length: length as u8, bytes: stored }
    }

    pub fn as_bytes(&self) -> &[u8] {
        let length = self.length as usize;
        if length <= MAX_MESSAGE_ID_BYTES {
            &self.bytes[0..length]
        } else {
            &self.bytes
        }
    }
}
