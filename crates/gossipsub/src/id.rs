#[cfg(feature = "rattle")]
use std::lang::rust::native::{Eq, Hash, PartialEq};

const MAX_MESSAGE_ID_BYTES: usize = 32;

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
        Some(MessageId::leading(bytes, bytes.len() as u8))
    }

    pub(crate) fn leading(bytes: &[u8], length: u8) -> MessageId {
        let mut stored = [0u8; MAX_MESSAGE_ID_BYTES];
        for (to, from) in stored.iter_mut().zip(bytes.iter().take(length as usize)) {
            *to = *from;
        }
        MessageId { length, bytes: stored }
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.length as usize).unwrap_or(&self.bytes)
    }
}
