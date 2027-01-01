use crate::id::MessageId;

pub const MAX_GOSSIP_BYTES: usize = 10 * (1 << 20);
const MESSAGE_ID_BYTES: u8 = 20;
const DOMAIN_INVALID_SNAPPY: [u8; 4] = [0, 0, 0, 0];
const DOMAIN_VALID_SNAPPY: [u8; 4] = [1, 0, 0, 0];

fn hashed_id(domain: &[u8; 4], topic: &[u8], data: &[u8]) -> MessageId {
    let mut hasher = sha256::Sha256::new();
    hasher.update(domain);
    hasher.update(&(topic.len() as u64).to_le_bytes());
    hasher.update(topic);
    hasher.update(data);
    MessageId::leading(&hasher.finalize(), MESSAGE_ID_BYTES)
}

pub fn plain_id(topic: &[u8], plain: &[u8]) -> MessageId {
    hashed_id(&DOMAIN_VALID_SNAPPY, topic, plain)
}

pub fn message_id(topic: &[u8], data: &[u8], most: usize) -> (MessageId, Option<Vec<u8>>) {
    let mut plain = Vec::new();
    if data.len() > snappy::max_compressed_len(most) || snappy::decompress(data, most, &mut plain).is_err() {
        return (hashed_id(&DOMAIN_INVALID_SNAPPY, topic, data), None);
    }
    (plain_id(topic, &plain), Some(plain))
}
