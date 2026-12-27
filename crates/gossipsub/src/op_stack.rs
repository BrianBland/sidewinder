use crate::rpc::MessageId;

pub const MAX_GOSSIP_BYTES: usize = 10 * (1 << 20);
pub const MIN_GOSSIP_BYTES: usize = 66;
pub const MESSAGE_ID_BYTES: usize = 20;
pub const DOMAIN_INVALID_SNAPPY: [u8; 4] = [0, 0, 0, 0];
pub const DOMAIN_VALID_SNAPPY: [u8; 4] = [1, 0, 0, 0];

fn hashed_id(domain: &[u8; 4], topic: &[u8], data: &[u8]) -> MessageId {
    let mut hasher = sha256::Sha256::new();
    hasher.update(domain);
    hasher.update(&(topic.len() as u64).to_le_bytes());
    hasher.update(topic);
    hasher.update(data);
    let digest = hasher.finalize();
    MessageId::truncated(&digest[0..MESSAGE_ID_BYTES])
}

pub fn message_id(topic: &[u8], data: &[u8], decompressed: &mut Vec<u8>) -> (MessageId, bool) {
    message_id_within(topic, data, MAX_GOSSIP_BYTES, decompressed)
}

pub fn message_id_within(topic: &[u8], data: &[u8], most: usize, decompressed: &mut Vec<u8>) -> (MessageId, bool) {
    if data.len() > snappy::max_compressed_len(most) {
        decompressed.clear();
        return (hashed_id(&DOMAIN_INVALID_SNAPPY, topic, data), false);
    }
    match snappy::decompress(data, most, decompressed) {
        Ok(()) => (hashed_id(&DOMAIN_VALID_SNAPPY, topic, decompressed), true),
        Err(_) => {
            decompressed.clear();
            (hashed_id(&DOMAIN_INVALID_SNAPPY, topic, data), false)
        }
    }
}

pub fn blocks_topic(chain_id: u64, version: u8, out: &mut Vec<u8>) {
    out.extend_from_slice(b"/optimism/");
    let mut digits = [0u8; 20];
    let mut count = 0;
    let mut rest = chain_id;
    while count < 20 {
        digits[count] = b'0' + (rest % 10) as u8;
        count += 1;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    while count > 0 {
        count -= 1;
        out.push(digits[count]);
    }
    out.push(b'/');
    out.push(b'0' + version % 10);
    out.extend_from_slice(b"/blocks");
}
