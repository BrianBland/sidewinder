use std::sync::Arc;

use executor::Roll;
use payload::Envelope;
use payload::Version;

pub struct GossipBlock {
    pub number: u64,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub roll: Arc<Roll>,
}

pub fn block_from_envelope(version: Version, plain: &Arc<Vec<u8>>, help: impl FnOnce(&Arc<Roll>)) -> Option<GossipBlock> {
    let envelope = Envelope::decode(version, plain).ok()?;
    let transactions = types::Bundle::new(plain.clone(), envelope.transaction_ranges());
    let roll = Arc::new(Roll::new(transactions, envelope.payload.gas_used()));
    help(&roll);
    let transactions_root = envelope.payload.transactions_root_over(roll.leaves().as_slice());
    let header = envelope.payload.to_header_with_transactions_root(envelope.parent_beacon_block_root, transactions_root).ok()?;
    let mut encoded: Vec<u8> = Vec::new();
    header.encode(&mut encoded);
    let hash = envelope.payload.block_hash();
    if keccak::keccak256(encoded.as_slice()) != hash {
        return None;
    }
    let mut body: Vec<u8> = Vec::new();
    let outer = rlp::begin_list(&mut body);
    let list = rlp::begin_list(&mut body);
    let mut index = 0usize;
    while index < envelope.payload.transaction_count() {
        let transaction = match envelope.payload.transaction(index) {
            Some(transaction) => transaction,
            None => return None,
        };
        let first = *transaction.first()?;
        if first >= 0xc0 {
            body.extend_from_slice(transaction);
        } else {
            rlp::encode_bytes(&mut body, transaction);
        }
        index += 1;
    }
    rlp::end_list(&mut body, list);
    let ommers = rlp::begin_list(&mut body);
    rlp::end_list(&mut body, ommers);
    let withdrawals = rlp::begin_list(&mut body);
    rlp::end_list(&mut body, withdrawals);
    rlp::end_list(&mut body, outer);
    Some(GossipBlock { number: header.number, hash, parent_hash: header.parent_hash, header: encoded, body, roll })
}
